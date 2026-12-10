# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router IP investigation: exposure of up to 10 IPs from the tenant's firewall
backups (phase A) and their observed activity from the FortiGate API (phase B).

HTTP only: validation, tenant scope and backup loading. The analysis lives in
services/ip_investigation.py and services/ip_activity.py.
"""

import ipaddress
from typing import List, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator

from collectors import mac_history
from routers.deps import (assert_device_allowed, assert_group_allowed, devices_in_scope,
                          get_current_user, require_tab, user_group_scope)
from routers.policy_test import _load_device_backup_detail, _parse_environment
from services import fortigate_service
from services import ip_activity as ipa
from services import ip_investigation as ipi
from services.client_diagnosis import _is_agent_probe

router = APIRouter(dependencies=[Depends(require_tab("tab-ip-investigation"))],
                   tags=["IP Investigation"])

MAX_IPS = 10


class InvestigationRequest(BaseModel):
    ips: List[str] = Field(..., max_length=100)
    tenant: str = Field("", max_length=120)

    @field_validator("ips")
    @classmethod
    def _ipv4_list(cls, v: List[str]) -> List[str]:
        out: List[str] = []
        for raw in v:
            s = raw.strip()
            try:
                ip = str(ipaddress.IPv4Address(s))
            except ValueError:
                raise ValueError(f"'{s}' is not an IPv4 address (IPv6 is not supported)")
            if ip not in out:
                out.append(ip)
        if not 1 <= len(out) <= MAX_IPS:
            raise ValueError(f"between 1 and {MAX_IPS} distinct addresses are required")
        return out


class ActivityRequest(InvestigationRequest):
    window: Literal["1h", "24h", "7d"] = "24h"


def _scope(req: InvestigationRequest, current_user):
    """(devices of the selected tenant, tenant list for local lookups or None = all)."""
    tenant = req.tenant.strip()
    if tenant.lower() == "all":
        tenant = ""
    if tenant:
        assert_group_allowed(current_user, tenant)
    devices = [d for d in devices_in_scope(current_user)
               if not tenant or (d.get("Group") or "") == tenant]
    if tenant:
        return devices, [tenant]
    scope = user_group_scope(current_user)
    return devices, None if scope is None else sorted(scope)


@router.post("/api/ip-investigation")
def ip_investigation(req: InvestigationRequest, current_user=Depends(get_current_user)):
    """What each IP is allowed to do according to the tenant's firewall backups."""
    devices, tenants = _scope(req, current_user)

    firewalls = []
    for d in ipi.firewall_devices(devices):
        try:
            content, config_type, backup_ts = _load_device_backup_detail(
                d["IP"], current_user, d.get("Group") or None)
        except HTTPException as exc:
            if exc.status_code != 404:
                raise
            firewalls.append(ipi.unavailable_firewall(d, "no_backup"))
            continue
        try:
            env = _parse_environment(content, config_type)
        except HTTPException:
            firewalls.append(ipi.unavailable_firewall(d, "unsupported"))
            continue
        firewalls.append(ipi.firewall_context(d, content, config_type, env, backup_ts))

    arp_rows = []
    for ip in req.ips:
        # search_arp matches by prefix; investigate_ip keeps exact matches only.
        arp_rows.extend(mac_history.search_arp(ip=ip, tenants=tenants, limit=50))

    return ipi.investigate(req.ips, firewalls, arp_rows)


@router.post("/api/ip-investigation/activity")
def ip_activity(req: ActivityRequest, current_user=Depends(get_current_user)):
    """What each IP actually did, from the tenant's FortiGates reached via REST API."""
    devices, tenants = _scope(req, current_user)
    fgts = ipa.fortigates(devices)
    for d in fgts:
        assert_device_allowed(current_user, d["IP"], d.get("Group") or None)
    return ipa.investigate_activity(req.ips, fgts, req.window,
                                    fortigate_service.token_status(), _is_agent_probe,
                                    tenants)
