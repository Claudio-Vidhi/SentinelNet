# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router IP investigation: exposure of up to 10 IPs from the tenant's firewall backups.

HTTP only: validation, tenant scope and backup loading. The analysis lives in
services/ip_investigation.py.
"""

import ipaddress
from typing import List

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator

from collectors import mac_history
from routers.deps import (assert_group_allowed, devices_in_scope, get_current_user,
                          require_tab, user_group_scope)
from routers.policy_test import _load_device_backup_detail, _parse_environment
from services import ip_investigation as ipi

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


@router.post("/api/ip-investigation")
def ip_investigation(req: InvestigationRequest, current_user=Depends(get_current_user)):
    """What each IP is allowed to do according to the tenant's firewall backups."""
    tenant = req.tenant.strip()
    if tenant.lower() == "all":
        tenant = ""
    if tenant:
        assert_group_allowed(current_user, tenant)
    devices = [d for d in devices_in_scope(current_user)
               if not tenant or (d.get("Group") or "") == tenant]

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

    if tenant:
        tenants = [tenant]
    else:
        scope = user_group_scope(current_user)
        tenants = None if scope is None else sorted(scope)
    arp_rows = []
    for ip in req.ips:
        # search_arp matches by prefix; investigate_ip keeps exact matches only.
        arp_rows.extend(mac_history.search_arp(ip=ip, tenants=tenants, limit=50))

    return ipi.investigate(req.ips, firewalls, arp_rows)
