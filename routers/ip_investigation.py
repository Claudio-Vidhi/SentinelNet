# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router IP investigation: exposure of up to 10 IPs from the tenant's firewall
backups (phase A), their observed activity from the FortiGate API (phase B)
and the customer report rendered from both (phase C).

HTTP only: validation, tenant scope and backup loading. The analysis lives in
services/ip_investigation.py and services/ip_activity.py.
"""

import ipaddress
import time
from typing import Annotated, Dict, List, Literal, Optional, Union

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import AfterValidator, BaseModel, Field, StringConstraints, field_validator

from collectors import mac_history
from routers.deps import (assert_device_allowed, assert_group_allowed, devices_in_scope,
                          get_current_user, require_tab, user_group_scope)
from routers.policy_test import _load_device_backup_detail, _parse_environment
from services import fortigate_service
from services import ip_activity as ipa
from services import ip_investigation as ipi
from services import ip_investigation_report as ipr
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


# --- Phase C report body: only what the renderer reads, everything capped. ---
S64 = Annotated[str, StringConstraints(max_length=64)]
S255 = Annotated[str, StringConstraints(max_length=255)]
S2K = Annotated[str, StringConstraints(max_length=2000)]


def _ipv4(v: str) -> str:
    try:
        return str(ipaddress.IPv4Address(v.strip()))
    except ValueError:
        raise ValueError(f"'{v}' is not an IPv4 address")


IPv4Str = Annotated[S64, AfterValidator(_ipv4)]


class RptFinding(BaseModel):
    id: S64
    severity: S64 = "info"
    status: S64 = "fired"
    firewall: S64 = ""
    hostname: S255 = ""
    policy_ids: List[S255] = Field(default_factory=list, max_length=100)
    params: Dict[S64, Union[int, float, S2K, None]] = Field(default_factory=dict, max_length=20)


class RptSample(BaseModel):
    ts: Optional[float] = None
    dst: S64 = ""
    port: Optional[int] = None
    action: S64 = ""


class RptEvidence(BaseModel):
    log_type: S64
    samples: List[RptSample] = Field(default_factory=list, max_length=10)


class RptActFinding(RptFinding):
    evidence: List[RptEvidence] = Field(default_factory=list, max_length=10)


class RptLimit(BaseModel):
    id: S64
    firewall: S64 = ""
    count: Optional[int] = None
    type: Optional[S64] = None
    cap: Optional[int] = None
    oldest: Optional[float] = None


class RptProbe(BaseModel):
    klass: S64 = Field(alias="class")
    target: S64 = ""
    proto: S64 = ""
    port: int = 0
    verdict: S64 = ""
    policy_id: Optional[S255] = None


class RptObject(BaseModel):
    name: S255 = ""
    prefix: S64 = ""


class RptVip(BaseModel):
    name: Optional[S255] = None
    extip: Optional[S64] = None
    ports: S2K = ""


class RptExpFirewall(BaseModel):
    device_ip: S64
    hostname: S255 = ""
    placement: S64 = ""
    interface: S255 = ""
    zone: S255 = ""
    address_objects: List[RptObject] = Field(default_factory=list, max_length=20)
    vips: List[RptVip] = Field(default_factory=list, max_length=20)
    # Phase A probes every connected subnet: a large firewall yields hundreds.
    probes: List[RptProbe] = Field(default_factory=list, max_length=1000)


class RptIdentity(BaseModel):
    resolved: bool = False
    mac: Optional[S64] = None
    arp_source: Optional[S255] = None
    last_seen: Optional[S64] = None


class RptExpResult(BaseModel):
    ip: IPv4Str
    identity: RptIdentity = Field(default_factory=RptIdentity)
    firewalls: List[RptExpFirewall] = Field(default_factory=list, max_length=20)
    findings: List[RptFinding] = Field(default_factory=list, max_length=300)
    limits: List[RptLimit] = Field(default_factory=list, max_length=300)


class RptFirewall(BaseModel):
    device_ip: S64
    hostname: S255 = ""
    config_type: S64 = ""
    backup_ts: Optional[float] = None
    status: S64 = ""


class RptExposure(BaseModel):
    results: List[RptExpResult] = Field(..., min_length=1, max_length=MAX_IPS)
    firewalls: List[RptFirewall] = Field(default_factory=list, max_length=50)


class RptDestination(BaseModel):
    ip: S64 = ""
    port: Optional[int] = None
    proto: S64 = ""
    count: int = 0
    sent: int = 0
    rcvd: int = 0
    internet: bool = False


class RptActFirewall(BaseModel):
    device_ip: S64
    hostname: S255 = ""
    log_source: Optional[S64] = None
    rows: int = 0
    top_destinations: List[RptDestination] = Field(default_factory=list, max_length=20)


class RptActResult(BaseModel):
    ip: IPv4Str
    firewalls: List[RptActFirewall] = Field(default_factory=list, max_length=20)
    findings: List[RptActFinding] = Field(default_factory=list, max_length=200)
    limits: List[RptLimit] = Field(default_factory=list, max_length=300)


class RptActFwInfo(BaseModel):
    device_ip: S64
    hostname: S255 = ""
    status: S64 = ""
    log_source: Optional[S64] = None


class RptActivity(BaseModel):
    window: Literal["1h", "24h", "7d"]
    since: float
    until: float
    firewalls: List[RptActFwInfo] = Field(default_factory=list, max_length=50)
    results: List[RptActResult] = Field(default_factory=list, max_length=MAX_IPS)


class ReportRequest(BaseModel):
    lang: Literal["it", "en"] = "it"
    tenant: str = Field("", max_length=120)
    computed_at: float
    exposure: RptExposure
    activity: Optional[RptActivity] = None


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


@router.post("/api/ip-investigation/report")
def ip_investigation_report(req: ReportRequest, current_user=Depends(get_current_user)):
    """Customer .docx from results the client already holds: render only, no re-run."""
    tenant = req.tenant.strip()
    if tenant and tenant.lower() != "all":
        assert_group_allowed(current_user, tenant)
    stamp = time.strftime("%Y%m%d-%H%M")
    return Response(content=ipr.render(req.model_dump(mode="json", by_alias=True)),
                    media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    headers={"Content-Disposition": f'attachment; filename="ip-investigation-{stamp}.docx"'})
