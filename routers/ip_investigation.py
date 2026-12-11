# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router IP investigation: exposure of up to 10 IPs from the tenant's firewall
backups (phase A), their observed activity from the FortiGate API (phase B),
the customer report rendered from both (phase C) and the output of the device
checklist pasted back and parsed into evidence (phase E2).

HTTP only: validation, tenant scope and backup loading. The analysis lives in
services/ip_investigation.py and services/ip_activity.py.
"""

import ipaddress
import time
from typing import Annotated, Dict, List, Literal, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import AfterValidator, BaseModel, Field, StringConstraints, field_validator

from ai import config_analyzer
from collectors import mac_history
from routers.deps import (assert_device_allowed, assert_group_allowed, devices_in_scope,
                          get_current_user, require_tab, user_group_scope)
from routers.policy_test import _load_device_backup_detail, _parse_environment
from services import fortigate_service
from services import ip_activity as ipa
from services import ip_evidence as iev
from services import ip_investigation as ipi
from services import ip_investigation_report as ipr
from services.client_diagnosis import _is_agent_probe
from services.ip_checklist import build_checklist

router = APIRouter(dependencies=[Depends(require_tab("tab-ip-investigation"))],
                   tags=["IP Investigation"])

MAX_IPS = 10
MAX_DEVICES = 50

S64 = Annotated[str, StringConstraints(max_length=64)]
S255 = Annotated[str, StringConstraints(max_length=255)]
S2K = Annotated[str, StringConstraints(max_length=2000)]


def _ipv4(v: str) -> str:
    try:
        return str(ipaddress.IPv4Address(v.strip()))
    except ValueError:
        raise ValueError(f"'{v}' is not an IPv4 address")


IPv4Str = Annotated[S64, AfterValidator(_ipv4)]


class InvestigationRequest(BaseModel):
    ips: List[str] = Field(..., max_length=100)
    tenant: str = Field("", max_length=120)
    # Firewalls to use; None = every firewall of the tenant. Empty is refused:
    # an investigation over no firewall answers nothing.
    devices: Optional[List[IPv4Str]] = Field(None, min_length=1, max_length=MAX_DEVICES)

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


# --- Phase C report body: only what the renderer reads, everything capped. ---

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
    src: S64 = ""
    dst: S64 = ""
    proto: S64 = ""
    port: Optional[int] = None
    action: S64 = ""


class RptEvidence(BaseModel):
    log_type: S64
    total: Optional[int] = None
    samples: List[RptSample] = Field(default_factory=list, max_length=ipa.EVIDENCE_ROWS)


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
    # Phase E1: the flow as the device-side rule confirmation needs it.
    src: S64 = ""
    dst: S64 = ""
    ingress: S255 = ""
    from_zone: S255 = ""
    to_zone: S255 = ""
    extip: S64 = ""
    ext_port: Optional[int] = None


class RptObject(BaseModel):
    name: S255 = ""
    prefix: S64 = ""


class RptRule(BaseModel):
    id: S255
    name: S255 = ""
    action: S64 = ""
    src: Optional[S64] = None
    dst: Optional[S64] = None
    srcintf: S2K = ""
    dstintf: S2K = ""
    src_names: S2K = ""
    dst_names: S2K = ""
    service: S2K = ""
    profiles: S2K = ""
    logging: S255 = ""


class RptExcerpt(BaseModel):
    policy_id: S255
    vdom: S255 = ""
    text: Annotated[str, StringConstraints(max_length=ipi.EXCERPT_CAP + len(ipi.TRUNCATED_MARK))]
    truncated: bool = False


class RptVip(BaseModel):
    name: Optional[S255] = None
    extip: Optional[S64] = None
    ports: S2K = ""


class RptPeer(BaseModel):
    target: S2K = ""
    ports: S2K = ""


class RptGroup(BaseModel):
    verdict: S64 = ""
    policy_id: Optional[S255] = None
    implicit: bool = False
    policy_name: S255 = ""
    src_names: S2K = ""
    dst_names: S2K = ""
    service: S2K = ""
    logging: S255 = ""
    not_logged: Optional[bool] = None
    above: S2K = ""
    peers: List[RptPeer] = Field(default_factory=list, max_length=20)


class RptDirection(BaseModel):
    allowed: List[RptGroup] = Field(default_factory=list, max_length=200)
    blocked: List[RptGroup] = Field(default_factory=list, max_length=200)
    undetermined: List[RptGroup] = Field(default_factory=list, max_length=200)


DirectionKey = Literal["out_internet", "out_internal", "in_internet", "in_internal"]


class RptPublished(BaseModel):
    vip: S255 = ""
    extip: S64 = ""
    ext_port: Optional[int] = None
    port: int = 0
    proto: S64 = ""
    kind: S64 = ""
    label: S64 = ""
    verdict: S64 = ""
    policy_id: Optional[S255] = None
    src_names: S2K = ""
    src_restricted: Optional[bool] = None
    schedule: S255 = ""
    ips: Optional[bool] = None
    appctrl: Optional[bool] = None


class RptNet(BaseModel):
    name: S255 = ""
    prefix: S64 = ""
    zone: S255 = ""


class RptExpFirewall(BaseModel):
    device_ip: S64
    hostname: S255 = ""
    config_type: S64 = ""
    placement: S64 = ""
    interface: S255 = ""
    zone: S255 = ""
    # Phase E1 checklist context: ping source, VDOM/vsys, the networks the hunt names.
    interface_ip: S64 = ""
    interface_alias: S255 = ""
    log_device: S64 = ""
    vdom: S64 = ""
    vsys: S64 = ""
    internal_nets: List[RptNet] = Field(default_factory=list, max_length=ipi.MAX_INTERNAL_NETS)
    address_objects: List[RptObject] = Field(default_factory=list, max_length=20)
    vips: List[RptVip] = Field(default_factory=list, max_length=20)
    # Phase A probes every connected subnet: a large firewall yields hundreds.
    probes: List[RptProbe] = Field(default_factory=list, max_length=1000)
    # Every enabled rule whose source or destination contains the IP, "any" included.
    matching_rules: List[RptRule] = Field(default_factory=list, max_length=2000)
    # A policy can exist once per VDOM/vsys: room for a few copies of each.
    policy_excerpts: List[RptExcerpt] = Field(default_factory=list,
                                              max_length=4 * ipi.MAX_EXCERPTS)
    excerpts_omitted: int = 0
    directions: Dict[DirectionKey, RptDirection] = Field(default_factory=dict)
    published: List[RptPublished] = Field(default_factory=list, max_length=200)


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


class RptBookEntry(BaseModel):
    name: S255 = ""
    prefix: S64 = ""
    kind: S64 = "object"


class RptFirewall(BaseModel):
    device_ip: S64
    hostname: S255 = ""
    config_type: S64 = ""
    backup_ts: Optional[float] = None
    status: S64 = ""
    address_book: List[RptBookEntry] = Field(default_factory=list, max_length=ipi.BOOK_CAP)


class RptFwRef(BaseModel):
    device_ip: S64
    hostname: S255 = ""


class RptExposure(BaseModel):
    results: List[RptExpResult] = Field(..., min_length=1, max_length=MAX_IPS)
    firewalls: List[RptFirewall] = Field(default_factory=list, max_length=MAX_DEVICES)
    excluded: List[RptFwRef] = Field(default_factory=list, max_length=MAX_DEVICES)


class RptDestination(BaseModel):
    ip: S64 = ""
    port: Optional[int] = None
    proto: S64 = ""
    count: int = 0
    sent: int = 0
    rcvd: int = 0
    internet: bool = False


class RptArp(BaseModel):
    mac: S64 = ""
    interface: S255 = ""
    age: Optional[int] = None


class RptActPeer(BaseModel):
    ip: S64 = ""
    port: Optional[int] = None
    count: int = 0


class RptActDirection(BaseModel):
    rows: int = 0
    denied: int = 0
    peers: List[RptActPeer] = Field(default_factory=list, max_length=5)


class RptActFirewall(BaseModel):
    device_ip: S64
    hostname: S255 = ""
    log_source: Optional[S64] = None
    rows: int = 0
    top_destinations: List[RptDestination] = Field(default_factory=list, max_length=20)
    arp: Optional[RptArp] = None
    arp_read: bool = False
    directions: Dict[DirectionKey, RptActDirection] = Field(default_factory=dict)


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
    firewalls: List[RptActFwInfo] = Field(default_factory=list, max_length=MAX_DEVICES)
    excluded: List[RptFwRef] = Field(default_factory=list, max_length=MAX_DEVICES)
    results: List[RptActResult] = Field(default_factory=list, max_length=MAX_IPS)


class ActivityRequest(InvestigationRequest):
    window: Literal["1h", "24h", "7d"] = "24h"
    # Phase A results of the same IPs: when sent, each result gets its device
    # checklist recomputed with what phase B found.
    exposure: Optional[RptExposure] = None


EvidenceKind = Literal["arp", "sessions", "lookup", "hits", "logs"]
PastedText = Annotated[str, StringConstraints(max_length=iev.TEXT_CAP)]
MAX_PASTED = 40   # pasted outputs carried by one report


class EvProbe(BaseModel):
    src: S64 = ""
    dst: S64 = ""
    proto: S64 = ""
    port: Optional[int] = None
    verdict: S64 = ""
    policy_id: Optional[S255] = None


class EvidenceRequest(BaseModel):
    tenant: str = Field("", max_length=120)
    ip: IPv4Str
    firewall: IPv4Str
    kind: EvidenceKind
    text: PastedText
    # From the checklist item: the phase A verdict (lookup) and the cited policies (hits).
    probe: Optional[EvProbe] = None
    policies: List[S255] = Field(default_factory=list, max_length=20)
    # Phase D address book of the firewall, to name the addresses.
    address_book: List[RptBookEntry] = Field(default_factory=list, max_length=ipi.BOOK_CAP)


class RptPasted(BaseModel):
    ip: IPv4Str
    firewall: IPv4Str
    item: S64
    kind: EvidenceKind
    text: PastedText
    pasted_at: float


class ReportRequest(BaseModel):
    lang: Literal["it", "en"] = "it"
    tenant: str = Field("", max_length=120)
    computed_at: float
    exposure: RptExposure
    activity: Optional[RptActivity] = None
    # Phase E2: raw pasted outputs; the renderer parses them again (insights are never trusted).
    evidence: List[RptPasted] = Field(default_factory=list, max_length=MAX_PASTED)


def _tenant(raw: str) -> str:
    tenant = raw.strip()
    return "" if tenant.lower() == "all" else tenant


def _scope(tenant: str, current_user):
    """(devices of the selected tenant, tenant list for local lookups or None = all)."""
    if tenant:
        assert_group_allowed(current_user, tenant)
    devices = [d for d in devices_in_scope(current_user)
               if not tenant or (d.get("Group") or "") == tenant]
    if tenant:
        return devices, [tenant]
    scope = user_group_scope(current_user)
    return devices, None if scope is None else sorted(scope)


def _select(firewalls: list, req: InvestigationRequest, current_user, tenant: str):
    """(selected, excluded) firewalls. Every requested IP must be a firewall of
    the tenant: one outside it is refused, never silently dropped."""
    if req.devices is None:
        return firewalls, []
    in_tenant = {d["IP"] for d in firewalls}
    for ip in req.devices:
        assert_device_allowed(current_user, ip, tenant or None)
        if ip not in in_tenant:
            raise HTTPException(status_code=403,
                                detail=f"{ip} is not a firewall of the selected tenant.")
    wanted = set(req.devices)
    return ([d for d in firewalls if d["IP"] in wanted],
            [{"device_ip": d["IP"], "hostname": d.get("Hostname") or d["IP"]}
             for d in firewalls if d["IP"] not in wanted])


@router.get("/api/ip-investigation/firewalls")
def ip_investigation_firewalls(tenant: str = Query("", max_length=120),
                               current_user=Depends(get_current_user)):
    """The tenant's firewalls for the device picker, with what each can contribute."""
    tenant = _tenant(tenant)
    devices, _tenants = _scope(tenant, current_user)
    tokens = fortigate_service.token_status()
    out = []
    for d in ipi.firewall_devices(devices):
        if ipa.fortigates([d]):
            api = ("agent_probe" if _is_agent_probe(d.get("Probe") or "central")
                   else "token" if d["IP"] in tokens else "no_token")
        else:
            api = "n/a"
        out.append({"device_ip": d["IP"], "hostname": d.get("Hostname") or d["IP"],
                    "vendor": d.get("Vendor") or "", "tenant": d.get("Group") or "",
                    "has_backup": bool(config_analyzer._find_freshest_backup(
                        d["IP"], d.get("Group"))[0]),
                    "api": api})
    return {"firewalls": out}


@router.post("/api/ip-investigation")
def ip_investigation(req: InvestigationRequest, current_user=Depends(get_current_user)):
    """What each IP is allowed to do according to the tenant's firewall backups."""
    tenant = _tenant(req.tenant)
    devices, tenants = _scope(tenant, current_user)
    selected, excluded = _select(ipi.firewall_devices(devices), req, current_user, tenant)

    firewalls = []
    for d in selected:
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

    return dict(ipi.investigate(req.ips, firewalls, arp_rows), excluded=excluded)


@router.post("/api/ip-investigation/activity")
def ip_activity(req: ActivityRequest, current_user=Depends(get_current_user)):
    """What each IP actually did, from the tenant's FortiGates reached via REST API."""
    tenant = _tenant(req.tenant)
    devices, tenants = _scope(tenant, current_user)
    selected, excluded = _select(ipi.firewall_devices(devices), req, current_user, tenant)
    fgts = ipa.fortigates(selected)
    for d in fgts:
        assert_device_allowed(current_user, d["IP"], d.get("Group") or None)
    fgt_ips = {d["IP"] for d in ipa.fortigates(ipi.firewall_devices(devices))}
    out = ipa.investigate_activity(req.ips, fgts, req.window, fortigate_service.token_status(),
                                   _is_agent_probe, tenants)
    if req.exposure is not None:
        exp = {r["ip"]: r for r in req.exposure.model_dump(mode="json", by_alias=True)["results"]}
        for r in out["results"]:
            if r["ip"] in exp:
                r["checklist"] = build_checklist(exp[r["ip"]], r)
    return dict(out, excluded=[e for e in excluded if e["device_ip"] in fgt_ips])


_EV_VENDOR = {"fortinet": "fortios", "fortigate": "fortios", "paloalto": "panos", "panos": "panos"}


@router.post("/api/ip-investigation/evidence")
def ip_investigation_evidence(req: EvidenceRequest, current_user=Depends(get_current_user)):
    """One checklist output pasted back, parsed into evidence. Stateless: nothing
    is stored or logged (pasted output is customer data)."""
    tenant = _tenant(req.tenant)
    devices, _tenants = _scope(tenant, current_user)
    assert_device_allowed(current_user, req.firewall, tenant or None)
    dev = next((d for d in ipi.firewall_devices(devices) if d["IP"] == req.firewall), None)
    if dev is None:
        raise HTTPException(status_code=403, detail=f"{req.firewall} is not a firewall of the selected tenant.")
    vendor = _EV_VENDOR.get((dev.get("Vendor") or "").lower())
    if vendor is None:
        raise HTTPException(status_code=422, detail="Pasted output is parsed for FortiOS and PAN-OS only.")
    try:
        return iev.parse(req.kind, vendor, req.text, req.ip,
                         probe=req.probe.model_dump() if req.probe else None, policies=req.policies,
                         book=[e.model_dump() for e in req.address_book],
                         firewall=req.firewall, hostname=dev.get("Hostname") or req.firewall)
    except iev.EvidenceError as e:
        raise HTTPException(status_code=422, detail=str(e))


@router.post("/api/ip-investigation/report")
def ip_investigation_report(req: ReportRequest, current_user=Depends(get_current_user)):
    """Customer .docx from results the client already holds: render only, no re-run."""
    tenant = req.tenant.strip()
    if tenant and tenant.lower() != "all":
        assert_group_allowed(current_user, tenant)
    stamp = time.strftime("%Y%m%d-%H%M")
    try:
        content = ipr.render(req.model_dump(mode="json", by_alias=True))
    except iev.EvidenceError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return Response(content=content,
                    media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    headers={"Content-Disposition": f'attachment; filename="ip-investigation-{stamp}.docx"'})
