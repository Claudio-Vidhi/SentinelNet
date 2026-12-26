# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router Backup & Vulnerability Search Proxy (NVD NIST API v2.0)."""

import base64
import binascii
import logging
import re
import os
import time
import requests

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel

from core import backup_store, core_engine, data_config
from services import inventory_manager, nvd
from security.security_manager import log_audit
from routers.deps import (
    assert_device_allowed,
    assert_group_allowed,
    get_current_user,
    require_admin,
    require_operator,
    require_tab,
    user_group_scope,
)

router = APIRouter(tags=["Backup"])


class OtVaultUploadSchema(BaseModel):
    filename: str
    content_b64: str
    artifact_type: str = ""
    project_version: str = ""
    notes: str = ""


log = logging.getLogger("sentinelnet.nvd")

# FIRST publishes EPSS once a day, so a score is good for a day. A failed call
# backs off for ten minutes: on an isolated management LAN every CVE lookup
# used to wait out the 3s timeout.
# ponytail: unbounded in-process dict, CVE ids are a finite set; bound it if memory ever shows it.
_EPSS_TTL = 86400
_EPSS_RETRY_AFTER = 600
_epss_cache: dict[str, tuple[float, float]] = {}
_epss_down_until = 0.0


def _epss_scores(cve_ids: list[str]) -> dict[str, float]:
    global _epss_down_until
    from services import ot_vuln_intel
    if ot_vuln_intel.is_airgap_mode():
        return {}
    now = time.time()
    missing = [c for c in cve_ids if now - _epss_cache.get(c, (0.0, 0.0))[1] > _EPSS_TTL]
    if missing and now >= _epss_down_until:
        try:
            resp = requests.get(f"https://api.first.org/data/v1/epss?cve={','.join(missing)}",
                                timeout=3)
            resp.raise_for_status()
            for entry in resp.json().get("data", []):
                if "cve" in entry:
                    _epss_cache[entry["cve"]] = (float(entry.get("epss", 0)), now)
        except Exception as e:
            log.warning("EPSS unavailable, retrying in %ss: %s", _EPSS_RETRY_AFTER, e)
            _epss_down_until = now + _EPSS_RETRY_AFTER
    return {c: _epss_cache[c][0] for c in cve_ids if c in _epss_cache}


def cpe_from_device(vendor: str, text: str) -> "str | None":
    """CPE match string for what the Threat Intel tab knows about a device.

    `text` is whatever the tab collected (an SNMP sysDescr, a model plus a
    version): the version is extracted from it, and a vendor with no CPE
    identity yields None so the caller keeps the keyword path.
    """
    from drivers.registry import cpe_match_string
    version = _version_of(text or "")
    if not vendor or not version:
        # Senza versione il CPE renderebbe OGNI CVE mai emesso per il prodotto:
        # per la Vulnerability Watch (che interroga per solo vendor) sarebbe un
        # peggioramento, non una correzione. In quel caso resta la keyword.
        return None
    return cpe_match_string(vendor, version, text or "")


# Ora vive in services/nvd.py: la usano sia questo proxy sia lo snapshot
# CVE persistito, e due copie della stessa regressione sulla versione
# sarebbero due risposte diverse alla stessa domanda.
_version_of = nvd.version_of


# --- ENDPOINTS ---

@router.get("/api/download-backup/{ip_or_filename}", dependencies=[Depends(require_tab("tab-devices"))])
def download_backup(ip_or_filename: str, tenant: str = "", current_user = Depends(require_operator)):
    log_audit(f"Download del file di backup '{ip_or_filename}' richiesto dall'utente '{current_user.get('sub')}'.")

    # Scoping: ricava l'IP dal nome richiesto e verifica la sede del dispositivo.
    scope = user_group_scope(current_user)
    # The backup folders this request may read: a backup lives under its
    # tenant's, and an IP alone may match another tenant's file.
    folders = None
    if tenant or scope is not None:
        folders = {backup_store.sanitize_filename(g) for g in ([tenant] if tenant else scope or ())}
    if tenant:
        assert_group_allowed(current_user, tenant)
    if scope is not None:
        # EVERY IP in the requested name must be in scope, not just the first.
        # The lookup below derives its own IP from the LAST '-'/'_' token, so
        # checking only the first let "<own-ip>-<their-ip>.txt" pass the check
        # on one device and fetch the backup of another.
        found = re.findall(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", ip_or_filename)
        devices = inventory_manager.get_all_devices()
        for ip_guess in (found or [ip_or_filename]):
            if not any(d['IP'] == ip_guess and d.get('Group', '') in scope for d in devices):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Backup non consentito per il tuo profilo."
                )

    # Radice ASSOLUTA dei backup (stessa usata da core_engine): un percorso
    # relativo alla CWD sarebbe fragile sotto exe/servizio e indebolirebbe il
    # guard anti-traversal.
    backup_dir = os.path.realpath(core_engine.BACKUP_FOLDER)
    requested = os.path.realpath(os.path.join(backup_dir, ip_or_filename))

    # Blocca qualsiasi path che esca dalla cartella backup-config
    if not requested.startswith(backup_dir + os.sep):
        raise HTTPException(status_code=400, detail="Path non consentito.")
    
    if os.path.isfile(requested) and (
            folders is None or os.path.relpath(requested, backup_dir).split(os.sep)[0] in folders):
        return FileResponse(requested, media_type="application/octet-stream",
                            filename=os.path.basename(requested))
        
    ip = ip_or_filename
    if ip_or_filename.endswith(".txt"):
        for sep in ["_", "-"]:
            parts = ip_or_filename[:-4].split(sep)
            if len(parts) >= 2:
                ip = parts[-1]
                break

    # Ricerca ricorsiva: i backup sono organizzati in sottocartelle per gruppo/sede.
    if os.path.exists(backup_dir):
        for root, _dirs, files in os.walk(backup_dir):
            if root == backup_dir and folders is not None:
                _dirs[:] = [d for d in _dirs if d in folders]
            for f in files:
                if f.endswith(f"-{ip}.txt") or f.endswith(f"_{ip}.txt") or f == f"{ip}.txt" or f == ip_or_filename:
                    target_path = os.path.realpath(os.path.join(root, f))
                    if target_path.startswith(backup_dir + os.sep) and os.path.exists(target_path):
                        return FileResponse(target_path, media_type="application/octet-stream", filename=f)

    raise HTTPException(status_code=404, detail="File di backup non trovato per questo dispositivo.")


@router.get("/api/search", dependencies=[Depends(require_tab("tab-security"))])
async def proxy_enisa_search(request: Request, current_user = Depends(get_current_user)):
    from urllib.parse import parse_qs
    import datetime
    raw = parse_qs(request.url.query, keep_blank_values=True)

    vendor_val = raw.get("vendor", [""])[0].strip()
    model_val = raw.get("model", [""])[0].strip()
    text_val = raw.get("text", [""])[0].strip()
    cve_id = raw.get("cveId", raw.get("cve", [""]))[0].strip()
    cve_ids = raw.get("cveIds", [""])[0].strip()
    if not cve_id and text_val.upper().startswith("CVE-"):
        cve_id = text_val.upper()

    resolved_vendor = inventory_manager.resolve_euvd_term(vendor_val) if vendor_val else ""

    nvd_params = {}
    cpe_window = False   # True quando la query e' un CPE dedotto dal dispositivo

    # NIST NVD v2.0 parameters
    if cve_ids:
        nvd_params["cveIds"] = cve_ids
    elif cve_id and cve_id.upper().startswith("CVE-"):
        nvd_params["cveId"] = cve_id.upper()
    elif "cpeName" in raw and raw["cpeName"][0].strip():
        nvd_params["cpeName"] = raw["cpeName"][0].strip()
        if "isVulnerable" in raw and raw["isVulnerable"][0].lower() in ("true", "1", ""):
            nvd_params["isVulnerable"] = ""
    elif "virtualMatchString" in raw and raw["virtualMatchString"][0].strip():
        nvd_params["virtualMatchString"] = raw["virtualMatchString"][0].strip()
    elif cpe_from_device(vendor_val, text_val):
        # CPE first. keywordSearch is an AND over the words of the CVE
        # DESCRIPTION, so every version token added to it removes results:
        # "cisco IOS" matches 1176 CVEs, "cisco IOS Version 15.2 4 E10"
        # matches zero. A device knows its vendor and its version, which is
        # exactly the match NVD answers version-aware, through the CPE API.
        # isVulnerable NON si usa qui: NVD lo accetta solo insieme a
        # cpeName, e con virtualMatchString risponde HTTP 404 — che il
        # chiamante leggerebbe come "nessuna vulnerabilita".
        match = cpe_from_device(vendor_val, text_val) or ""
        nvd_params["virtualMatchString"] = match
        # NVD non ordina: rende le prime N per id CVE. Chiedendone 3 si
        # ottengono le tre PIU' VECCHIE (CVE del 1999 per un apparato di
        # oggi). Si prende una finestra piu' ampia e si ordina qui sotto;
        # il totale vero resta quello dichiarato da NVD.
        cpe_window = True
    else:
        keywords = []
        if resolved_vendor:
            keywords.append(resolved_vendor)
        if text_val:
            clean_text = re.sub(r'[^\w\s\.\-]', ' ', text_val).strip()
            if clean_text:
                keywords.append(clean_text)
        if keywords:
            nvd_params["keywordSearch"] = " ".join(keywords)
            if "keywordExactMatch" in raw and raw["keywordExactMatch"][0].lower() in ("true", "1", ""):
                nvd_params["keywordExactMatch"] = ""

        # NVD 120-day date window for queries without specific identifiers
        now = datetime.datetime.now(datetime.timezone.utc)
        from_date_str = raw.get("fromDate", raw.get("pubStartDate", [""]))[0].strip()
        to_date_str = raw.get("toDate", raw.get("pubEndDate", [""]))[0].strip()

        start_dt = None
        end_dt = None

        if from_date_str:
            try:
                start_dt = datetime.datetime.fromisoformat(from_date_str).replace(tzinfo=datetime.timezone.utc)
                if to_date_str:
                    end_dt = datetime.datetime.fromisoformat(to_date_str).replace(tzinfo=datetime.timezone.utc)
                else:
                    end_dt = min(start_dt + datetime.timedelta(days=119), now)
            except Exception:
                start_dt = now - datetime.timedelta(days=119)
                end_dt = now
        elif to_date_str:
            try:
                end_dt = datetime.datetime.fromisoformat(to_date_str).replace(tzinfo=datetime.timezone.utc)
                start_dt = end_dt - datetime.timedelta(days=119)
            except Exception:
                start_dt = now - datetime.timedelta(days=119)
                end_dt = now
        else:
            start_dt = now - datetime.timedelta(days=119)
            end_dt = now

        if start_dt and end_dt:
            if (end_dt - start_dt).days > 120:
                end_dt = start_dt + datetime.timedelta(days=119)
            nvd_params["pubStartDate"] = start_dt.strftime("%Y-%m-%dT00:00:00.000")
            nvd_params["pubEndDate"] = end_dt.strftime("%Y-%m-%dT23:59:59.000")

    # Additional NVD v2.0 filter parameters
    if "cweId" in raw and raw["cweId"][0].strip():
        nvd_params["cweId"] = raw["cweId"][0].strip()

    if "vulnStatuses" in raw and raw["vulnStatuses"][0].strip():
        nvd_params["vulnStatuses"] = raw["vulnStatuses"][0].strip()

    if "cveTag" in raw and raw["cveTag"][0].strip():
        nvd_params["cveTag"] = raw["cveTag"][0].strip()

    if "noRejected" in raw and raw["noRejected"][0].lower() in ("true", "1", ""):
        nvd_params["noRejected"] = ""

    if "hasKev" in raw or (raw.get("exploited", [""])[0].lower() in ("true", "1")):
        nvd_params["hasKev"] = ""

    if "hasCertAlerts" in raw and raw["hasCertAlerts"][0].lower() in ("true", "1", ""):
        nvd_params["hasCertAlerts"] = ""

    if "hasCertNotes" in raw and raw["hasCertNotes"][0].lower() in ("true", "1", ""):
        nvd_params["hasCertNotes"] = ""

    # Severity ratings
    severity_param = raw.get("severity", raw.get("cvssV3Severity", [""]))[0].strip().upper()
    if severity_param in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        nvd_params["cvssV3Severity"] = severity_param

    if "cvssV4Severity" in raw and raw["cvssV4Severity"][0].strip().upper() in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        nvd_params["cvssV4Severity"] = raw["cvssV4Severity"][0].strip().upper()

    # Pagination
    results_per_page = 40
    if "size" in raw or "resultsPerPage" in raw:
        try:
            val_list = raw.get("resultsPerPage") or raw.get("size") or []
            if val_list:
                results_per_page = max(1, min(2000, int(val_list[0])))
        except ValueError:
            pass
    if cpe_window:
        results_per_page = max(results_per_page, 50)
    nvd_params["resultsPerPage"] = str(results_per_page)

    start_index = 0
    if "page" in raw:
        try:
            page_num = max(1, int(raw["page"][0]))
            start_index = (page_num - 1) * results_per_page
        except ValueError:
            pass
    elif "startIndex" in raw:
        try:
            start_index = max(0, int(raw["startIndex"][0]))
        except ValueError:
            pass
    nvd_params["startIndex"] = str(start_index)

    # "Riscansiona" asks for a new answer, not the cached one.
    fresh = raw.get("fresh", [""])[0].lower() in ("1", "true")
    # The query IS the diagnosis when the matcher answers "nothing found":
    # without it there is no telling an unaffected device from a query that
    # could never have matched.
    log.info("NVD query: vendor=%r text=%r -> %s", vendor_val, text_val,
             nvd_params)

    try:
        from fastapi.concurrency import run_in_threadpool
        status_code, data = await run_in_threadpool(nvd.get, nvd_params, fresh)

        if status_code != 200:
            return JSONResponse(
                status_code=status_code,
                content={"detail": f"NVD API HTTP {status_code}", "items": [], "total": 0}
            )

        total = data.get("totalResults", 0)
        vulnerabilities = data.get("vulnerabilities", [])

        # Zero CVE su una versione precisa ha due significati opposti: la
        # versione e' pulita, oppure NVD non la conosce (release nuova, treno
        # non catalogato, prodotto sbagliato). Senza distinguerli la scheda
        # direbbe "nessuna vulnerabilita" anche nel secondo caso, che e' il
        # modo peggiore di sbagliare per uno strumento di sicurezza.
        version_unknown = False
        if not total and cpe_window and ":" in nvd_params.get("virtualMatchString", ""):
            unversioned = nvd_params["virtualMatchString"].rsplit(":", 1)[0]
            probe_status, probe = await run_in_threadpool(
                nvd.get, {'virtualMatchString': unversioned, 'resultsPerPage': '1'}, fresh)
            if probe_status == 200 and probe.get("totalResults", 0) > 0:
                version_unknown = True
                log.warning("NVD non conosce la versione richiesta: %s "
                            "(il prodotto esiste, la versione no)",
                            nvd_params["virtualMatchString"])

        # If date window produced fewer than 5 results and user didn't specify strict dates,
        # fetch the most recent slice across all time using startIndex
        if len(vulnerabilities) < 5 and "pubStartDate" in nvd_params and not raw.get("fromDate") and not raw.get("toDate"):
            fallback_params = dict(nvd_params)
            fallback_params.pop("pubStartDate", None)
            fallback_params.pop("pubEndDate", None)
            fallback_params["resultsPerPage"] = "1"
            fallback_params["startIndex"] = "0"
            r0_status, r0_data = await run_in_threadpool(nvd.get, dict(fallback_params), fresh)
            if r0_status == 200:
                tot_count = r0_data.get("totalResults", 0)
                if tot_count > 0:
                    fallback_params["resultsPerPage"] = str(results_per_page)
                    fallback_params["startIndex"] = str(max(0, tot_count - results_per_page))
                    fb_status, fb_data = await run_in_threadpool(nvd.get, fallback_params, fresh)
                    if fb_status == 200:
                        total = fb_data.get("totalResults", 0)
                        vulnerabilities = fb_data.get("vulnerabilities", [])

        items = []
        cve_ids = []
        for elem in vulnerabilities:
            cve = elem.get("cve", {})
            cve_ids.append(cve.get("id", "CVE-Unknown"))
            items.append(nvd.normalize_item(
                cve, model=model_val,
                vendor_label=resolved_vendor or vendor_val,
                text_label=text_val))

        if cve_ids:
            epss_map = await run_in_threadpool(_epss_scores, cve_ids[:100])
            for it in items:
                if it["cve"] in epss_map:
                    it["epss"] = epss_map[it["cve"]]

        # Chi apre la scheda di un apparato vuole sapere quanto e' esposto:
        # prima i CVE gia' sfruttati (CISA KEV), poi il punteggio, poi la data.
        # Prima l'ordine era solo per data e i primi tre erano i piu' vecchi.
        # Gravita' prima del modello, non dopo: l'elenco hardware di NVD e'
        # incompleto, e ordinando per modello un CVE 9.8 attribuito ad altre
        # piattaforme usciva dalle tre schede mostrate. Una euristica non deve
        # mai seppellire il ritrovamento piu' grave; il modello scioglie i
        # pari merito e l'etichetta "altro modello" lascia giudicare a chi legge.
        _scope_rank: dict[str | None, int] = {"model": 2, "generic": 1, "other": 0}
        items.sort(key=lambda x: (bool(x.get("exploited")),
                                  x.get("score") or 0,
                                  _scope_rank.get(x.get("modelScope"), 1),
                                  x.get("published") or ""), reverse=True)

        return {"items": items, "total": total,
                "query": nvd_params.get("virtualMatchString")
                         or nvd_params.get("keywordSearch"),
                "versionUnknown": version_unknown}

    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Errore connessione NVD NIST: {str(e)}")


def _vault_device_or_404(current_user: dict, ip: str, tenant: str) -> dict:
    device = assert_device_allowed(current_user, ip, tenant or None)
    if not device:
        raise HTTPException(status_code=404, detail=f"Apparato {ip} non trovato.")
    return device


@router.get("/api/ot-vault/summary", dependencies=[Depends(require_tab("tab-devices"))])
def ot_vault_summary_route(tenant: str = "", current_user=Depends(require_operator)):
    scope = user_group_scope(current_user)
    devices = [
        d for d in inventory_manager.get_all_devices()
        if (scope is None or d.get("Group") in scope)
        and (not tenant or tenant == "all" or d.get("Group") == tenant)
    ]
    return backup_store.ot_vault_summary(devices, verify=True)


@router.get("/api/ot-vault/{ip}", dependencies=[Depends(require_tab("tab-devices"))])
def ot_vault_list(ip: str, tenant: str = "", current_user=Depends(require_operator)):
    device = _vault_device_or_404(current_user, ip, tenant)
    versions = backup_store.list_ot_artifacts(device)
    integrity = backup_store.verify_ot_artifact(device) if versions else {
        "ok": True, "checked": 0, "corrupted": [], "missing": [], "results": [],
    }
    return {
        "ip": ip,
        "hostname": device.get("Hostname") or "",
        "vendor": device.get("Vendor") or "",
        "versions": versions,
        "integrity": integrity,
        "types": list(backup_store.OT_ARTIFACT_TYPES),
    }


@router.post("/api/ot-vault/{ip}", dependencies=[Depends(require_tab("tab-devices"))])
def ot_vault_upload(ip: str, payload: OtVaultUploadSchema, tenant: str = "", current_user=Depends(require_admin)):
    device = _vault_device_or_404(current_user, ip, tenant)
    raw_b64 = (payload.content_b64 or "").strip()
    if raw_b64.startswith("data:") and "," in raw_b64:
        raw_b64 = raw_b64.split(",", 1)[1]
    try:
        data = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=400, detail="Contenuto base64 non valido.")
    if len(data) > backup_store.max_ot_artifact_bytes():
        raise HTTPException(status_code=413, detail="Artefatto OT supera la dimensione massima consentita.")
    try:
        res = backup_store.save_ot_artifact(
            device,
            filename=payload.filename,
            data=data,
            uploaded_by=str(current_user.get("sub") or ""),
            notes=payload.notes,
            artifact_type=payload.artifact_type,
            project_version=payload.project_version,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    log_audit(
        f"Artefatto OT '{res['version']['filename']}' ({res['version']['sha256']}) "
        f"archiviato per '{ip}' da '{current_user.get('sub')}'."
    )
    return res


@router.post("/api/ot-vault/{ip}/verify", dependencies=[Depends(require_tab("tab-devices"))])
def ot_vault_verify(ip: str, version_id: str = "", tenant: str = "", current_user=Depends(require_operator)):
    device = _vault_device_or_404(current_user, ip, tenant)
    try:
        res = backup_store.verify_ot_artifact(device, version_id=version_id or None)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    if not res["ok"]:
        log_audit(
            f"Verifica SHA-256 OT Vault fallita su '{ip}' (utente '{current_user.get('sub')}'): "
            f"corrotti={res['corrupted']}, mancanti={res['missing']}."
        )
    return res


@router.get("/api/ot-vault/{ip}/download/{version_id}", dependencies=[Depends(require_tab("tab-devices"))])
def ot_vault_download(ip: str, version_id: str, tenant: str = "", current_user=Depends(require_operator)):
    device = _vault_device_or_404(current_user, ip, tenant)
    try:
        entry, data = backup_store.read_ot_artifact(device, version_id, verify=True)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        log_audit(f"Download artefatto OT '{version_id}' su '{ip}' bloccato per mismatch SHA-256.")
        raise HTTPException(status_code=409, detail=str(e))
    fname = backup_store.sanitize_filename(entry.get("filename") or "artifact.bin")
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "X-Artifact-SHA256": str(entry.get("sha256") or ""),
        },
    )


@router.delete("/api/ot-vault/{ip}/{version_id}", dependencies=[Depends(require_tab("tab-devices"))])
def ot_vault_delete(ip: str, version_id: str, tenant: str = "", current_user=Depends(require_admin)):
    device = _vault_device_or_404(current_user, ip, tenant)
    deleted = backup_store.delete_ot_artifact(device, version_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Versione artefatto OT '{version_id}' non trovata.")
    log_audit(f"Artefatto OT '{version_id}' rimosso per '{ip}' da '{current_user.get('sub')}'.")
    return {"status": "deleted", "version_id": version_id}
