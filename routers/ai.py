# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router AI. Estratto da app_server.py (fase 6.6)."""

import uuid
from typing import Optional, Dict

from fastapi import APIRouter, Depends, HTTPException
from routers.deps import require_tab
from pydantic import BaseModel

from core import backup_store
from core.app_settings import get_app_settings, save_app_settings
from security import crypto_vault
from security.security_manager import log_audit
from routers.deps import get_current_user, require_admin, require_unscoped_admin, assert_device_allowed, assert_group_allowed
from services import inventory_manager
from ai import ai_assistant
from ai import config_analyzer

_AI_PROVIDERS = {"anthropic", "openai", "gemini", "ollama"}

router = APIRouter(tags=["AI"])

class AiProfileSchema(BaseModel):
    """Corpo per la creazione di un profilo di connessione AI."""
    name: str
    provider: str  # anthropic | openai | gemini | ollama
    model: str = ""
    api_key: Optional[str] = None
    base_url: str = ""
    rate_limit_rpm: int = 0
    allow_unredacted: bool = False  # invio config NON redatte, solo LLM locali
    context_budget_chars: int = 0   # budget contesto in caratteri (0 = auto per-modello)

class AiProfileUpdateSchema(BaseModel):
    """Corpo per l'aggiornamento parziale di un profilo AI esistente
    (tutti i campi opzionali; ``None`` = non modificare, salvo ``api_key``
    per cui stringa vuota = rimuove la chiave salvata)."""
    name: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    rate_limit_rpm: Optional[int] = None
    allow_unredacted: Optional[bool] = None
    context_budget_chars: Optional[int] = None

def _mask_ai_profile(p: dict) -> dict:
    """Rappresentazione di un profilo AI sicura da esporre via API (mai la
    chiave API in chiaro)."""
    return {
        "id": p.get("id"),
        "name": p.get("name", ""),
        # Nessun provider di default: un profilo senza provider esplicito
        # resta vuoto finché l'utente non ne sceglie uno.
        "provider": p.get("provider", ""),
        "model": p.get("model", ""),
        "base_url": p.get("base_url", ""),
        "api_key_set": bool(p.get("api_key_enc")),
        "rate_limit_rpm": p.get("rate_limit_rpm", 0),
        "allow_unredacted": bool(p.get("allow_unredacted", False)),
        "context_budget_chars": p.get("context_budget_chars", 0),
    }

def _get_ai_profiles_raw():
    """Ritorna (profiles: list[dict], active_id: str|None). Esegue, una
    tantum, la migrazione dal vecchio formato a profilo singolo ("ai") al
    nuovo formato a profili multipli se necessario."""
    settings = get_app_settings()
    profiles = settings.get("ai_profiles")
    active = settings.get("ai_active_profile")
    if profiles is None:
        legacy = settings.get("ai", {}) or {}
        profiles = []
        active = None
        if legacy.get("provider"):
            default_profile = {
                "id": uuid.uuid4().hex,
                "name": "Default",
                "provider": legacy.get("provider", "anthropic"),
                "model": legacy.get("model", ""),
                "base_url": legacy.get("base_url", ""),
                "api_key_enc": legacy.get("api_key_enc", ""),
                "rate_limit_rpm": legacy.get("rate_limit_rpm", 0),
            }
            profiles = [default_profile]
            active = default_profile["id"]
        save_app_settings({"ai_profiles": profiles, "ai_active_profile": active})
    return profiles, active

def _find_ai_profile(profiles, profile_id):
    if not profile_id:
        return None
    for p in profiles:
        if p.get("id") == profile_id:
            return p
    return None

def _get_active_ai_profile():
    profiles, active = _get_ai_profiles_raw()
    return _find_ai_profile(profiles, active)


def is_ai_profile_ready() -> bool:
    profile = _get_active_ai_profile()
    if profile is None:
        return False
    provider = (profile.get("provider") or "").strip().lower()
    if provider == "ollama":
        return True
    return bool(profile.get("api_key_enc"))

def chat_with_active_profile(messages):
    """Send ``messages`` with the active profile; HTTP errors the UI can show.
    Returns ``(reply, profile)``."""
    profile = _get_active_ai_profile()
    if profile is None:
        raise HTTPException(status_code=400, detail="Nessun profilo AI configurato/attivo. "
                            "Un amministratore deve crearne uno prima.")
    provider = profile.get("provider", "")
    api_key = (crypto_vault.decrypt_password(profile.get("api_key_enc", ""))
               if profile.get("api_key_enc") else None)
    if provider != "ollama" and not api_key:
        raise HTTPException(status_code=400, detail="API key non configurata per il profilo AI attivo.")
    try:
        reply = ai_assistant.chat(
            messages,
            provider=provider,
            model=profile.get("model") or None,
            api_key=api_key,
            base_url=profile.get("base_url") or None,
            rate_limit_rpm=profile.get("rate_limit_rpm", 0),
            allow_unredacted=bool(profile.get("allow_unredacted", False)),
        )
    except ai_assistant.RateLimitExceededError as e:
        raise HTTPException(status_code=429, detail=str(e))
    except ai_assistant.AiAssistantError as e:
        raise HTTPException(status_code=502, detail=str(e))
    return reply or "", profile

def _device_running_config_context(ip: str, current_user) -> str:
    """Testo della running-config più recente per un dispositivo (raw), con
    verifica di scoping per sede prima di restituirlo."""
    device = assert_device_allowed(current_user, ip)
    if device is None:
        raise HTTPException(status_code=404, detail=f"Dispositivo {ip} non trovato.")
    path, _tenant = config_analyzer._find_freshest_backup(ip, device.get("Group"))
    if not path:
        raise HTTPException(status_code=404, detail=f"Nessun backup trovato per {ip}.")
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            content = fh.read()
    except OSError:
        raise HTTPException(status_code=500, detail=f"Impossibile leggere il backup di {ip}.")
    return f"Running-config di {ip}:\n\n{config_analyzer.running_config(content)}"

def _assert_unredacted_allowed(allow_unredacted: bool, provider: str, base_url: str):
    """Rifiuta il flag 'allow_unredacted' su provider NON locali: le config
    non redatte possono raggiungere solo LLM locali fidati (fail-closed)."""
    if not allow_unredacted:
        return
    provider = (provider or "").strip().lower()
    if provider == "ollama" or (provider == "openai" and ai_assistant._is_local_base_url(base_url)):
        return
    raise HTTPException(
        status_code=400,
        detail="L'invio di configurazioni non redatte è consentito solo verso LLM locali "
               "(provider 'ollama' o endpoint OpenAI-compatible su host locale/privato)."
    )

@router.get("/api/ai/profiles", dependencies=[Depends(require_tab("tab-settings", "tab-provisioner"))])
def list_ai_profiles(current_user = Depends(require_admin)):
    """Elenca i profili di connessione AI salvati (chiavi API mascherate) e
    l'id del profilo attualmente attivo."""
    profiles, active = _get_ai_profiles_raw()
    return {"profiles": [_mask_ai_profile(p) for p in profiles], "active_profile": active}

@router.post("/api/ai/profiles", dependencies=[Depends(require_tab("tab-settings"))])
def create_ai_profile(payload: AiProfileSchema, current_user = Depends(require_unscoped_admin)):
    provider = payload.provider.strip().lower()
    if provider not in _AI_PROVIDERS:
        raise HTTPException(status_code=400, detail=f"Provider non supportato: '{provider}'.")
    if not payload.name.strip():
        raise HTTPException(status_code=400, detail="Il nome del profilo è obbligatorio.")
    _assert_unredacted_allowed(payload.allow_unredacted, provider, payload.base_url)
    profiles, active = _get_ai_profiles_raw()
    new_profile = {
        "id": uuid.uuid4().hex,
        "name": payload.name.strip(),
        "provider": provider,
        "model": payload.model.strip(),
        "base_url": payload.base_url.strip(),
        "api_key_enc": crypto_vault.encrypt_password(payload.api_key) if payload.api_key else "",
        "rate_limit_rpm": max(0, int(payload.rate_limit_rpm or 0)),
        "allow_unredacted": bool(payload.allow_unredacted),
        "context_budget_chars": max(0, int(payload.context_budget_chars or 0)),
    }
    profiles = profiles + [new_profile]
    if active is None:
        active = new_profile["id"]
    save_app_settings({"ai_profiles": profiles, "ai_active_profile": active})
    log_audit(f"Profilo AI '{new_profile['name']}' creato (provider='{provider}') dall'utente '{current_user.get('sub')}'.")
    return _mask_ai_profile(new_profile)

@router.put("/api/ai/profiles/{profile_id}", dependencies=[Depends(require_tab("tab-settings"))])
def update_ai_profile(profile_id: str, payload: AiProfileUpdateSchema, current_user = Depends(require_unscoped_admin)):
    profiles, active = _get_ai_profiles_raw()
    profile = _find_ai_profile(profiles, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Profilo AI non trovato.")
    if payload.name is not None:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Il nome del profilo è obbligatorio.")
        profile["name"] = name
    if payload.provider is not None:
        provider = payload.provider.strip().lower()
        if provider not in _AI_PROVIDERS:
            raise HTTPException(status_code=400, detail=f"Provider non supportato: '{provider}'.")
        profile["provider"] = provider
    if payload.model is not None:
        profile["model"] = payload.model.strip()
    if payload.base_url is not None:
        profile["base_url"] = payload.base_url.strip()
    if payload.rate_limit_rpm is not None:
        profile["rate_limit_rpm"] = max(0, int(payload.rate_limit_rpm or 0))
    if payload.context_budget_chars is not None:
        profile["context_budget_chars"] = max(0, int(payload.context_budget_chars or 0))
    # api_key=None -> mantiene quella già salvata; stringa vuota -> la rimuove.
    if payload.api_key is not None:
        profile["api_key_enc"] = crypto_vault.encrypt_password(payload.api_key) if payload.api_key else ""
    if payload.allow_unredacted is not None:
        profile["allow_unredacted"] = bool(payload.allow_unredacted)
    # Difesa in profondità: il flag non-redatto è valido solo su provider locali.
    _assert_unredacted_allowed(profile.get("allow_unredacted", False),
                               profile.get("provider", ""), profile.get("base_url", ""))
    save_app_settings({"ai_profiles": profiles, "ai_active_profile": active})
    log_audit(f"Profilo AI '{profile['name']}' aggiornato dall'utente '{current_user.get('sub')}'.")
    return _mask_ai_profile(profile)

@router.delete("/api/ai/profiles/{profile_id}", dependencies=[Depends(require_tab("tab-settings"))])
def delete_ai_profile(profile_id: str, current_user = Depends(require_unscoped_admin)):
    profiles, active = _get_ai_profiles_raw()
    profile = _find_ai_profile(profiles, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Profilo AI non trovato.")
    remaining = [p for p in profiles if p.get("id") != profile_id]
    if active == profile_id:
        active = remaining[0]["id"] if remaining else None
    save_app_settings({"ai_profiles": remaining, "ai_active_profile": active})
    log_audit(f"Profilo AI '{profile['name']}' eliminato dall'utente '{current_user.get('sub')}'.")
    return {"status": "success"}

@router.post("/api/ai/profiles/{profile_id}/activate", dependencies=[Depends(require_tab("tab-settings"))])
def activate_ai_profile(profile_id: str, current_user = Depends(require_unscoped_admin)):
    profiles, _active = _get_ai_profiles_raw()
    profile = _find_ai_profile(profiles, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Profilo AI non trovato.")
    save_app_settings({"ai_profiles": profiles, "ai_active_profile": profile_id})
    log_audit(f"Profilo AI attivo impostato su '{profile['name']}' dall'utente '{current_user.get('sub')}'.")
    return {"status": "success", "active_profile": profile_id}

@router.get("/api/ai/models", dependencies=[Depends(require_tab("tab-settings"))])
def list_ai_models(provider: Optional[str] = None, profile_id: Optional[str] = None,
                    current_user = Depends(require_unscoped_admin)):
    """Elenca i modelli disponibili che supportano la chat per un provider,
    cosi' l'admin puo' sceglierne uno valido invece di indovinare il nome a
    mano. Usa la API key/base_url del profilo indicato (``profile_id``) o di
    quello attivo se omesso; se anche ``provider`` è indicato ed è diverso dal
    provider del profilo, si tenta comunque con la chiave/base_url del
    profilo (utile per verificare un provider prima di salvarlo)."""
    profiles, active = _get_ai_profiles_raw()
    profile = _find_ai_profile(profiles, profile_id) or _find_ai_profile(profiles, active)
    prov = (provider or (profile.get("provider") if profile else "")).strip().lower()
    if not prov:
        raise HTTPException(status_code=400, detail="Nessun provider AI configurato.")
    # I modelli elencati devono appartenere al provider richiesto: se il
    # profilo selezionato usa un ALTRO provider, la sua chiave non è valida
    # per questo elenco; si preferisce un profilo che usi il provider giusto.
    if profile and (profile.get("provider") or "").strip().lower() != prov:
        match = next((p for p in profiles
                      if (p.get("provider") or "").strip().lower() == prov
                      and (p.get("api_key_enc") or prov == "ollama")), None)
        if match:
            profile = match
    api_key = crypto_vault.decrypt_password(profile.get("api_key_enc", "")) if profile and profile.get("api_key_enc") else None
    base_url = (profile.get("base_url") if profile else None) or None
    try:
        models = ai_assistant.list_models(prov, api_key=api_key, base_url=base_url)
    except ai_assistant.AiAssistantError as e:
        raise HTTPException(status_code=502, detail=str(e))
    return {"provider": prov, "models": models, "default_model": ai_assistant.get_default_model(prov)}

# --- Generazione configurazione per un NUOVO switch (AI) ---------------------

class AiGenerateConfigSchema(BaseModel):
    """Corpo per la generazione AI della config di un nuovo switch: o da un
    dispositivo template del tenant, o dai parametri comuni dell'ambiente."""
    tenant: str
    hostname: str
    mgmt_ip: str = ""
    template_ip: Optional[str] = None  # se valorizzato: usa la sua running-config come template
    notes: str = ""                    # richieste aggiuntive libere dell'utente
    profile_id: Optional[str] = None   # opzionale: ID del profilo AI da utilizzare

# Prefissi di comandi globali IOS considerati "parametri d'ambiente" comuni
# (servizi condivisi a livello di tenant: NTP, syslog, AAA, VTP, DNS, SNMP...).
_COMMON_GLOBAL_PREFIXES = (
    "vtp ", "ntp ", "logging ", "snmp-server ", "aaa ", "ip domain", "ip name-server",
    "ip default-gateway", "clock timezone", "clock summer-time", "spanning-tree ",
    "ip ssh ", "service ", "radius ", "tacacs ",
)

@backup_store.single_backup_walk()
def _tenant_common_parameters(tenant: str, current_user) -> str:
    """Distilla i parametri COMUNI dell'ambiente di rete di un tenant dai
    backup dei suoi dispositivi (VLAN, VTP, NTP, syslog, AAA, DNS, SNMP...):
    una riga globale è 'comune' se presente su almeno metà dei dispositivi
    analizzati. Blocco compatto, pensato per il budget di contesto AI."""
    import re
    devices = [d for d in inventory_manager.get_all_devices()
               if d.get('Group', '') == tenant]
    line_counts: Dict[str, int] = {}
    vlans: Dict[str, str] = {}
    mgmt_subnets = set()
    analyzed = 0
    for d in devices:
        ip = d.get('IP')
        if not ip:
            continue
        path, _t = config_analyzer._find_freshest_backup(ip, tenant)
        if not path:
            continue
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                lines = config_analyzer.running_config(fh.read())
                content_str = "\n".join(lines)
        except OSError:
            continue
        analyzed += 1
        for i, raw in enumerate(lines):
            s = raw.strip()
            low = s.lower()
            if any(low.startswith(p) for p in _COMMON_GLOBAL_PREFIXES) and not raw.startswith(' '):
                line_counts[s] = line_counts.get(s, 0) + 1
            m = re.match(r'vlan (\d+)\s*$', low)
            if m and not raw.startswith(' '):
                name = ""
                if i + 1 < len(lines) and lines[i + 1].strip().lower().startswith('name '):
                    name = lines[i + 1].strip()[5:]
                vlans.setdefault(m.group(1), name)
        m = re.search(r'^interface vlan\s*(\d+)\n(?:\s+.*\n)*?\s+ip address (\S+) (\S+)',
                      content_str, re.MULTILINE | re.IGNORECASE)
        if m:
            mgmt_subnets.add(f"VLAN {m.group(1)}: {m.group(2)} {m.group(3)}")
        if analyzed >= 15:  # cap: bastano pochi device per distillare i comuni
            break
    if analyzed == 0:
        raise HTTPException(status_code=404,
            detail=f"Nessun backup di configurazione disponibile per il tenant '{tenant}'.")
    threshold = max(1, (analyzed + 1) // 2)
    common = sorted(l for l, c in line_counts.items() if c >= threshold)
    out = [f"## Parametri comuni dell'ambiente tenant '{tenant}' (derivati da {analyzed} dispositivi)"]
    if vlans:
        out.append("VLAN in uso: " + ", ".join(
            f"{vid}{' (' + name + ')' if name else ''}" for vid, name in sorted(vlans.items(), key=lambda kv: int(kv[0]))))
    if mgmt_subnets:
        out.append("Subnet di management osservate: " + "; ".join(sorted(mgmt_subnets)))
    if common:
        out.append("Comandi globali comuni (presenti su almeno metà dei dispositivi):")
        out.extend(f"  {l}" for l in common[:120])
    return "\n".join(out)

@router.post("/api/ai/generate-config", dependencies=[Depends(require_tab("tab-provisioner"))])
def ai_generate_config(payload: AiGenerateConfigSchema, current_user = Depends(get_current_user)):
    """Genera con l'AI la configurazione proposta per un NUOVO switch del
    tenant: da un dispositivo template (running-config) oppure dai parametri
    comuni dell'ambiente. Il
    contesto rispetta il budget caratteri del modello."""
    if payload.profile_id:
        profiles, active_id = _get_ai_profiles_raw()
        profile = _find_ai_profile(profiles, payload.profile_id)
        if profile is None:
            raise HTTPException(status_code=400, detail="Profilo AI specificato non trovato.")
    else:
        profile = _get_active_ai_profile()
        if profile is None:
            raise HTTPException(status_code=400, detail="Nessun profilo AI configurato/attivo. Un amministratore deve crearne uno prima.")

    provider = profile.get("provider", "")
    api_key = crypto_vault.decrypt_password(profile.get("api_key_enc", "")) if profile.get("api_key_enc") else None
    if provider != "ollama" and not api_key:
        raise HTTPException(status_code=400, detail=f"API key non configurata per il profilo AI '{profile.get('name', 'selezionato')}'.")

    tenant = (payload.tenant or "").strip()
    hostname = (payload.hostname or "").strip()
    if not tenant or not hostname:
        raise HTTPException(status_code=400, detail="Tenant e hostname sono obbligatori.")
    assert_group_allowed(current_user, tenant)
    if tenant not in inventory_manager.get_all_groups():
        raise HTTPException(status_code=404, detail=f"Sede/tenant '{tenant}' non trovata.")

    if payload.template_ip:
        context = _device_running_config_context(payload.template_ip, current_user)
        source = f"la running-config del dispositivo template {payload.template_ip}"
    else:
        context = _tenant_common_parameters(tenant, current_user)
        source = "i parametri comuni dell'ambiente del tenant"

    request_lines = [f"- hostname: {hostname}"]
    if payload.mgmt_ip.strip():
        request_lines.append(f"- IP di management: {payload.mgmt_ip.strip()}")
    if payload.notes.strip():
        request_lines.append(f"- note aggiuntive: {payload.notes.strip()[:1000]}")

    question = (
        f"Genera la configurazione completa proposta per un NUOVO switch del tenant '{tenant}', "
        f"basandoti su {source}. Dati del nuovo switch:\n" + "\n".join(request_lines) + "\n"
        "Riusa i parametri d'ambiente comuni (VLAN, VTP, NTP, syslog, AAA, DNS, SNMP, subnet di management) "
        "adattandoli al nuovo dispositivo. Rispondi con UN solo blocco di codice contenente la configurazione "
        "completa, seguito da brevi note sulle scelte fatte. Non inventare credenziali: usa segnaposto espliciti."
    )

    budget = ai_assistant.context_char_budget(
        provider, profile.get("model"), profile.get("context_budget_chars", 0))
    context_blocks = ai_assistant.fit_context([context], budget, question=question)
    messages = [
        {"role": "system", "content": "\n\n".join(context_blocks)},
        {"role": "user", "content": question},
    ]
    try:
        reply = ai_assistant.chat(
            messages,
            provider=provider,
            model=profile.get("model") or None,
            api_key=api_key,
            base_url=profile.get("base_url") or None,
            rate_limit_rpm=profile.get("rate_limit_rpm", 0),
            allow_unredacted=bool(profile.get("allow_unredacted", False)),
        )
    except ai_assistant.RateLimitExceededError as e:
        raise HTTPException(status_code=429, detail=str(e))
    except ai_assistant.AiAssistantError as e:
        raise HTTPException(status_code=502, detail=str(e))
    log_audit(f"Config nuovo switch '{hostname}' (tenant '{tenant}') generata via AI dall'utente '{current_user.get('sub')}'.")
    return {"reply": reply, "provider": provider,
            "model": profile.get("model") or ai_assistant.get_default_model(provider),
            "profile_name": profile.get("name", "")}

