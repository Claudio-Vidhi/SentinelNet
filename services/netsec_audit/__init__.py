# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""services/netsec_audit — motore di compliance di rete.

Valuta una configurazione contro benchmark reali:
  - CIS Fortinet FortiGate Benchmark v1.0.1
  - CIS Cisco IOS XE 17.x Benchmark v2.2.1
  - NIST SP 800-53 Rev. 5 (SC-7, SC-8, SC-13, AC-7, AC-12, AC-17, AU-2/8/12, IA-5)
  - PCI-DSS v4.0 (requisiti 1.2, 1.3, 2.2, 4.2, 5.2, 8.3, 10.2, 10.3, 10.6)

Ogni verdetto nasce da una valutazione sulla configurazione PARSATA e, quando
non e' PASS, cita la riga esatta che lo motiva.

Le due famiglie di apparati hanno grammatiche di configurazione diverse, quindi
il motore riconosce il vendor PRIMA di scegliere il parser e le regole: dare in
pasto una running-config Cisco al parser FortiOS produrrebbe zero record e un
audit interamente UNKNOWN, cioe' un risultato che sembra un esito ma non lo e'.

Questo modulo e' anche l'unico punto in cui l'audit diventa testo: le regole
restituiscono chiavi, qui si sceglie la lingua. Un report si consegna, e la
lingua in cui va consegnato non e' necessariamente quella con cui l'operatore
sta lavorando — per questo ``lang`` e' un parametro, non una preferenza globale.
"""

from typing import Any, Dict, List, Optional

from fw_analyzers.panos import as_set
from services.fortigate_hw_profiles import profile_to_dict, resolve_profile

from .benchmarks import (BENCHMARK_GROUPS, BENCHMARK_TITLES, BENCHMARKS, FORTIOS,
                         IOS, JUNOS, LINUX, NXOS, OT_SWITCH, PANOS, cis_for)
from .guidance import guidance_for
from .ios_parser import parse_ios
from .linux_parser import parse_linux
from .messages import DEFAULT_LANG, LANGS, normalize_lang, render
from .model import UNKNOWN, RuleOutcome, score_rules
from .multivendor_parser import parse_multivendor
from .parser import ParsedConfig, parse_with_lines
from .vdom_scopes import evaluate as vdom_evaluate
from .vdom_scopes import same_detail, split_vdoms

__all__ = ["run_netsec_audit", "detect_vendor", "BENCHMARKS",
           "BENCHMARK_TITLES", "BENCHMARK_GROUPS", "FORTIOS", "IOS", "LINUX",
           "PANOS", "JUNOS", "NXOS", "OT_SWITCH", "LANGS"]

# "cis" is not a benchmark of its own: it picks the per-product CIS benchmark
# of the platform found in the configuration (see ``run_netsec_audit``).
_DEFAULT_BENCHMARK = "cis"

# Marcatori cercati riga per riga. Sono strutturali (parole chiave della
# grammatica), non descrittivi: un commento che nomina "fortigate" dentro una
# config Cisco non deve spostare il verdetto.
_FORTIOS_MARKERS = ("config system global", "config firewall policy",
                    "config system interface", "#config-version=",
                    "config vdom", "config system admin")
_IOS_MARKERS = ("line vty", "line con 0", "interface gigabitethernet",
                "ip http server", "aaa new-model", "boot system flash",
                "service password-encryption", "interface vlan")
_PANOS_MARKERS = ("set deviceconfig ", "set rulebase security ",
                  "set network virtual-router ", "<rulebase>", "<virtual-router>")
_JUNOS_MARKERS = ("set system host-name ", "set security zones ",
                  "set security policies ", "set routing-options static ")
_NXOS_MARKERS = ("feature vpc", "feature lacp", "vpc domain ", "vrf context ")
_OT_MARKERS = ("! siemens scalance", "! moxa ", "! hirschmann ", "! westermo ")
# I marcatori Linux sono i separatori che l'artefatto di backup si scrive da
# solo (``drivers/linux.py``): non si indovina una grammatica, si riconosce un
# formato che abbiamo generato noi.
_LINUX_MARKERS = ("--- /etc/ssh/sshd_config ---", "--- /etc/login.defs ---",
                  "--- /etc/fstab ---", "--- /etc/os-release ---",
                  "--- /etc/sysctl.conf ---")


def detect_vendor(config_text: Optional[str]) -> Optional[str]:
    """Vendor riconosciuto, o ``None`` se il testo non e' attribuibile.

    Conta i marcatori invece di fermarsi al primo: un backup puo' contenere
    piu' grammatiche (un file concatenato, un incolla parziale) e in quel caso
    vince la piu' rappresentata.
    """
    if not config_text:
        return None
    low = config_text.lower()
    counts = ((FORTIOS, sum(low.count(m) for m in _FORTIOS_MARKERS)),
              (PANOS, sum(low.count(m) for m in _PANOS_MARKERS)),
              (JUNOS, sum(low.count(m) for m in _JUNOS_MARKERS)),
              (NXOS, sum(low.count(m) for m in _NXOS_MARKERS)),
              (OT_SWITCH, sum(low.count(m) for m in _OT_MARKERS)),
              (IOS, sum(low.count(m) for m in _IOS_MARKERS)),
              (LINUX, sum(low.count(m) for m in _LINUX_MARKERS)))
    vendor, best = max(counts, key=lambda vc: vc[1])
    return vendor if best else None


def _localized(value: Any, lang: str) -> str:
    """Campo che puo' essere una stringa (comando CLI) o un dizionario per lingua.

    I comandi CLI non si traducono e restano stringhe; solo i testi discorsivi
    sono dizionari. Distinguere qui evita di duplicare in due lingue centinaia
    di righe di ``config system global / set ...`` identiche.
    """
    if isinstance(value, dict):
        return value.get(lang) or value.get(DEFAULT_LANG) or ""
    return value or ""


def _render_evidence(outcome: RuleOutcome, lang: str) -> List[Dict[str, Any]]:
    out = []
    for e in outcome.evidence:
        text = (render(e.message, lang, e.params) if e.message else e.text)
        out.append({"line": e.line, "text": text, "context": e.context})
    return out


def _vdom_detail(verdict: List[Any], n_scopes: int, lang: str) -> str:
    """Detail of a folded multi-VDOM outcome: plain when every VDOM says the
    same thing, otherwise prefixed with the VDOM(s) that carry the verdict."""
    if same_detail(verdict):
        _vd, o = verdict[0]
        text = render(o.message, lang, o.params)
        if len(verdict) == n_scopes:
            return text
        return f"[{', '.join(vd for vd, _o in verdict)}] {text}"
    return " · ".join(f"[{vd}] {render(o.message, lang, o.params)}" for vd, o in verdict)


def run_netsec_audit(config_text: Optional[str] = None,
                     device_name: Optional[str] = None,
                     benchmark: str = _DEFAULT_BENCHMARK,
                     lang: str = DEFAULT_LANG) -> Dict[str, Any]:
    """Valuta ``config_text`` contro il benchmark richiesto, nella lingua data."""
    code = normalize_lang(lang)

    config_text = as_set(config_text)
    vendor = detect_vendor(config_text)
    key = (benchmark or _DEFAULT_BENCHMARK).lower().strip()
    if key not in BENCHMARKS:
        key = cis_for(vendor)
    # Vendor non riconosciuto: si tenta comunque FortiOS, che e' la piattaforma
    # storica di questo motore, ma il payload lo dichiara e la UI puo' dirlo.
    cfg: Any
    if vendor == IOS:
        cfg = parse_ios(config_text)
    elif vendor == LINUX:
        cfg = parse_linux(config_text)
    elif vendor in (PANOS, JUNOS, NXOS, OT_SWITCH):
        cfg = parse_multivendor(config_text, vendor)
    else:
        cfg = parse_with_lines(config_text)
    # Multi-VDOM FortiOS backup: every rule runs once per VDOM (global +
    # that VDOM) and the outcomes are folded, see vdom_scopes. [] otherwise.
    scopes = split_vdoms(cfg) if isinstance(cfg, ParsedConfig) else []
    device = device_name or "-"

    applicable = [t for t in BENCHMARKS[key]
                  if t["vendor"] == (vendor or FORTIOS)]

    # Diverse regole trattano l'assenza di un blocco come la violazione stessa
    # (nessun DNS, nessun NTP, nessun syslog): lettura corretta su una
    # configurazione reale, sbagliata su un testo vuoto o illeggibile, dove
    # l'assenza non dice nulla dell'apparato. Il caso "niente da valutare" si
    # decide qui una volta sola, invece di ripeterlo in ogni regola.
    parsed_anything = bool(getattr(cfg, "records", None)
                           or getattr(cfg, "lines", None))
    nothing = RuleOutcome(UNKNOWN, "engine.nothing_to_assess")

    evaluated: List[Dict[str, Any]] = []
    for tmpl in applicable:
        check = tmpl["check"]
        if scopes:
            outcome, verdict = vdom_evaluate(check, scopes)
            detail = _vdom_detail(verdict, len(scopes), code)
        else:
            outcome = check(cfg) if parsed_anything else nothing
            detail = render(outcome.message, code, outcome.params)
        evaluated.append({
            "id": tmpl["id"],
            "title": _localized(tmpl["title"], code),
            "severity": tmpl["severity"],
            "category": tmpl["category"],
            "vendor": tmpl["vendor"],
            "ref": tmpl["ref"],
            "level": tmpl["level"],
            "automated": tmpl["automated"],
            "audit": tmpl["audit"],
            "status": outcome.status,
            "device": device,
            "detail": detail,
            "remediation": _localized(tmpl["remediation"], code),
            # Perche' l'impostazione dovrebbe essere in un certo modo, cosa
            # comporta cambiarla e qual e' il default di fabbrica. Dizionario
            # vuoto se il controllo non ha ancora una voce di guida.
            "guidance": guidance_for(check.__name__, code),
            "evidence": _render_evidence(outcome, code),
        })

    score, summary = score_rules(evaluated)
    # A benchmark with no rule for this platform (CIS FortiGate on a Cisco
    # config, NIST on a Linux host) yields an empty matrix that looks like
    # "nothing to report". Name the benchmark that does apply instead.
    suggested = cis_for(vendor) if (vendor and not applicable) else None
    hw_profile = (
        profile_to_dict(resolve_profile(*getattr(cfg, "header", ("", ""))), code)
        if (vendor or FORTIOS) == FORTIOS
        else None
    )
    result: Dict[str, Any] = {
        "benchmark": key,
        "benchmark_title": BENCHMARK_TITLES.get(key, key.upper()),
        "lang": code,
        "vendor": vendor,
        "suggested_benchmark": suggested,
        "hardware_profile": hw_profile,
        "score": score,
        "summary": summary,
        "rules": evaluated,
        # FUORI dal punteggio, deliberatamente. "La regola 20 e' coperta dalla
        # 10" e' un difetto reale, ma non e' un controllo CIS: inventargli un
        # id di benchmark per farlo entrare nel conteggio falserebbe la
        # percentuale di conformita', che e' l'unica cosa per cui questo
        # report viene consegnato. Sta nel documento, non nel voto.
        "policy_defects": _policy_defects(config_text, vendor),
    }
    # Only on a multi-VDOM backup: a single-VDOM result keeps its old shape.
    if scopes:
        result["vdoms"] = [vd for vd, _cfg in scopes]
    return result


def _policy_defects(config_text: Optional[str],
                    vendor: Optional[str]) -> List[Dict[str, Any]]:
    """Regole che non possono mai scattare, dal motore di ``policy_test``.

    Non e' una regola di benchmark e non tocca il punteggio: vedi il commento
    su ``policy_defects``. Tollerante come il resto del motore, perche' un
    extra non deve far fallire un audit che senza di lui funzionerebbe.
    """
    if not config_text or vendor == LINUX:
        return []
    from ai import config_analyzer
    cfg_map = {
        IOS: "ios",
        NXOS: "nxos",
        OT_SWITCH: "ot_switch",
        PANOS: "panos",
        JUNOS: "junos",
    }
    return config_analyzer.policy_findings(config_text, cfg_map.get(vendor or FORTIOS, "fortios"))
