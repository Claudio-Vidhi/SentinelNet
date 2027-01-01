# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""i18n coverage report for static/js and the dashboard template (plan Phase 3
item 13).

Bilingual copy is mandatory (CONTRIBUTING §1), but three mechanisms coexist:
the i18n.js dictionary, JS lookups, and inline `currentLang === 'en' ? ...`
ternaries — plus modules with hardcoded Italian only. With that mix the EN
coverage is structurally unknowable without tooling; this script is the
tooling. Report-only by default; --strict exits 1 for CI-style gating.

Usage:  uv run python scripts/check_i18n_coverage.py [--strict]
"""
import ast
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JS_DIR = ROOT / "static" / "js"
DASHBOARD = ROOT / "templates" / "dashboard.html"

# The dictionary itself is exempt: it IS the translation store.
EXEMPT = {"i18n.js"}

# Only a ternary that carries a STRING is a missing translation: the ones
# picking between two fields of a metadata object (m.en / m.it) are the
# dictionary done differently, not copy hidden in the code.
TERNARY_RE = re.compile(r"""currentLang\s*===\s*'en'\s*\?\s*[`'"(]""")
# Same thing written through the local flag (const en = currentLang === 'en'):
# it hid 204 ternaries from the first version of this report, which is exactly
# how a monolingual string survives a coverage check.
FLAG_TERNARY_RE = re.compile(r"(?<![\w.])en\s*\?\s*[`'\"]")
FLAG_DECL_RE = re.compile(r"const\s+en\s*=\s*currentLang\s*===\s*'en'")
# alert()/confirm() with Italian text: accented vowels or frequent Italian
# UI words. Line-bounded on purpose (no DOTALL) so one alert cannot drag in
# the whole file. Heuristic on purpose — a false positive costs a look, a
# missed string costs a monolingual tab in production.
ITALIAN_RE = re.compile(
    r"\b(?:alert|confirm|uiAlert|uiConfirm|uiPrompt)\s*\(\s*[`'\"`][^`'\"\n]*?"
    r"(?:[àèéìòù]|[Ee]rrore|[Ii]mpossibile|salvat[oa]|eliminazione|"
    r"[Aa]ttenzione|[Cc]onferma|[Nn]essun[oa]|[Oo]perazione|riuscit[oa])"
)

# Markup built in JS and the template itself. The alert/confirm rule above
# stayed at zero while whole panels were Italian-only.
# ponytail: a word list, not language detection. A missed string means adding
# its word here.
ITALIAN_WORD_RE = re.compile(
    r"[àèéìòù]|\b(?:(?i:cerca|salva|nessun[oa]?|errore|annulla|elimina|chiudi|"
    r"aggiorna|caricamento|dispositiv[oi]|apparat[oi]|dell[aoe]|degli|sono|"
    r"oppure|seleziona|conferma|configurazione|impossibile|avvia|naviga|vuoto|"
    r"anteprima|sonda|porta|porte|intervallo|leggi|invia|stato|modifica|"
    r"aggiungi|esito|nome|tutt[ie]|filtra|apri|mostra|nascondi|scegli|scarica|"
    r"esporta|importa|inserisci|gestione|riavvia|regola|domand[ae]|clienti?|"
    r"azion[ei]|cronologia|storico|relazione|disabilita|visualizzazione)|"
    r"per|non|del|di|da|il|una?)\b|\bes\. ")
# Visible text between tags, name-giving attributes, text set from JS.
JS_VISIBLE_RE = re.compile(
    r""">([^<>`${}=;]*[^\W\d_][^<>`${}=;]*)(?=<|\$\{|$)"""
    r"""|\b(?:title|placeholder|aria-label)="([^"$]+)"""
    r"""|(?:textContent|innerText|innerHTML)\s*=\s*['"`]([^'"`<]+)"""
    r"""|\b(?:showToast|alert|confirm|uiAlert|uiConfirm|uiPrompt)\(\s*['"`]([^'"`]+)""")
# Served inside the exported report, where the dictionary does not exist.
STANDALONE = {"report-paginate.js"}
VOID_TAGS = {"input", "br", "img", "hr", "meta", "link", "source", "col", "wbr"}


def italian_markup(text: str):
    """Italian visible strings built in JS, one per hit, as 'line: string'.

    data-i18n is no excuse here: it is applied on a language switch, so markup
    injected later keeps whatever text it was built with."""
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        line = re.sub(r"[;{]\s*//.*$", "", line)
        if line.lstrip().startswith(("//", "*", "/*", "<!--")):
            continue
        for m in JS_VISIBLE_RE.finditer(line):
            s = next(g for g in m.groups() if g is not None).strip()
            if ITALIAN_WORD_RE.search(s):
                out.append(f"{no}: {s[:70]}")
    return out


class _TemplateScan(HTMLParser):
    """Italian text and attributes with no data-i18n key to translate them."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.hits = []

    def _hit(self, s):
        self.hits.append(f"{self.getpos()[0]}: {s[:70]}")

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        for name in ("placeholder", "title", "aria-label"):
            v = d.get(name) or ""
            if f"data-i18n-{name}" not in d and ITALIAN_WORD_RE.search(v):
                self._hit(f'{name}="{v}"')
        if tag not in VOID_TAGS:
            self.stack.append((tag, "data-i18n" in d))

    def handle_endtag(self, tag):
        while self.stack and self.stack.pop()[0] != tag:
            pass

    def handle_data(self, data):
        s = " ".join(data.split())
        if (s and ITALIAN_WORD_RE.search(s) and not any(k for _, k in self.stack)
                and not (self.stack and self.stack[-1][0] in ("script", "style"))):
            self._hit(s)


def scan_template(html: str):
    p = _TemplateScan()
    p.feed(html)
    return p.hits


# What the server writes in Italian needs its English in core/server_texts.py.
SERVER_DIRS = ("ai", "collectors", "core", "drivers", "fw_analyzers", "observability",
               "redundancy", "routers", "security", "services")
SERVER_FIELDS = {"error", "message", "detail", "warning", "note", "reason", "hint", "msg"}
SERVER_ITALIAN_RE = re.compile(
    r"[àèéìòù]|\b(?:non|del|della|dello|dei|delle|degli|per|gli|una?|e'|con|di|nel|nella|sono|"
    r"gia'|deve|obbligatori[oa]|nessun[oa]?|impossibile|errore|trovat[oa]|apparato|dispositivo|"
    r"utente|mancante|mancanti|scadut[oa]|sonda|sede|sedi|negat[oa]|permessi|configurazione|"
    r"inesistente|sconosciut[oaie]|fallit[oa]|troppo|troppi|troppe|massimo)\b", re.I)
SERVER_ENGLISH_RE = re.compile(
    r"\b(?:the|is|not|of|for|with|must|already|found|failed|cannot|only|this|and|are|invalid|"
    r"required|missing|unknown)\b", re.I)


def _template(node):
    """The sentence of an expression, with {} where a value goes. None: not text."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(str(v.value) if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _template(node.left), _template(node.right)
        if left is None and right is None:
            return None
        return ("{}" if left is None else left) + ("{}" if right is None else right)
    return None


def server_texts_missing(source: str, known):
    """Italian sentences raised or returned by a server module with no English."""
    out = []
    for node in ast.walk(ast.parse(source)):
        values = []
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
            values = list(node.exc.args) + [k.value for k in node.exc.keywords if k.arg in SERVER_FIELDS]
        elif isinstance(node, ast.Dict):
            values = [v for k, v in zip(node.keys, node.values)
                      if isinstance(k, ast.Constant) and k.value in SERVER_FIELDS]
        for value in values:
            for one in ([value.body, value.orelse] if isinstance(value, ast.IfExp) else [value]):
                text = _template(one)
                if (text and text not in known and len(SERVER_ITALIAN_RE.findall(text))
                        > len(SERVER_ENGLISH_RE.findall(text))):
                    out.append(f"{one.lineno}: {text[:90]}")
    return out


def scan_server():
    sys.path.insert(0, str(ROOT))
    from core.server_texts import EN
    return [f"{p.relative_to(ROOT).as_posix()}:{h}" for d in SERVER_DIRS
            for p in sorted((ROOT / d).rglob("*.py"))
            for h in server_texts_missing(p.read_text(encoding="utf-8"), EN)]


def scan_file(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    flag = len(FLAG_TERNARY_RE.findall(text)) if FLAG_DECL_RE.search(text) else 0
    return {
        "ternaries": len(TERNARY_RE.findall(text)) + flag,
        "italian_alerts": len(ITALIAN_RE.findall(text)),
    }


def main(argv) -> int:
    strict = "--strict" in argv
    if not JS_DIR.is_dir():
        print(f"static/js non trovata sotto {ROOT}")
        return 1

    total_ternaries = 0
    total_italian = 0
    offenders = []
    untranslated = [f"{DASHBOARD.name}:{h}" for h in
                    scan_template(DASHBOARD.read_text(encoding="utf-8"))]
    for path in sorted(JS_DIR.glob("*.js")):
        if path.name in EXEMPT:
            continue
        counts = scan_file(path)
        if path.name not in STANDALONE:
            untranslated += [f"{path.name}:{h}" for h in
                             italian_markup(path.read_text(encoding="utf-8"))]
        total_ternaries += counts["ternaries"]
        total_italian += counts["italian_alerts"]
        if counts["ternaries"] or counts["italian_alerts"]:
            offenders.append((path.name, counts))

    print(f"File scansionati: {len(list(JS_DIR.glob('*.js'))) - len(EXEMPT)}")
    print(f"Ternarie inline 'currentLang === en ?': {total_ternaries}")
    print(f"alert/confirm con testo italiano hardcoded: {total_italian}")
    print(f"Testo italiano visibile fuori dal dizionario: {len(untranslated)}")
    for hit in untranslated:
        print(f"  {hit}")
    server = scan_server()
    print(f"Messaggi del server senza inglese (core/server_texts.py): {len(server)}")
    for hit in server:
        print(f"  {hit}")
    if offenders:
        print("\nPer file:")
        for name, counts in offenders:
            print(f"  {name}: ternarie={counts['ternaries']} "
                  f"italian_alert={counts['italian_alerts']}")
        print("\nObiettivo: zero ternarie inline e zero alert hardcoded — "
              "ogni stringa passa dal dizionario i18n.js (it + en).")
    elif not untranslated and not server:
        print("Copertura completa: nessuna stringa fuori dal dizionario.")

    if strict and (offenders or untranslated or server):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
