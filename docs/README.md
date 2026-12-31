# SentinelNet Documentation

Documentation explains **why**; the code shows **how**. Where a decision is
already argued in a module docstring, this folder links to it instead of
copying it.

All documentation is in English. (Code convention: bilingual `it`/`en` UI strings
via `static/js/i18n.js`, Italian for backend logs and user-facing errors,
English for identifiers, and English for new or rewritten comments while leaving
legacy Italian comments untouched — see [CONTRIBUTING.md](../CONTRIBUTING.md) §1.)

## Reading paths

**I'm new here** → [principles.md](principles.md) →
[architecture.md](architecture.md) → [development.md](development.md)

**I need to install or run it** → [../README.md](../README.md) →
[operations.md](operations.md) → [hardening.md](hardening.md)

**I'm working on observability** → [architecture.md](architecture.md) →
[collectors.md](collectors.md) → [live-flows-and-siem.md](live-flows-and-siem.md)

**I need to know why a choice was made** → [adr/](adr/)

## Index

### Design

| Document | Contents |
|---|---|
| [principles.md](principles.md) | Engineering principles every module is measured against |
| [architecture.md](architecture.md) | Data pipeline end to end, event model, module map |
| [adr/](adr/) | Architecture Decision Records — one decision per file |
| [roadmap.md](roadmap.md) | What isn't built yet and why, in priority order |
| [plans/](plans/) | Design notes of single features (IP investigation phases A-E, Batfish cross-check); each states its status and release at the top |

### Subsystems

| Document | Contents |
|---|---|
| [collectors.md](collectors.md) | Sources: syslog, FortiGate REST, SNMP (with interface error counters), Linux health, probe agents |
| [server-collection.md](server-collection.md) | Linux hosts: what the backup collects, which view each command feeds, what needs sudo |
| [windows-collection.md](windows-collection.md) | Windows hosts over SSH: why not WinRM, why the artefact is pipe-delimited, what each section feeds |
| [live-flows-and-siem.md](live-flows-and-siem.md) | The Traffic tab and its syslog search in depth: ingest, endpoints, frontend, past mistakes |
| [probes.md](probes.md) | Multi-site: Direct (central server) and probe agent, deployment, CLI relay |
| [organizations-locations.md](organizations-locations.md) | Organizations and their physical locations: vocabulary, where subnets live, `inventory.db` storage, boundaries, upgrade migrations, per-location CSV import |
| [network-blueprint.md](network-blueprint.md) | Network Blueprint: expected network per organization (locations, links, gateways), drafts, revisions and restore, presets, deterministic checks against observed routes, ARP and IPsec tunnels, assistant (from text, from config backups, from MCP) |

### Operations

| Document | Contents |
|---|---|
| [operations.md](operations.md) | Runbook: paths, logs, metrics, retention, symptoms and causes (incl. notifications, scheduled triage, Fedora/RHEL systemd & SELinux), backup |
| [ubuntu-agent-install.md](ubuntu-agent-install.md) | Ubuntu Server 24.04 LTS: step-by-step Probe Agent deployment, token auth, systemd |
| [provisioning-tutorial.md](provisioning-tutorial.md) | Day-0 walkthrough: generate a Cisco switch config, push it via SSH or console, and what to do when it fails |
| [hardening.md](hardening.md) | TLS, reverse proxy, session cookie, listener exposure, MCP least privilege, roles/tenants/tab permissions |
| [demo.md](demo.md) | Demo mode: synthetic workspace, how to start/exit it in the app or with the dev launcher, what is seeded, screens to check |
| [data-protection.md](data-protection.md) | What personal data is stored, where, for how long, and what the operator has to decide |

### Building

| Document | Contents |
|---|---|
| [development.md](development.md) | Layout, tests, type checking, build, pre-commit checklist |
| [../DESIGN.md](../DESIGN.md) | UI design language (mimic panel): palette, typography, component rules — root-level authority, supersedes the old docs/design-system.md |
| [reference/](reference/) | External vendor documentation, distilled |

## Maintenance rule

A document that is no longer true gets corrected or deleted, never left in
place: stale documentation leads to wrong decisions with more confidence than
missing documentation. When a change invalidates a line here, the change isn't
finished.

Superseded documents are removed rather than archived — `git log` is the
archive.
