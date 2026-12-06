<div align="center">

# ReportCraft

**100% Client-Side HTTP Sanitizer, Pre-Triage Anti-Slop Auditor & 5-Platform Report Builder**

[![Privacy](https://img.shields.io/badge/Privacy-100%25_Client--Side-111827?style=for-the-badge)](#privacy-architecture)
[![Zero Deps](https://img.shields.io/badge/Build-Zero_Dependencies-10B981?style=for-the-badge)](#run-locally)
[![Engine](https://img.shields.io/badge/Engine-bug--slop_Rules-D97706?style=for-the-badge)](https://github.com/riomulyadi/bug-slop)
[![License: MIT](https://img.shields.io/badge/License-MIT-2563EB?style=for-the-badge)](./LICENSE)

*Sanitize Burp Suite HTTP traffic, catch Web/API false positives & AI slop before submitting, and build clean Markdown reports — without a single byte leaving your browser.*

</div>

---

## Features

1. **Sanitize HTTP & cURL:** Paste raw HTTP requests/responses from Burp Suite → automatically redacts JWTs, `Authorization: Bearer/Basic` tokens, `Cookie` / `Set-Cookie` values (preserving cookie names), API keys (`AKIA...`, `sk_live_...`, `ghp_...`, `X-Api-Key`), emails, hostnames, and private IPs — plus generates a clean minimal `cURL` PoC.
2. **Pre-Triage Anti-Slop Auditor (`bug-slop` Web Engine):** Runs deterministic checks ported from [`riomulyadi/bug-slop`](https://github.com/riomulyadi/bug-slop) across **HackerOne, Google VRP, Microsoft MSRC, Apple Security Bounty, and VDP Indonesia** profiles: catches soft-200 JSON errors, single-account BOLA claims, wildcard CORS traps, blind webhook SSRF noise, AI-slop prose, and unredacted secrets (with 1-click Auto-Redact + Undo).
3. **5-Platform Report Builder:** Structured form generating clean, triager-ready Markdown reports with automatic HTTP redaction, 1-click copy, `.md` download, and direct handoff to the Auditor tab.
4. **Bilingual UI (ID / EN):** Instant interface switcher (`ID` / `EN`) with URL-synced state (`?tab=...&platform=...&lang=...`).

---

## Privacy Architecture

- **Zero backend servers.**
- **Zero external CDNs, analytics, or font trackers.**
- Open **Browser DevTools → Network** while pasting any HTTP log: you will see **0 outbound requests**.

---

## Run Locally or Deploy Free

Because ReportCraft uses pure HTML, CSS, and native ES Modules with zero build tooling:

```bash
# Run locally with Python (or any static server)
python -m http.server 8080
# Open http://localhost:8080
```

### Free 1-Click Static Hosting
- **GitHub Pages:** Settings → Pages → Source: `Deploy from a branch` (`main` / `/ (root)`) → live at `https://riomulyadi.github.io/reportcraft/`
- **Cloudflare Pages / Vercel:** Connect the repository with no build command and output directory `.`

---

## Author & Companion Resources

Built by **Rio Mulyadi Pulungan** ([@riomulyadi](https://github.com/riomulyadi)) — Web & API Bug Bounty Hunter since 2019.

- Free 100% Client-Side Attack Surface Mapper & Role Matrix: [**APIScope**](https://riomulyadi.github.io/apiscope/) ([`riomulyadi/apiscope`](https://github.com/riomulyadi/apiscope))
- Open-Source AI Agent Skill: [`riomulyadi/bug-slop`](https://github.com/riomulyadi/bug-slop) (`npx skills add riomulyadi/bug-slop`)
- Free Web API Field Checklist, Pro Report/Triage Kit & Flagship Field Manual (Notion OS + PDF): [lynk.id/rioncool22](https://lynk.id/rioncool22)
