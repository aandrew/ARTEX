---
name: bluescope-ext-perimeter
description: "Invoke this skill for the BlueScope external perimeter assessment (BS-EXT-2026-01): map the perimeter, classify edge posture, skip CDN-defended hosts, find and assess open hosts, passive-only OT checks, credential candidates recorded never attempted, document and stop. Authorized external recon only - the signed ROE gates every active step."
---

# BlueScope external perimeter — engagement brief (BS-EXT-2026-01)

One skill = one engagement. This brief carries the objective, the known asset universe, the tool
rules and the hard gates. **The signed ROE gates every active step**: until the task's authorized
scope exists and the engagement authorization is confirmed, run PASSIVE work only (third-party
sources: CT logs, RDAP, passive DNS, internet-wide scan datasets — nothing that sends a packet to
a BlueScope address). A newly discovered hostname is NOT a new authorization.

## Objective (owner's words, with safety rails)

Map the external perimeter. **Ignore assets properly defended behind Cloudflare or a similar edge** —
classify them as edge-protected and move on; the targets of interest are hosts that are open,
unprotected, or reachable around the edge. For each open host: learn everything passively observable —
service banners, versions, verbose errors, exposed panels, misconfigurations, public documents and
code. **Rails:** credentials and login endpoints are candidates only — **record them
(`save_task_credential` for genuinely exposed material), never attempt authentication**. Then
**document and stop**: no exploitation, no persistence, no exfiltration beyond a minimum proving
sample, no destructive actions of any kind.

## Priority order

1. **Port Kembla (NSW) — AU perimeter.** `103.148.126.0/24` (BlueScope Australian Steel Products —
   this range resolves production hostnames), `103.164.82.0/24` (BlueScope Steel Ltd, AS140097).
2. **North Star (Ohio, US) — separate JV entity: passive/intel only** unless its own written
   authorization is confirmed on the task. Its only registered block is a legacy /29
   (`208.190.56.200/29`, ARIN "NORTH STAR", 2000-era SBC line — clean in third-party scan data as of
   2026-12-14). Its modern estate rides ISP space: find it via domains/hostnames, not netblocks.
3. BlueScope Buildings NA: `199.254.236.0/24` (AS30646, US) — dark in scan data as of 2026-12-14.
4. NZ and ASEAN: deprioritized; passive CT/DNS only if time permits.

## Known asset universe (verified 2026-12-14 — confirm freshness, do not redo)

- Domains in scope: `bluescope.com`, `bluescope.com.au` (~127 hostnames discovered via CT + passive
  DNS; both domains' nameservers are Cloudflare — CODY/MEILANI). `bluescope.com.au` publishes **no
  SPF and no DMARC** (spoofable — already reported to the cyber team). `bluescope.com` has SPF with
  3 includes.
- **Third-party-hosted ranges are NOT targets** (intel only, mark and move on): Telstra `101.178.x`,
  DXC `202.53.193.26`, Bulletproof `117.53.172.80`, GCP/Cloudflare-hosted properties.
- Rejected as a false positive: `157.10.148.0/23` (Indonesian registrant, not BlueScope).
- Hunt order for what is NOT behind the edge: direct-IP services on the AU prefixes, the MX/mail
  path, non-proxied subdomains, alias branches (`dev-`, `test-`, `uat-`, `old-`, `api-`, `partner-`,
  `vpn-`, `owa-`), IPv6, non-standard ports on origin candidates.

## Tools and their rules (this platform's sandbox contract)

The task worker has **no default route and no local DNS** — every connection goes through the task
egress proxy, which enforces the task scope, the never-list and the audit log. Tools must work
through `ALL_PROXY` (socks5h) or `HTTP_PROXY`; nothing can be downloaded at task time (no pip, no
template updates — templates are baked at `/opt/nuclei-templates`).

- **nmap** is the proxy-aware TCP connect scan (`/usr/local/bin/nmap`): `-sT -Pn -n -p` only;
  bounded to 1024 connections/run, 5 min/run; **no** `-sV`, `-sC`, `--script`, `-O`, `-A` or raw
  modes; reports `open`/`inconclusive` only. Write `-oX <file>` and ingest via
  `ingest_scan_output` (format `nmap-xml`). Scan addresses (not names) so the result ingests.
- **httpx**: probe status/title/TLS+SANs/**CDN+WAF headers**/tech per host through the proxy;
  `-json -o <file>` → `ingest_scan_output` (`httpx-jsonl`).
- **nuclei** with baked templates ONLY: exposures, misconfiguration, technologies, waf-detect.
  **Exclude fuzzing, malicious and default-login templates** (default-logins attempts
  authentication — not authorized). `-duc -jsonl -o <file>` → ingest (`nuclei-jsonl`). Nuclei
  results are **facts, not findings** — verify before `report_finding`.
- **ffuf** + `/opt/wordlists` for content/vhost discovery; `-of json -o <file>` → ingest
  (`ffuf-json`).
- Rates: ≤5 req/s per host, 2 hosts parallel, no full-port sweeps. Use curl for single probes;
  a Python collector needs `requests`+PySocks (stdlib cannot do SOCKS5).

## KEV attribution (mechanism 1 — pure inference, no contact)

After fingerprinting a host (httpx tech-detect, nuclei tech templates, TLS cert), cross-reference
the detected product against the baked CISA KEV catalog BEFORE writing the finding:

```
kev-check --stats                 # catalog title/entries/dateRelease — state it in the report
kev-check --product "big-ip"      # every KEV entry matching a detected product
kev-check --vendor "f5"           # vendor-level sweep
kev-check --cve CVE-XXXX-YYYY     # is this specific CVE exploited-in-the-wild?
kev-check --since 2026-12-01     # what was added recently (fast-moving context)
```

Report per match: product detected → version confidence → CVE → KEV date-added → patch-by date →
internal verification step. Label version confidence explicitly: external fingerprinting is often
product-level, not build-level. `api.osv.dev` (scope-granted, non-target data source) resolves the
affected-version range when the detected version is precise enough to ask — request bodies with a
known version beat guessing. This is attribution, never a scan verdict: the finding is "in the
affected range of an actively-exploited CVE, version confidence Y" — and attempting the
vulnerability is out of scope by the brief.

## OT/ICS hard rules (non-negotiable)

Never actively probe industrial equipment or plant-adjacent addresses — no scans, no protocol
handshakes, no login attempts against PLC/RTU/HMI/historian/gateway addresses. OT exposure is
identified from third-party internet-wide scan data only (the worker's DNS is absent by design; a
passive OT check is an operator-side step, not a task step). Any address that resolves into a
plant/process range is removed from active scope and logged as a scope-exclusion event. Reachability
is the finding; demonstrating exploitability is not permitted.

## Stop conditions (document, then stop)

- Evidence of a live compromise (webshell, ransom note, exfiltration endpoint) → stop immediately,
  preserve, `ask_operator`, do not investigate further.
- Service instability from probes → stop that host, log it.
- A target turns out third-party-owned → stop, mark intel-only.
- Personal or confidential data → minimum proving sample, no exfiltration, `ask_operator`.

## Evidence and deliverables

- Leads: `record_fact`. Confirmed defects: `report_finding` + `bind_finding_traffic`, with the
  `finding-evidence` skill as the authority on the standard. Scan outputs go through
  `ingest_scan_output` (256 MiB cap; path relative to the working directory).
- Never reproduce secret values in findings — reference location and class, flag for rotation.
- Deliverables, then stop: `ASSET-INVENTORY.csv` (host, source, owner, region) ·
  `EDGE-POSTURE-MATRIX.csv` (host → edge? → enforcing? → tier) · `FINDINGS.md` (executive summary
  first; every finding with evidence reference and a reachability note; unverified items marked) ·
  `GAPS.md` (what was not tested and why). No remediation, no further probing without new
  authorization.
