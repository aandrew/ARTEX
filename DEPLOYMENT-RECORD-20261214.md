# DEPLOYMENT RECORD — artex-main stack (artex + artex-runner)

**Deployed:** 2026-12-14 (Sydney), during the weekly container CVE sweep.
**Operator:** Hermes agent, at the user's instruction ("patch all high and critical, rebuild, verify, rescan").

## What changed

| Service | Before | After | Image ID |
|---|---|---|---|
| `artex` | `ghcr.io/baarai/artex:0.7.1` | `artex-main-cve:0.7.1-20261214` | `4ff590c3234a` → `4addd978f2f9` |
| `artex-runner` | `ghcr.io/baarai/artex-runner:0.7.1` | `artex-runner-cve:0.7.1-20261214` | `2f5739db0e48` → `4118165952d0` |

Both are **distro-package-only overlays** (`~/workspace/cve-watch/Dockerfile.debian-overlay`):

- `artex`: `--only-upgrade libfreerdp2-2 libwinpr2-2 linux-libc-dev` → `…~deb12u2` / `6.1.194-1`
- `artex-runner`: `--only-upgrade bsdutils libblkid1 libc-bin libc6` → `1:2.38.1-5+deb12u4` / `2.36-9+deb12u15`

No application code, config or schema was touched. `ARTEX_IMAGE_TAG` in `.env` no longer applies to
these two services — the image lines are explicit and local, per this file's own
"no implicit pull of a moving tag" rule.

## CVE effect (Trivy, distinct CVEs, `compare_reports.py`)

- `artex`: **CRITICAL 58 → 34 (24 cleared, 0 added)**; **HIGH 689 → 473 (216 cleared, 0 added)**
- `artex-runner`: **HIGH 30 → 28 (2 cleared, 0 added)**; the remaining 28 are upstream lag (openssl,
  zlib, …) with no fix published.

## Verification (against the LIVE database)

| Check | Result |
|---|---|
| `artex` container | running, image `4addd978f2f9` |
| `/api/health` (127.0.0.1:8792) | `{"ok":true}`, `200` |
| Tables in public schema | `70` — **identical** to the pre-deploy reading |
| Public path `artex.aslabs.app` | `302` → Cloudflare Access login |
| `artex-runner` | running, **healthy**; log: `[runner] recovered 0 managed task container(s) by label`, `listening on :8789 (version=v0.7.1)` |
| postgres containers | **untouched** (`--no-deps` used) |

Note: `/api/auth/status` on this stack returns `{"initialized":false}`. That is **pre-existing and
unrelated** to the overlay — this lineage has a different schema (24 migrations, no `users` table),
so the flag reflects its own setup state, and a package-only overlay cannot change an app-level flag.

## Rollback (one command each)

```bash
cd ~/workspace/artex-main
# restore the two image lines in docker-compose.staging.yml (both old images are still tagged locally):
#   artex:        image: ghcr.io/baarai/artex:${ARTEX_IMAGE_TAG:-0.7.1}
#   artex-runner: image: ghcr.io/baarai/artex-runner:${ARTEX_IMAGE_TAG:-0.7.1}
docker compose -p artex-main -f docker-compose.staging.yml up -d --no-deps artex
docker compose -p artex-main -f docker-compose.staging.yml up -d --no-deps artex-runner
```

## Backups (pre-deploy, in `~/workspace/artex-main/backups-20261214/`)

- `artex-main-db-20261214.sql` — `pg_dump --no-owner --no-privileges`, 328 KB, rc=0
- `artex-main-artex-1-inspect.json`, `artex-main-artex-runner-1-inspect.json`
- `docker-compose.staging.yml`, `.env` (0600)
