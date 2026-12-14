# Deployment record — 2026-12-14 (fleet feature promote)

**Type:** promotion into production in place, keeping the existing data.
**Deployed:** 2026-12-14 ~06:25 UTC · artex-main stack (panel 127.0.0.1:8792, edge → 8792).

## What shipped

The `feature/k3s-fleet-spread` branch of this checkout (artex-main lineage, HEAD `9abdcee2`),
i.e. production content + exactly two cherry-picked commits:

| Commit | Feature |
|---|---|
| `c7e7b697` (from artex-fork `cf27bcfe`) | spread task pods across nodes (topology spread + node-name selector); attribute every egress event to the node it left from (`node` field in `ARTEX_EGRESS_LOG_PATH` records) |
| `9abdcee2` (from artex-fork `5843a357`) | Hosts screen: runner `GET /v1/nodes`, panel `GET /api/sandbox/nodes` (`perm.ReadOnly` — reader role sees the admin body), `/system/hosts` page, Helm chart read-only nodes ClusterRole |

Also baked in (already committed on this lineage, panel image simply picks them up):
KEV skill `bluescope-ext-perimeter` from `69cd161b`. **CORRECTION (same day, ext4): the
original build did NOT carry it.** The overlay recipe replaced only `/app/artex`; the
skills layer comes from the base image, which predated the KEV commit — the image
shipped without `bluescope-ext-perimeter` (toggled on in production) and with stale
`php2shell`. Fixed by image `artex-main-roles:0.7.1-9abdcee2-ext4`
(base `-ext3` + `rm -rf /app/skills` + `COPY` of the committed `skills/`, built via
`git archive HEAD skills`): 36 packs, bluescope restored, php2shell gone, verified live
after `--no-deps artex` recreate. Recipe corrected in
`artex-worker-recon-deploy/Dockerfile.artex-main-roles` (skills refresh is now a required
layer, with a post-build diff check).

## Images

| Role | Was | Now |
|---|---|---|
| artex (panel) | `artex-main-roles:0.7.1-e737a8b5-ext2` | `artex-main-roles:0.7.1-9abdcee2-ext3` |
| artex-runner | `artex-runner-cve:0.7.1-20261214` (upstream 0.7.1 + CVE overlay) | `artex-runner-main:0.7.1-9abdcee2` (this lineage, adds `/v1/nodes`) |
| worker / egress / postgres | unchanged (`artex-worker-recon:0.7.1-recon2`, `ghcr.io/baarai/artex-egress-proxy:0.7.1`, postgres:16-alpine) | unchanged |

Build recipe (both images, `~/workspace/artex-main` at `9abdcee2`):
`web: NEXT_EXPORT=1 npm run build:static` → staged into `server/webui/dist` →
panel: `build.sh` (version `0.7.1+main-9abdcee2`, revision 9abdcee2) →
`FROM artex:roles-cve-20261214` + `COPY artex /app/artex`;
runner: `go build ./cmd/artex-runner` with the same `-X main.version/-X main.revision` ldflags →
`FROM artex-runner-cve:0.7.1-20261214` + `COPY artex-runner /usr/local/bin/artex-runner`.

**Why the runner had to move too:** the panel now calls `GET /v1/nodes`; the upstream-0.7.1
runner does not have that endpoint (the Hosts screen would error). Both sides upgraded together.

## Verification (post-deploy, live)

| Check | Result |
|---|---|
| panel `/api/health` (127.0.0.1:8792) | `{"ok":true}` · `{"initialized":true}` |
| panel log | `version 0.7.1+main-9abdcee2 … listening on :8787`; `[sandbox] ARTEX_SANDBOX=required: connected to artex-runner … version=0.7.1+main-9abdcee2` |
| runner log | `listening on :8789 (version=0.7.1+main-9abdcee2)`, `recovered 0 managed task container(s)`, **healthy** |
| `GET /v1/nodes` on runner | `{"nodes":[{"name":"ce44d88cb721","ready":true}]}` — the Docker backend reports its one host, ready |
| `GET /api/sandbox/nodes` unauthenticated | `401` (session-guarded) |
| schema_migrations | still `31` (no new migrations in this feature) · users `1` |
| skills in panel image | 37 packs, 16 `hunt-*` |
| public `artex.aslabs.app` | `302` → auth gate · origin-direct `403` (Cloudflare-only) |
| legacy `artex.boomercheugys.com` | `000` — DNS already retired (expected) |

Docker-mode behaviour confirmed: spread constraint and `ARTEX_NODE_NAME` stamping are inert
(no kube backend), egress records byte-identical. When k3s becomes the backend, the same
runner binary picks up spread + node attribution + full node listing without a rebuild.

## Rollback (one command each)

```bash
cd ~/workspace/artex-main
# restore the two image lines in docker-compose.staging.yml to:
#   artex:        image: artex-main-roles:rollback-20261214-fleet   (= 0.7.1-e737a8b5-ext2)
#   artex-runner: image: artex-runner-cve:rollback-20261214-fleet   (= 0.7.1-20261214)
docker compose -p artex-main -f docker-compose.staging.yml up -d --no-deps artex
docker compose -p artex-main -f docker-compose.staging.yml up -d --no-deps artex-runner
```

The two `rollback-20261214-fleet` image tags are the only old-build images kept; drop them
once this build has run green for a few days.

## Backups (pre-deploy, in `~/workspace/artex-main/backups-20261214/fleet-deploy/`)

- `artex-db-backup-pre-fleet.sql` — pg_dump of this stack's DB (356 KB)
- `artex-panel-inspect-pre-fleet.json`, `artex-runner-inspect-pre-fleet.json`
- `compose-backup-pre-fleet.yml`, `dotenv-backup-pre-fleet` (0600)

## Old-build retirement (same day, follow-up instruction)

Per instruction, the old build is fully retired to move forward off one base
(this checkout + this stack):

- old `artex` compose project down `-v` (aside-renamed panel container, old postgres,
  `artex_pgdata` volume) **after** a fresh `pg_dump` of the old stack DB into
  `backups-20261214/fleet-deploy/artex-old-stack-db-20261214.sql.gz` (historical data:
  1 task, 16 findings, 169 assets — also present in the 2026-12-10 dump in artex-impl).
- old-lineage images removed (see cleanup inventory in the session record); kept: the
  current pair, the panel build base `artex:roles-cve-20261214`, the active worker/egress,
  the two `rollback-20261214-fleet` tags.
- diverged `artex-fork` checkout removed (its two fleet commits live here as
  `c7e7b697`/`9abdcee2`, verified by cherry-pick + tests; roles history is content-equivalent
  to this lineage).
- data-bearing old dirs renamed aside into `~/workspace/retired-artex-20261214/`:
  `artex/` (old stack deploy dir incl. 489 MB evidence), `artex-preview/`, `artex-v2/`,
  `artex-english-recon/`.

## Deploy 4 — phase 3: outcome-based worker rotation (2026-12-14 ~08:11 UTC)

Promoted `fa4936ce` on `feature/fleet-rotation`: target-block-aware rotation
(EGRESS-BLOCKED worker self-report + no-progress triggers → kill → rotate-with-
exclusion → resume), placement reporting (GET /v1/tasks/{id}/placement), and the
ARTEX_SYNTHETIC=1-gated `synthetic/` end-to-end suite (7 scenarios, real panel +
runner + fake kube + rejecting target).

Images: artex-main-roles:0.7.1-fa4936ce-ext6 (canonical recipe, image skills ==
checkout, 38 packs), artex-runner-main:0.7.1-fa4936ce. Verified live: both
processes at 0.7.1+main-fa4936ce, runner healthy (recovered 0), /api/health OK,
/v1/nodes one ready host, /v1/tasks/{id}/placement answers (docker backend),
public 302 / origin-direct 403, fleet-engagement visible to agents 2/3/4
(planner+mainagent+worker). Rotation itself is kube-only and inert in this
single-host Docker production until the k3s fleet exists — by design; the block
detection and prompt surfacing are live now. Gates before deploy: build, gofmt,
sandbox/agent/db/server-filtered suites green, synthetic green with gate on and
cleanly skipped with gate off.
