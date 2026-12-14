# Synthetic End-to-End Fleet Test Suite

This package composes the **real** ARTEX components — panel `server.Server`, `server.Engine`, `sandbox.RunnerServer`, `sandbox.KubernetesBackend`, `sandbox.DockerBackend`, `sandbox.Client`, and PostgreSQL (`artex_test_synthetic`) — together with:

- A TLS fake Kubernetes API (`fake_kube_test.go`) with real scheduling simulation (`topologySpreadConstraints` hard hostname spread + `kubernetes.io/hostname NotIn` nodeAffinity binding `spec.nodeName`).
- A synthetic rejecting HTTP target returning `403`/`429` WAF-block responses.
- A deterministic stub `llm.Provider` (no real LLM traffic).

## Scenarios Covered

- **(a)** Task starts → worker placed → panel placement reporting returns node `N`.
- **(b)** Worker hits rejecting target and records an `EGRESS-BLOCKED:` fact → rotation monitor kills old worker, recreates it with `NotIn` exclusion, fake kube binds new worker to a different node, task identity/transcript/intents/goals/workspace survive via `ResumePlanning`.
- **(c)** Sustained no-progress on node `N` → same rotation outcome and planner recovery reset.
- **(d)** Cooldown prevents immediate second rotation (no thrash).
- **(e)** Docker single-host mode → block detected and surfaced in `FleetFactsForTask`, rotation is a no-op.
- **(f)** Fleet watcher end-to-end: fake kube node list updates → `FleetSnapshot` updates → `fleetFacts` block with rotation line appears in a built `agent.Planner` system prompt (no IPs).
- **(g)** Hard hostname spread + `PerNodeTaskLimit` across 3 fake nodes with concurrent tasks and never-deadlock fallback.

## Running

Every test skips unless `ARTEX_SYNTHETIC=1` is set:

```bash
ARTEX_SYNTHETIC=1 ARTEX_PG_DSN=postgres://... go test ./synthetic/... -timeout 30m -v
```

Without the gate, `go test ./synthetic/...` skips cleanly in under a second.
