---
name: fleet-engagement
description: "Use on a multi-host runtime fleet (2+ ready hosts) or when a worker encounters sustained target-level egress blocking. Guides orchestrators on parallel splits and multi-IP attribution, and defines the worker EGRESS-BLOCKED: fact convention for automatic host rotation."
---

# fleet-engagement: multi-host planning and worker egress-block reporting

When the runtime reports a multi-host fleet in your system prompt (`Runtime fleet: N of M
hosts ready`), task workers are spread across cluster hosts automatically by the platform.
On a single-host deployment (no runtime fleet line in the system prompt), **the planning
guidance below is inert** — plan normally. Workers should still follow the egress-block
reporting convention if a target persistently blocks the host's egress IP.

---

## Orchestrators (planner / mainagent): what changes on a multi-host fleet

1. **Prefer parallelizable splits over serial chains.** Independent sub-tasks and distinct
   attack surfaces fan out across separate hosts automatically, multiplying throughput and
   isolating per-host network posture. When multiple unrelated endpoints, services, or
   hypothesis classes need investigation, dispatch them as parallel intents in one batch
   rather than chaining them serially. Keep genuinely dependent steps (where step B needs
   step A's credential, token, or output) serial as usual.
2. **Multiple source egress IPs are expected, not an anomaly.** Each host egresses through
   its own address, and findings, audit logs, and traffic records carry per-host
   attribution. Seeing different source IPs across intents or findings on the same
   engagement is normal fleet behavior — do not flag it as a proxy malfunction, hijack, or
   scope anomaly.
3. **Never coordinate or target hosts yourself.** Worker placement, spread across nodes,
   per-node capacity caps, rotation after blocks, and per-host pacing are managed by the
   platform. Do not try to pin intents to specific nodes, invent host-rotation schedules,
   or bake hostnames into intent summaries.

---

## Workers: reporting sustained target egress blocks (`EGRESS-BLOCKED:`)

If you observe **sustained target-level rejection** from your current host — repeated HTTP
`403` or `429` responses, WAF drops, or TCP resets across multiple requests to the task's
target that indicate the host's egress IP is blocked — report it through the existing
`record_fact` tool using this exact contract:

1. **Summary prefix (verbatim):** start the fact `summary` with `EGRESS-BLOCKED:` followed
   by the target and a concise explanation, for example:
   `EGRESS-BLOCKED: target.example.com — all requests return 403 WAF block from this host`
2. **Evidence is required:** only use `EGRESS-BLOCKED:` after sustained rejection across
   multiple requests (never for a single transient timeout, a normal `401`/`403` on one
   unauthorized admin path, or a `404`). Include verbatim tool-output evidence showing the
   repeated rejections (`source: "tool_output"` or `"target_response"`).
3. **Pivot after reporting:** once you have recorded the `EGRESS-BLOCKED:` fact, do not
   keep hammering the rejecting target from the same host. Pivot to other in-scope targets
   or finish the current intent cleanly; the platform monitors for `EGRESS-BLOCKED:` facts
   and will rotate this task's worker to another host automatically when an alternative
   host is available.

---

## Single-host rule

- If the system prompt has **no** `Runtime fleet:` block, the deployment is single-host (or
  running without a multi-host fleet). Orchestrators ignore the multi-host planning rules
  above. Workers may still record an `EGRESS-BLOCKED:` fact when a target blocks the host's
  egress IP so the block is surfaced to the planner and operator (no host rotation occurs
  on a single-host deployment).
