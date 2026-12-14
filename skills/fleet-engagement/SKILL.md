---
name: fleet-engagement
description: "Use when the system prompt reports a multi-host runtime fleet (2+ ready hosts). Prefer parallelizable task splits over serial chains, treat multi-IP egress attribution as normal platform behavior, and leave host placement and pacing to the platform."
---

# fleet-engagement: planning and orchestration on a multi-host fleet

When the runtime reports a multi-host fleet in your system prompt (`Runtime fleet: N of M
hosts ready`), task workers are spread across cluster hosts automatically by the platform.
On a single-host deployment (no runtime fleet line in the system prompt), **this skill is
inert — ignore it** and plan normally.

---

## What changes on a multi-host fleet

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
   per-node capacity caps, and per-host pacing are managed by the platform. Do not try to
   pin intents to specific nodes, invent host-rotation schedules, or bake hostnames into
   intent summaries.

---

## Single-host rule

- If the system prompt has **no** `Runtime fleet:` block, the deployment is single-host (or
  running without a multi-host fleet). Ignore this skill completely.
