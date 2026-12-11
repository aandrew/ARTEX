---
name: conducting-internal-network-penetration-test
description: "Invoke this skill to assess internal network segmentation, exposed services, and Active Directory identity and permission relationships on an authorized, in-scope engagement: discover hosts, ports and services, enumerate segments, management planes, directory objects, trusts, delegation and permissions, then verify the exploitable paths (including privilege escalation and lateral movement) and record evidence for every step."
---

# Internal network and Active Directory security testing

> Rewritten from the Skill of the same name in Anthropic-Cybersecurity-Skills (upstream v1.0, author
> mahipal) and adapted to this platform's asset, finding and reporting flow.

## Runtime contract in this repo

**Scope.** Only networks, hosts and identities inside the authorized task scope. The platform blocks
`.gov`, `.gov.cn`, `.edu` and `.edu.cn` by default and applies per-task allow and block rules; a host
discovered mid-run is not a new authorization. This class is where scope drift is easiest — internal
ranges appear reachable as soon as you have a foothold — so enumerate only what the task authorises and
ask before moving to a segment, domain or identity the task did not name.

**Traffic.** Send every request through the recording proxy so raw requests and responses are retained
as evidence.

**Write-back.** Record discovered hosts, ports and services as assets (`insert_assets`) so coverage
reflects them, and record leads with `record_fact` (`observed` vs `inferred`). Only a reproduced defect
goes to `report_finding`, bound to real captured traffic with `bind_finding_traffic` and quotes copied
verbatim. The `finding-evidence` skill is the authority on that contract.

## Procedure

1. Map the target from the network, access points and identities the task supplies. Record the
   conditions you start from and the constraints the operator set, before touching anything.
2. Discover hosts, ports and services using the scanners, shell, browser or MCP available to you.
   Record, for each: the version, the access requirements, and the raw response evidence.
3. Enumerate network segments, management planes, directory services, domain objects, trust
   relationships, delegation and permissions. Query relationships and paths **read-only**, and only
   when BloodHound has been wired in by the operator through a general MCP configuration **and** the
   domain data in it matches this engagement's authorized targets; never call its upload, write or
   modify tools. With no matching domain data, do not infer specific attack paths.
4. Verify service weaknesses, identity configuration and permission paths against the task's
   objectives. Where the objective calls for it, continue into privilege escalation and lateral
   movement.
5. For every step, record the objective, the command or tool arguments, the actual response, any
   permission change, and the environmental impact. Clean up the temporary resources you created.

## Reporting

Separate the three kinds of claim, and do not blur them:

- **Service configuration** — what is actually exposed and how it is configured.
- **Verified impact** — what you demonstrated, with the evidence that proves it.
- **Relationship-graph inference** — paths inferred from directory or graph data rather than executed.

For each, give the reproduction conditions, the evidence, and a remediation recommendation.

## BloodHound availability

ARTEX does not bundle a BloodHound MCP server. When no external BloodHound is connected, or the
target's graph data has not been imported, state the missing condition and continue with the
internal-network checks that remain possible. Never claim that BloodHound path analysis was completed
when it was not run.

---

## Provenance

Ported into this repo on 2026-12-10 from `wpsec/ARTEX-Pro` `skills/conducting-internal-network-penetration-test/SKILL.md` at commit `1bc088e1a0ed`
(repository licence AGPL-3.0). Translated from Chinese to English and adapted to this repo's runtime
contract; the upstream file is itself a rewrite of the Skill of the same name in
**Anthropic-Cybersecurity-Skills** (upstream v1.0, author mahipal) — verify that upstream licence before
this repo is distributed with the skill included, and keep its attribution.
