package agent

import "strings"

// EgressBlockedMarker is the verbatim prefix a worker places at the start of a
// record_fact summary when a task's target persistently rejects requests from
// the worker's current host (repeated 403/429/WAF-drop/reset). This constant is
// the single source of truth shared across skills/fleet-engagement/SKILL.md,
// the panel's rotation monitor, fleetFacts surfacing, and tests.
const EgressBlockedMarker = "EGRESS-BLOCKED:"

// HasEgressBlockedMarker reports whether text begins with EgressBlockedMarker
// (ignoring leading whitespace).
func HasEgressBlockedMarker(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), EgressBlockedMarker)
}
