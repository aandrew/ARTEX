package db

import (
	"slices"
	"testing"
)

func TestFleetEngagementSkillVisibilityIncludesWorker(t *testing.T) {
	keys := builtinSkillVisibility["fleet-engagement"]
	for _, want := range []string{"planner", "mainagent", "worker"} {
		if !slices.Contains(keys, want) {
			t.Fatalf("builtinSkillVisibility[fleet-engagement] = %v, missing %q", keys, want)
		}
	}
}
