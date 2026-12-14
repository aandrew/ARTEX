package agent

import (
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// Fleet facts wired through SetFleetFacts reach the built system prompt of both
// Planner and MainAgent; a nil resolver or an empty/blank return adds nothing
// so single-host deployments see zero prompt change.
func TestFleetFactsReachPlannerAndMainAgent(t *testing.T) {
	t.Setenv("ARTEX_SANDBOX", "off")
	const sample = "Runtime fleet: 3 of 3 hosts ready. Task workers are placed and spread across hosts by the platform automatically; concurrent tasks will run on different hosts. Findings and egress traffic are attributed per host."

	d := testDB(t)
	defer d.Close()
	goal := "Assess the authorized web application."
	task, err := d.CreateTask("Fleet facts fixture", goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := d.Exploration(task.ExplorationID)

	capturePlanner := func(fn func() string) llm.CompletionRequest {
		t.Helper()
		var got llm.CompletionRequest
		var calls int
		prov := &progressProbeProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
			calls++
			got = req
			return progressText("No tools executed."), "end_turn", nil
		}}
		pl := NewPlanner(prov, "fixture", t.TempDir(), nil, 100000, 2)
		pl.SetNonStreaming(func() bool { return true })
		if fn != nil {
			pl.SetFleetFacts(fn)
		}
		if _, _, err := pl.Plan(t.Context(), task.ID, nil, ts, goal, nil, nil, nil); err != nil && !isEmptyPlanningRound(err) {
			t.Fatal(err)
		}
		if calls == 0 {
			t.Fatal("planner made no model request")
		}
		return got
	}

	captureMain := func(fn func() string) llm.CompletionRequest {
		t.Helper()
		var got llm.CompletionRequest
		var calls int
		prov := &progressProbeProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
			calls++
			got = req
			return progressText("Status noted."), "end_turn", nil
		}}
		m := NewMainAgent(prov, "fixture", t.TempDir(), nil, 100000, 2)
		m.SetNonStreaming(func() bool { return true })
		if fn != nil {
			m.SetFleetFacts(fn)
		}
		if _, err := m.Chat(t.Context(), task.ID, 0, nil, ts, goal, "status?", nil, nil, nil, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		if calls == 0 {
			t.Fatal("mainagent made no model request")
		}
		return got
	}

	for _, tc := range []struct {
		name string
		run  func(func() string) llm.CompletionRequest
	}{
		{"planner", capturePlanner},
		{"mainagent", captureMain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nilReq := tc.run(nil)
			emptyReq := tc.run(func() string { return "" })
			blankReq := tc.run(func() string { return "  \n\t  " })
			if len(emptyReq.System) != len(nilReq.System) || len(blankReq.System) != len(nilReq.System) {
				t.Fatalf("empty/blank resolver changed segment count: nil=%d empty=%d blank=%d",
					len(nilReq.System), len(emptyReq.System), len(blankReq.System))
			}
			if strings.Contains(strings.Join(nilReq.System, "\n"), "Runtime fleet:") {
				t.Fatalf("nil resolver unexpectedly included fleet facts")
			}

			withReq := tc.run(func() string { return sample })
			if len(withReq.System) != len(nilReq.System)+1 {
				t.Fatalf("fleet resolver segment count = %d, want %d", len(withReq.System), len(nilReq.System)+1)
			}
			if !slices.Contains(withReq.System, sample) {
				t.Fatalf("fleet facts missing from system prompt segments: %q", withReq.System)
			}
			if withReq.DynamicBoundary != nilReq.DynamicBoundary {
				t.Fatalf("dynamic boundary shifted from %d to %d", nilReq.DynamicBoundary, withReq.DynamicBoundary)
			}
		})
	}
}
