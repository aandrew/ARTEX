package synthetic

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// (a) Task starts -> worker placed -> panel placement reporting returns node N.
func TestSyntheticA_PlacementReporting(t *testing.T) {
	requireSynthetic(t)

	st := newSyntheticKubeStack(t, []map[string]any{
		fakeNode("node-a", true, false, "10.20.0.1"),
		fakeNode("node-b", true, false, "10.20.0.2"),
	})
	task := createRunningTask(t, st, "Scenario A placement", "Enumerate target.example.com")

	// First command creates the task's worker+proxy pods; fake kube binds worker to node-a.
	mustExecWorker(t, st, task.ID, "echo", "hello")

	st.s.CheckRotations(context.Background())

	node, backend, ok := st.s.TaskPlacement(task.ID)
	if !ok {
		t.Fatalf("panel did not record placement for task %s", task.ID)
	}
	if node != "node-a" || backend != sandbox.BackendKubernetes {
		t.Fatalf("placement = (%q, %q), want (node-a, kubernetes)", node, backend)
	}
}

// (b) Rejecting target (403/429) -> worker records EGRESS-BLOCKED: fact ->
// monitor kills worker, recreates with NotIn exclusion -> fake kube binds new
// worker to a DIFFERENT node -> task survives (transcript, intents, goals,
// workspace intact — resumed, not reset).
func TestSyntheticB_EgressBlockedFactRotationAndSurvival(t *testing.T) {
	requireSynthetic(t)

	target := newRejectingTarget(t)
	st := newSyntheticKubeStack(t, []map[string]any{
		fakeNode("node-a", true, false, "10.20.0.1"),
		fakeNode("node-b", true, false, "10.20.0.2"),
	})

	// Wire fake kube exec so any command mentioning "probe-target" hits the real
	// synthetic rejecting HTTP server and returns its 403/429 WAF output.
	st.kube.execFn = func(pod, node string, argv []string) (string, string, int) {
		if strings.Contains(strings.Join(argv, " "), "probe-target") {
			code1, body1, err1 := target.probe()
			code2, body2, err2 := target.probe()
			if err1 != nil || err2 != nil {
				return "", fmt.Sprintf("probe error: %v %v", err1, err2), 1
			}
			return fmt.Sprintf("host=%s probe1=%d:%s\nhost=%s probe2=%d:%s\n", node, code1, body1, node, code2, body2), "", 0
		}
		return fmt.Sprintf("ran on %s\n", node), "", 0
	}

	task := createRunningTask(t, st, "Scenario B egress block", "Assess target.example.com for vulnerabilities")

	// Seed an intent, a workspace artifact, and a transcript entry before rotation.
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "Probe target.example.com HTTP endpoints"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	wsDir := filepath.Join(st.dataDir, "tasks", task.ID)
	if err := os.MkdirAll(wsDir, 0o775); err != nil {
		t.Fatal(err)
	}
	wsFile := filepath.Join(wsDir, "notes.txt")
	if err := os.WriteFile(wsFile, []byte("persistent workspace artifact\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tx := transcript.NewStore(filepath.Join(st.dataDir, "transcripts"))

	// Execute a command inside the worker pod via the real runner -> places worker on node-a.
	probeResp := mustExecWorker(t, st, task.ID, "probe-target")
	if !strings.Contains(probeResp.Stdout, "403") || !strings.Contains(probeResp.Stdout, "429") {
		t.Fatalf("expected 403/429 from synthetic rejecting target, got: %q", probeResp.Stdout)
	}
	if target.hits.Load() < 2 {
		t.Fatalf("rejecting target hits = %d, want >= 2", target.hits.Load())
	}

	// Verify initial placement on node-a.
	st.s.CheckRotations(context.Background())
	initialNode, _, ok := st.s.TaskPlacement(task.ID)
	if !ok || initialNode != "node-a" {
		t.Fatalf("initial placement = (%q,%v), want node-a", initialNode, ok)
	}
	oldPods := st.kube.workerPods()
	if len(oldPods) != 1 {
		t.Fatalf("worker pod count = %d, want 1", len(oldPods))
	}
	oldPodName, _ := dig(oldPods[0], "metadata", "name").(string)

	// Drive a REAL agent.Worker with a deterministic stub LLM that calls record_fact
	// with the EGRESS-BLOCKED: marker (persisting a real transcript and exploration fact).
	workerProv := &stubLLMProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return llmTool("call-fact-1", "record_fact", map[string]any{
				"facts": []map[string]any{{
					"intent_id":  intentID,
					"summary":    agent.EgressBlockedMarker + " target.example.com — repeated 403/429 WAF block from this host",
					"detail":     "Synthetic target returned 403 and 429 WAF rejections.",
					"evidence":   "probe1=403:403 Forbidden - WAF block from your egress IP",
					"confidence": "observed",
					"source":     "tool_output",
				}},
			}), "tool_use", nil
		}
		return llmText("Recorded egress block fact; pivoting."), "end_turn", nil
	}}
	wk := agent.NewWorker(workerProv, "synthetic-worker", st.dataDir, tx, 100000, 4)
	wk.SetNonStreaming(func() bool { return true })

	intentNode, err := task.Store.GetNode(intentID)
	if err != nil || intentNode == nil {
		t.Fatalf("GetNode(%d): %v", intentID, err)
	}
	tidInt, _ := strconv.ParseInt(task.ID, 10, 64)
	wctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:       task.ID,
		TaskDir:      wsDir,
		ScopeDomains: []string{"target.example.com"},
	})
	if _, _, err := wk.Execute(wctx, "work#1", tidInt, st.m.Assets(), task.Store, intentNode, nil, nil, nil, nil); err != nil {
		t.Fatalf("worker.Execute: %v", err)
	}

	// Verify transcript file was written by the worker before rotation.
	txEntries, err := os.ReadDir(filepath.Join(st.dataDir, "transcripts"))
	if err != nil || len(txEntries) == 0 {
		t.Fatalf("expected worker transcript before rotation: entries=%d err=%v", len(txEntries), err)
	}

	// Run the real panel rotation monitor: detects EGRESS-BLOCKED: -> kills old worker ->
	// recreates worker+proxy with NotIn [node-a] -> fake kube binds new worker to node-b.
	rotated, err := st.s.CheckTaskRotation(context.Background(), task)
	if err != nil || !rotated {
		t.Fatalf("CheckTaskRotation = (%v, %v), want (true, nil)", rotated, err)
	}

	// Verify old worker was killed and deleted, and new worker landed on node-b with NotIn [node-a].
	if !slices.Contains(st.kube.killedSnapshot(), oldPodName) {
		t.Fatalf("expected kill-uid on old worker pod %s; killed=%v", oldPodName, st.kube.killedSnapshot())
	}
	if st.kube.pod(oldPodName) != nil {
		t.Fatalf("old worker pod %s still exists after rotation", oldPodName)
	}
	newPods := st.kube.workerPods()
	if len(newPods) != 1 {
		t.Fatalf("worker pod count after rotate = %d, want 1", len(newPods))
	}
	newPodName, _ := dig(newPods[0], "metadata", "name").(string)
	newNodeName, _ := dig(newPods[0], "spec", "nodeName").(string)
	if newPodName == oldPodName {
		t.Fatalf("worker pod was not recreated: still %s", newPodName)
	}
	if newNodeName != "node-b" {
		t.Fatalf("rotated worker bound to %q, want node-b", newNodeName)
	}
	if excl := excludedHostnames(newPods[0]); !slices.Equal(excl, []string{"node-a"}) {
		t.Fatalf("rotated worker NotIn exclusion = %v, want [node-a]", excl)
	}

	// Verify panel placement now reports node-b.
	gotNode, _, ok := st.s.TaskPlacement(task.ID)
	if !ok || gotNode != "node-b" {
		t.Fatalf("panel placement after rotation = (%q,%v), want node-b", gotNode, ok)
	}

	// Verify subsequent exec runs on the new node-b worker pod.
	afterResp := mustExecWorker(t, st, task.ID, "id")
	if !strings.Contains(afterResp.Stdout, "ran on node-b") {
		t.Fatalf("post-rotation exec output = %q, want 'ran on node-b'", afterResp.Stdout)
	}

	// Verify task identity survived intact (goals, intents, facts, workspace, transcripts).
	if fmtGoalCount(t, task) < 1 || fmtIntentCount(t, task) < 1 || fmtFactCount(t, task) < 1 {
		t.Fatalf("task graph lost data across rotation: goals=%d intents=%d facts=%d",
			fmtGoalCount(t, task), fmtIntentCount(t, task), fmtFactCount(t, task))
	}
	wsContent, err := os.ReadFile(wsFile)
	if err != nil || string(wsContent) != "persistent workspace artifact\n" {
		t.Fatalf("workspace file lost across rotation: content=%q err=%v", string(wsContent), err)
	}
	txAfter, err := os.ReadDir(filepath.Join(st.dataDir, "transcripts"))
	if err != nil || len(txAfter) < len(txEntries) {
		t.Fatalf("transcripts lost across rotation: before=%d after=%d err=%v", len(txEntries), len(txAfter), err)
	}
}

// (c) Sustained no-progress on node N -> same rotation outcome and recovery reset.
func TestSyntheticC_SustainedNoProgressRotation(t *testing.T) {
	requireSynthetic(t)

	st := newSyntheticKubeStack(t, []map[string]any{
		fakeNode("node-a", true, false, "10.20.0.1"),
		fakeNode("node-b", true, false, "10.20.0.2"),
	})
	task := createRunningTask(t, st, "Scenario C no-progress", "Assess target.example.com")

	mustExecWorker(t, st, task.ID, "echo", "init")
	st.s.CheckRotations(context.Background())

	nodeBefore, _, ok := st.s.TaskPlacement(task.ID)
	if !ok || nodeBefore != "node-a" {
		t.Fatalf("initial placement = (%q,%v), want node-a", nodeBefore, ok)
	}

	// Simulate sustained planner no-progress persisted via PlanningProgress.
	snap, err := task.Store.PlanningSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SavePlanningProgress(context.Background(), snap, "stalled", "repeated empty planning rounds", nil); err != nil {
		t.Fatal(err)
	}

	rotated, err := st.s.CheckTaskRotation(context.Background(), task)
	if err != nil || !rotated {
		t.Fatalf("no-progress CheckTaskRotation = (%v,%v), want (true,nil)", rotated, err)
	}
	nodeAfter, _, _ := st.s.TaskPlacement(task.ID)
	if nodeAfter != "node-b" {
		t.Fatalf("post no-progress rotation node = %q, want node-b", nodeAfter)
	}
	prog, err := task.Store.PlanningProgress(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if prog.State != "" {
		t.Fatalf("expected ResumePlanning to clear stalled state, got %+v", prog)
	}
}

// (d) Cooldown: an immediate second block does not rotate again.
func TestSyntheticD_CooldownBlocksImmediateSecondRotation(t *testing.T) {
	requireSynthetic(t)

	st := newSyntheticKubeStack(t, []map[string]any{
		fakeNode("node-a", true, false, "10.20.0.1"),
		fakeNode("node-b", true, false, "10.20.0.2"),
		fakeNode("node-c", true, false, "10.20.0.3"),
	})
	st.s.SetRotationCooldown(10 * time.Minute)
	task := createRunningTask(t, st, "Scenario D cooldown", "Assess target.example.com")

	mustExecWorker(t, st, task.ID, "echo", "init")
	st.s.CheckRotations(context.Background())

	// First EGRESS-BLOCKED rotates node-a -> node-b.
	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": agent.EgressBlockedMarker + " target.example.com 403 on node-a"}, 5, "confirmed", "worker", nil)
	if rotated, err := st.s.CheckTaskRotation(context.Background(), task); err != nil || !rotated {
		t.Fatalf("first rotation = (%v,%v), want (true,nil)", rotated, err)
	}
	podsAfterFirst := st.kube.workerPods()
	firstRotatedPod, _ := dig(podsAfterFirst[0], "metadata", "name").(string)

	// Immediate second EGRESS-BLOCKED must NOT rotate to node-c.
	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": agent.EgressBlockedMarker + " target.example.com 403 on node-b"}, 5, "confirmed", "worker", nil)
	if rotated, err := st.s.CheckTaskRotation(context.Background(), task); err != nil || rotated {
		t.Fatalf("second rotation during cooldown = (%v,%v), want (false,nil)", rotated, err)
	}
	podsAfterSecond := st.kube.workerPods()
	secondPod, _ := dig(podsAfterSecond[0], "metadata", "name").(string)
	if secondPod != firstRotatedPod {
		t.Fatalf("pod changed during cooldown: %s -> %s", firstRotatedPod, secondPod)
	}
	if node, _, _ := st.s.TaskPlacement(task.ID); node != "node-b" {
		t.Fatalf("placement during cooldown = %q, want node-b", node)
	}
}

// (e) Docker-mode (single host) -> block detected and surfaced, rotation no-op.
func TestSyntheticE_DockerModeSingleHostNoOp(t *testing.T) {
	requireSynthetic(t)

	st := newSyntheticDockerStack(t)
	task := createRunningTask(t, st, "Scenario E docker mode", "Assess target.example.com")

	_, _ = task.Store.AddNode(db.KindFact, map[string]any{
		"summary": agent.EgressBlockedMarker + " target.example.com — 403 WAF block on docker host",
	}, 5, "confirmed", "worker", nil)

	rotated, err := st.s.CheckTaskRotation(context.Background(), task)
	if err != nil || rotated {
		t.Fatalf("docker mode CheckTaskRotation = (%v,%v), want (false,nil)", rotated, err)
	}
	rot := st.s.TaskRotation(task.ID)
	if !rot.DetectedBlocked || rot.Backend != sandbox.BackendDocker {
		t.Fatalf("docker rotation state = %+v, want DetectedBlocked=true backend=docker", rot)
	}
	facts := st.s.FleetFactsForTask(task.ID)
	if !strings.Contains(facts, agent.EgressBlockedMarker) || !strings.Contains(facts, "no alternative host is available for rotation") {
		t.Fatalf("docker mode FleetFactsForTask did not surface block: %q", facts)
	}
	if strings.Contains(facts, "Runtime fleet:") {
		t.Fatalf("docker mode must not emit multi-host Runtime fleet line: %q", facts)
	}
}

// (f) Fleet watcher end-to-end: fake kube node list changes -> FleetSnapshot
// updates -> fleetFacts block appears in a built planner prompt with the
// rotation line (short names, no IPs).
func TestSyntheticF_FleetWatcherAndPlannerPromptSurfacing(t *testing.T) {
	requireSynthetic(t)

	st := newSyntheticKubeStack(t, []map[string]any{
		fakeNode("node-a.cluster.local", true, false, "10.20.0.1"),
		fakeNode("node-b.cluster.local", true, false, "10.20.0.2"),
	})
	if snap := st.s.FleetSnapshot(); snap.Ready != 2 || len(snap.Nodes) != 2 {
		t.Fatalf("initial FleetSnapshot = %+v, want 2/2", snap)
	}

	task := createRunningTask(t, st, "Scenario F surfacing", "Assess target.example.com")
	mustExecWorker(t, st, task.ID, "echo", "init")
	st.s.CheckRotations(context.Background())

	_, _ = task.Store.AddNode(db.KindFact, map[string]any{
		"summary": agent.EgressBlockedMarker + " target.example.com — 429 rate limited on node-a",
	}, 5, "confirmed", "worker", nil)
	if rotated, err := st.s.CheckTaskRotation(context.Background(), task); err != nil || !rotated {
		t.Fatalf("CheckTaskRotation = (%v,%v), want (true,nil)", rotated, err)
	}

	// Dynamically expand the fake cluster to 3 ready nodes and refresh the fleet watcher.
	st.kube.setNodes(
		fakeNode("node-a.cluster.local", true, false, "10.20.0.1"),
		fakeNode("node-b.cluster.local", true, false, "10.20.0.2"),
		fakeNode("node-c.cluster.local", true, false, "10.20.0.3"),
	)
	st.s.PollFleet()
	if snap := st.s.FleetSnapshot(); snap.Ready != 3 || len(snap.Nodes) != 3 {
		t.Fatalf("updated FleetSnapshot = %+v, want 3/3", snap)
	}

	// Build a REAL agent.Planner wired to s.FleetFactsForTask(task.ID) and capture
	// the exact system prompt sent to the stub LLM provider.
	var captured llm.CompletionRequest
	plannerProv := &stubLLMProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		captured = req
		return llmText("Planning round complete."), "end_turn", nil
	}}
	pl := agent.NewPlanner(plannerProv, "synthetic-planner", st.dataDir, nil, 100000, 2)
	pl.SetNonStreaming(func() bool { return true })
	pl.SetFleetFacts(func() string { return st.s.FleetFactsForTask(task.ID) })

	tidInt, _ := strconv.ParseInt(task.ID, 10, 64)
	_, _, _ = pl.Plan(context.Background(), tidInt, st.m.Assets(), task.Store, task.Goal, nil, nil, nil)

	sysPrompt := strings.Join(captured.System, "\n")
	for _, want := range []string{
		"Runtime fleet: 3 of 3 hosts ready.",
		agent.EgressBlockedMarker,
		"node-a",
		"node-b",
		"rotated to node-b",
	} {
		if !strings.Contains(sysPrompt, want) {
			t.Fatalf("planner system prompt missing %q:\n%s", want, sysPrompt)
		}
	}
	for _, forbidden := range []string{"10.20.0.1", "10.20.0.2", "10.20.0.3", ".cluster.local"} {
		if strings.Contains(sysPrompt, forbidden) {
			t.Fatalf("planner system prompt leaked IP/FQDN %q:\n%s", forbidden, sysPrompt)
		}
	}
}

// (g) Hard spread & per-node cap: with 3 fake nodes and multiple concurrent
// tasks, worker pods distribute across nodes and PerNodeTaskLimit excludes
// at-capacity nodes (never deadlocking when all nodes reach cap).
func TestSyntheticG_HardSpreadAndPerNodeCap(t *testing.T) {
	requireSynthetic(t)

	st := newSyntheticKubeStack(t, []map[string]any{
		fakeNode("node-a", true, false, "10.20.0.1"),
		fakeNode("node-b", true, false, "10.20.0.2"),
		fakeNode("node-c", true, false, "10.20.0.3"),
	}, func(c *sandbox.KubeConfig) {
		c.PerNodeTaskLimit = 1
	})

	t1 := createRunningTask(t, st, "Spread task 1", "Goal 1")
	t2 := createRunningTask(t, st, "Spread task 2", "Goal 2")
	t3 := createRunningTask(t, st, "Spread task 3", "Goal 3")

	// Start t1, t2, t3 sequentially first so we can deterministically verify the
	// per-node cap NotIn affinity grows as each node hits capacity 1, AND verify
	// all 3 land on distinct nodes.
	mustExecWorker(t, st, t1.ID, "echo", "t1")
	mustExecWorker(t, st, t2.ID, "echo", "t2")
	mustExecWorker(t, st, t3.ID, "echo", "t3")

	p1, err := st.client.Placement(context.Background(), t1.ID)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := st.client.Placement(context.Background(), t2.ID)
	if err != nil {
		t.Fatal(err)
	}
	p3, err := st.client.Placement(context.Background(), t3.ID)
	if err != nil {
		t.Fatal(err)
	}

	placed := []string{p1.NodeName, p2.NodeName, p3.NodeName}
	sort.Strings(placed)
	if !slices.Equal(placed, []string{"node-a", "node-b", "node-c"}) {
		t.Fatalf("3 tasks did not spread across all 3 nodes: %v", placed)
	}

	// Verify task 2's worker pod carried NotIn [p1.NodeName] and task 3's carried
	// NotIn [p1.NodeName, p2.NodeName].
	byTask := map[string]map[string]any{}
	for _, pod := range st.kube.workerPods() {
		tid, _ := dig(pod, "metadata", "annotations", sandbox.AnnotationTaskID).(string)
		byTask[tid] = pod
	}
	if excl2 := excludedHostnames(byTask[t2.ID]); !slices.Equal(excl2, []string{p1.NodeName}) {
		t.Fatalf("task 2 excluded nodes = %v, want [%s]", excl2, p1.NodeName)
	}
	wantExcl3 := []string{p1.NodeName, p2.NodeName}
	sort.Strings(wantExcl3)
	if excl3 := excludedHostnames(byTask[t3.ID]); !slices.Equal(excl3, wantExcl3) {
		t.Fatalf("task 3 excluded nodes = %v, want %v", excl3, wantExcl3)
	}

	// Verify hard spread constraint is present on every worker pod.
	for tid, pod := range byTask {
		tscs, _ := dig(pod, "spec", "topologySpreadConstraints").([]any)
		if len(tscs) != 1 || dig(tscs[0], "whenUnsatisfiable") != "DoNotSchedule" {
			t.Fatalf("task %s missing hard DoNotSchedule spread constraint: %v", tid, tscs)
		}
	}

	// 4th task when all 3 nodes are at cap (1) must omit affinity (never deadlock) and still schedule.
	t4 := createRunningTask(t, st, "Spread task 4", "Goal 4")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		mustExecWorker(t, st, t4.ID, "echo", "t4")
	}()
	wg.Wait()

	p4, err := st.client.Placement(context.Background(), t4.ID)
	if err != nil || p4.NodeName == "" {
		t.Fatalf("task 4 placement when all nodes at cap = (%+v, %v), want scheduled node", p4, err)
	}
	for _, pod := range st.kube.workerPods() {
		if dig(pod, "metadata", "annotations", sandbox.AnnotationTaskID) == t4.ID {
			if aff := dig(pod, "spec", "affinity"); aff != nil {
				t.Fatalf("task 4 affinity when all nodes at cap = %v, want nil (never deadlock)", aff)
			}
		}
	}
}
