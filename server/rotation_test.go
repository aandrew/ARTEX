package server

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func newRotationTestHarness(t *testing.T, stub *stubSandboxClient) (*Server, *Manager, *Task) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("Rotation unit fixture", "Assess target.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })

	e := NewEngine(m)
	e.SetSandbox(stub, sandbox.ModeRequired, m.dir)
	s := &Server{
		m:             m,
		engine:        e,
		sandboxClient: stub,
		sandboxMode:   sandbox.ModeRequired,
	}
	e.SetNoProgressHook(s.RecordWorkerNoProgress)
	s.pollFleet()
	return s, m, task
}

func TestRotationMonitorMarkerFact(t *testing.T) {
	stub := &stubSandboxClient{
		nodes: []sandbox.NodeInfo{
			{Name: "worker-a.internal", Ready: true, InternalIP: "10.0.0.10"},
			{Name: "worker-b.internal", Ready: true, InternalIP: "10.0.0.11"},
		},
		placements: map[string]sandbox.TaskPlacement{},
		rotateResp: sandbox.RotateResponse{Rotated: true, NodeName: "worker-b.internal"},
	}
	s, _, task := newRotationTestHarness(t, stub)
	stub.placements[task.ID] = sandbox.TaskPlacement{
		TaskID:   task.ID,
		NodeName: "worker-a.internal",
		Backend:  sandbox.BackendKubernetes,
	}

	// Normal fact must NOT trigger rotation.
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "HTTP 200 on /health"}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	rotated, err := s.CheckTaskRotation(context.Background(), task)
	if err != nil || rotated {
		t.Fatalf("normal fact rotated=%v err=%v, want false/nil", rotated, err)
	}
	if node, backend, ok := s.TaskPlacement(task.ID); !ok || node != "worker-a.internal" || backend != sandbox.BackendKubernetes {
		t.Fatalf("placement = (%q,%q,%v), want (worker-a.internal,kubernetes,true)", node, backend, ok)
	}

	// EGRESS-BLOCKED: fact triggers Kill + Rotate excluding worker-a.internal.
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary": agent.EgressBlockedMarker + " target.example.com — all requests return 403 WAF block from this host",
	}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	resetsBefore := task.planResets.Load()
	rotated, err = s.CheckTaskRotation(context.Background(), task)
	if err != nil || !rotated {
		t.Fatalf("marker fact rotated=%v err=%v, want true/nil", rotated, err)
	}
	if len(stub.kills) != 1 || stub.kills[0] != task.ID {
		t.Fatalf("kills = %v, want [%s]", stub.kills, task.ID)
	}
	if len(stub.rotates) != 1 || stub.rotates[0].TaskID != task.ID || !slices.Equal(stub.rotates[0].Req.ExcludeNodes, []string{"worker-a.internal"}) {
		t.Fatalf("rotates = %+v, want exclude=[worker-a.internal]", stub.rotates)
	}
	if task.planResets.Load() != resetsBefore+1 {
		t.Fatalf("expected ResumePlanning to bump planResets: before=%d after=%d", resetsBefore, task.planResets.Load())
	}
	if node, _, ok := s.TaskPlacement(task.ID); !ok || node != "worker-b.internal" {
		t.Fatalf("post-rotation placement = (%q,%v), want worker-b.internal", node, ok)
	}

	// FleetFactsForTask must surface the rotation with short names, marker, and no IPs.
	facts := s.FleetFactsForTask(task.ID)
	for _, want := range []string{
		"Runtime fleet: 2 of 2 hosts ready.",
		agent.EgressBlockedMarker,
		"worker-a",
		"worker-b",
	} {
		if !strings.Contains(facts, want) {
			t.Fatalf("FleetFactsForTask missing %q:\n%s", want, facts)
		}
	}
	for _, forbidden := range []string{"10.0.0.10", "10.0.0.11", ".internal"} {
		if strings.Contains(facts, forbidden) {
			t.Fatalf("FleetFactsForTask leaked %q:\n%s", forbidden, facts)
		}
	}
}

func TestRotationMonitorNoProgressSignals(t *testing.T) {
	t.Run("planner stalled triggers rotation and ResumePlanning clears recovery state", func(t *testing.T) {
		stub := &stubSandboxClient{
			nodes: []sandbox.NodeInfo{
				{Name: "node-a", Ready: true},
				{Name: "node-b", Ready: true},
			},
			placements: map[string]sandbox.TaskPlacement{},
			rotateResp: sandbox.RotateResponse{Rotated: true, NodeName: "node-b"},
		}
		s, _, task := newRotationTestHarness(t, stub)
		stub.placements[task.ID] = sandbox.TaskPlacement{TaskID: task.ID, NodeName: "node-a", Backend: sandbox.BackendKubernetes}

		snap, err := task.Store.PlanningSnapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SavePlanningProgress(context.Background(), snap, "stalled", "no progress on target", nil); err != nil {
			t.Fatal(err)
		}
		rotated, err := s.CheckTaskRotation(context.Background(), task)
		if err != nil || !rotated {
			t.Fatalf("stalled planner rotated=%v err=%v, want true/nil", rotated, err)
		}
		if len(stub.kills) != 1 || len(stub.rotates) != 1 || !slices.Equal(stub.rotates[0].Req.ExcludeNodes, []string{"node-a"}) {
			t.Fatalf("kills=%v rotates=%+v", stub.kills, stub.rotates)
		}
		// ResumePlanning should have cleared planner_progress so planning can resume.
		prog, err := task.Store.PlanningProgress(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if prog.State != "" {
			t.Fatalf("planner_progress state = %q after rotation resume, want empty (reset)", prog.State)
		}
		facts := s.FleetFactsForTask(task.ID)
		if !strings.Contains(facts, "Sustained no-progress was observed on node-a; this task's worker was rotated to node-b.") {
			t.Fatalf("unexpected no-progress fleetFacts: %q", facts)
		}
	})

	t.Run("worker repeated tool failure hook triggers rotation", func(t *testing.T) {
		stub := &stubSandboxClient{
			nodes: []sandbox.NodeInfo{
				{Name: "node-a", Ready: true},
				{Name: "node-b", Ready: true},
			},
			placements: map[string]sandbox.TaskPlacement{},
			rotateResp: sandbox.RotateResponse{Rotated: true, NodeName: "node-b"},
		}
		s, _, task := newRotationTestHarness(t, stub)
		stub.placements[task.ID] = sandbox.TaskPlacement{TaskID: task.ID, NodeName: "node-a", Backend: sandbox.BackendKubernetes}

		s.engine.notifyWorkerNoProgress(task.ID, "repeated Bash tool failures (3x)")
		rotated, err := s.CheckTaskRotation(context.Background(), task)
		if err != nil || !rotated {
			t.Fatalf("worker fail loop rotated=%v err=%v, want true/nil", rotated, err)
		}
		if len(stub.kills) != 1 || len(stub.rotates) != 1 || !slices.Equal(stub.rotates[0].Req.ExcludeNodes, []string{"node-a"}) {
			t.Fatalf("kills=%v rotates=%+v", stub.kills, stub.rotates)
		}
	})
}

func TestRotationMonitorCooldown(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	stub := &stubSandboxClient{
		nodes: []sandbox.NodeInfo{
			{Name: "node-a", Ready: true},
			{Name: "node-b", Ready: true},
			{Name: "node-c", Ready: true},
		},
		placements: map[string]sandbox.TaskPlacement{},
	}
	s, _, task := newRotationTestHarness(t, stub)
	s.rotNow = func() time.Time { return now }
	s.SetRotationCooldown(10 * time.Minute)
	stub.placements[task.ID] = sandbox.TaskPlacement{TaskID: task.ID, NodeName: "node-a", Backend: sandbox.BackendKubernetes}
	stub.rotateFn = func(_ context.Context, taskID string, req sandbox.RotateRequest) (sandbox.RotateResponse, error) {
		next := "node-b"
		if slices.Contains(req.ExcludeNodes, "node-b") {
			next = "node-c"
		}
		stub.mu.Lock()
		stub.placements[taskID] = sandbox.TaskPlacement{TaskID: taskID, NodeName: next, Backend: sandbox.BackendKubernetes}
		stub.mu.Unlock()
		return sandbox.RotateResponse{Rotated: true, NodeName: next}, nil
	}

	// First block on node-a rotates to node-b.
	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": agent.EgressBlockedMarker + " target 1"}, 5, "confirmed", "worker", nil)
	if rotated, err := s.CheckTaskRotation(context.Background(), task); err != nil || !rotated {
		t.Fatalf("first rotate = (%v,%v), want true/nil", rotated, err)
	}

	// Immediate second block on node-b (1 minute later) is blocked by cooldown.
	now = now.Add(1 * time.Minute)
	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": agent.EgressBlockedMarker + " target 2"}, 5, "confirmed", "worker", nil)
	if rotated, err := s.CheckTaskRotation(context.Background(), task); err != nil || rotated {
		t.Fatalf("cooldown rotate = (%v,%v), want false/nil", rotated, err)
	}
	if len(stub.rotates) != 1 || len(stub.kills) != 1 {
		t.Fatalf("cooldown failed: kills=%d rotates=%d", len(stub.kills), len(stub.rotates))
	}

	// After cooldown elapses, a new block rotates node-b -> node-c excluding [node-a, node-b].
	now = now.Add(10 * time.Minute)
	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": agent.EgressBlockedMarker + " target 3"}, 5, "confirmed", "worker", nil)
	if rotated, err := s.CheckTaskRotation(context.Background(), task); err != nil || !rotated {
		t.Fatalf("post-cooldown rotate = (%v,%v), want true/nil", rotated, err)
	}
	if len(stub.rotates) != 2 || !slices.Equal(stub.rotates[1].Req.ExcludeNodes, []string{"node-a", "node-b"}) {
		t.Fatalf("second rotate = %+v", stub.rotates)
	}
}

func TestRotationMonitorDockerModeNoOp(t *testing.T) {
	stub := &stubSandboxClient{
		nodes:      []sandbox.NodeInfo{{Name: "docker-host", Ready: true}},
		placements: map[string]sandbox.TaskPlacement{},
	}
	s, _, task := newRotationTestHarness(t, stub)
	stub.placements[task.ID] = sandbox.TaskPlacement{TaskID: task.ID, NodeName: "docker-host", Backend: sandbox.BackendDocker}

	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": agent.EgressBlockedMarker + " target.example.com WAF 403"}, 5, "confirmed", "worker", nil)
	rotated, err := s.CheckTaskRotation(context.Background(), task)
	if err != nil || rotated {
		t.Fatalf("docker mode rotated=%v err=%v, want false/nil", rotated, err)
	}
	if len(stub.kills) != 0 || len(stub.rotates) != 0 {
		t.Fatalf("docker mode must not kill or rotate: kills=%v rotates=%v", stub.kills, stub.rotates)
	}
	rot := s.TaskRotation(task.ID)
	if !rot.DetectedBlocked {
		t.Fatalf("docker mode should record DetectedBlocked: %+v", rot)
	}
	facts := s.FleetFactsForTask(task.ID)
	if !strings.Contains(facts, agent.EgressBlockedMarker) || !strings.Contains(facts, "no alternative host is available for rotation") {
		t.Fatalf("docker mode fleetFacts did not surface block: %q", facts)
	}
	if strings.Contains(facts, "Runtime fleet:") {
		t.Fatalf("single-host docker mode must not emit multi-host Runtime fleet line: %q", facts)
	}
}

func TestRotationMonitorAllNodesExcludedNoOp(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	stub := &stubSandboxClient{
		nodes: []sandbox.NodeInfo{
			{Name: "node-a", Ready: true},
			{Name: "node-b", Ready: true},
		},
		placements: map[string]sandbox.TaskPlacement{},
	}
	s, _, task := newRotationTestHarness(t, stub)
	s.rotNow = func() time.Time { return now }
	s.SetRotationCooldown(time.Minute)
	stub.placements[task.ID] = sandbox.TaskPlacement{TaskID: task.ID, NodeName: "node-a", Backend: sandbox.BackendKubernetes}
	stub.rotateFn = func(_ context.Context, taskID string, _ sandbox.RotateRequest) (sandbox.RotateResponse, error) {
		stub.mu.Lock()
		stub.placements[taskID] = sandbox.TaskPlacement{TaskID: taskID, NodeName: "node-b", Backend: sandbox.BackendKubernetes}
		stub.mu.Unlock()
		return sandbox.RotateResponse{Rotated: true, NodeName: "node-b"}, nil
	}

	// First block rotates node-a -> node-b (node-a excluded).
	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": agent.EgressBlockedMarker + " blocked on a"}, 5, "confirmed", "worker", nil)
	if rotated, err := s.CheckTaskRotation(context.Background(), task); err != nil || !rotated {
		t.Fatalf("first rotate = (%v,%v)", rotated, err)
	}

	// After cooldown, a block on node-b would exclude all 2 schedulable nodes -> no-op.
	now = now.Add(5 * time.Minute)
	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": agent.EgressBlockedMarker + " blocked on b"}, 5, "confirmed", "worker", nil)
	if rotated, err := s.CheckTaskRotation(context.Background(), task); err != nil || rotated {
		t.Fatalf("all-excluded rotate = (%v,%v), want false/nil", rotated, err)
	}
	if len(stub.kills) != 1 || len(stub.rotates) != 1 {
		t.Fatalf("all-excluded must not kill or rotate again: kills=%d rotates=%d", len(stub.kills), len(stub.rotates))
	}
}

// minimalOldRunnerClient implements only the pre-Phase-3 5-method SandboxClient.
type minimalOldRunnerClient struct{}

func (minimalOldRunnerClient) Health(context.Context) (sandbox.HealthResponse, error) {
	return sandbox.HealthResponse{OK: true, Docker: true}, nil
}
func (minimalOldRunnerClient) Nodes(context.Context) ([]sandbox.NodeInfo, error) {
	return []sandbox.NodeInfo{{Name: "a", Ready: true}, {Name: "b", Ready: true}}, nil
}
func (minimalOldRunnerClient) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}
func (minimalOldRunnerClient) Kill(context.Context, string) (sandbox.KillResponse, error) {
	return sandbox.KillResponse{Killed: true}, nil
}
func (minimalOldRunnerClient) Delete(context.Context, string) (sandbox.DeleteResponse, error) {
	return sandbox.DeleteResponse{Deleted: true}, nil
}

func TestRotationMonitorDegradesCleanlyOnOldRunner(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("Old runner compat", "Check compat", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	_ = m.SetTaskStatus(task.ID, "running")

	s := &Server{m: m, sandboxClient: minimalOldRunnerClient{}, sandboxMode: sandbox.ModeRequired}
	s.pollFleet()
	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": agent.EgressBlockedMarker + " blocked"}, 5, "confirmed", "worker", nil)
	if rotated, err := s.CheckTaskRotation(context.Background(), task); err != nil || rotated {
		t.Fatalf("old runner compat = (%v,%v), want false/nil", rotated, err)
	}
}

func TestFleetEngagementSkillContractAndVisibility(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "skills", "fleet-engagement", "SKILL.md"))
	if err != nil {
		t.Fatalf("read fleet-engagement SKILL.md: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, agent.EgressBlockedMarker) {
		t.Fatalf("fleet-engagement SKILL.md missing marker %q", agent.EgressBlockedMarker)
	}
	for _, r := range text {
		if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) {
			t.Fatalf("fleet-engagement SKILL.md contains CJK rune %q", r)
		}
	}

	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	// Clear any prior test-DB toggle-off state, then reopen so seedBuiltinSkillVisibility runs fresh.
	_, _ = m.pg.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name='fleet-engagement'`)
	_ = m.Close()

	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m2.Close() })

	for _, agentKey := range []string{"planner", "mainagent", "worker"} {
		a, err := m2.pg.GetAgentByKey(agentKey)
		if err != nil || a == nil {
			t.Fatalf("GetAgentByKey(%q): a=%v err=%v", agentKey, a, err)
		}
		var enabled bool
		if err := m2.pg.QueryRow(`SELECT enabled FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name='fleet-engagement'`, a.ID).Scan(&enabled); err != nil {
			t.Fatalf("fleet-engagement visibility for %s: %v", agentKey, err)
		}
		if !enabled {
			t.Fatalf("fleet-engagement visibility for %s is disabled, want enabled", agentKey)
		}
	}
}
