package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	// EnvRotationCooldown optionally overrides the per-task rotation cooldown
	// duration (Go duration syntax, e.g. "10m", "2m"). Defaults to 10m.
	EnvRotationCooldown = "ARTEX_ROTATION_COOLDOWN"

	defaultRotationCooldown = 10 * time.Minute
	rotationPollInterval    = 10 * time.Second

	rotationTriggerEgressBlocked = "egress_blocked"
	rotationTriggerNoProgress    = "no_progress"
)

// taskPlacementClient is the optional SandboxClient capability for querying
// which host runs a task's worker. Older runners / minimal stubs omit it and
// degrade cleanly without failing the panel.
type taskPlacementClient interface {
	Placement(ctx context.Context, taskID string) (sandbox.TaskPlacement, error)
}

// taskRotateClient is the optional SandboxClient capability for recreating a
// task's worker+proxy runtime excluding blocked nodes.
type taskRotateClient interface {
	Rotate(ctx context.Context, taskID string, req sandbox.RotateRequest) (sandbox.RotateResponse, error)
}

// TaskRotationSnapshot is a race-free view of a task's in-memory placement and
// rotation state.
type TaskRotationSnapshot struct {
	NodeName        string
	Backend         string
	ExcludedNodes   []string
	RotatedFrom     string
	RotatedTo       string
	LastRotatedAt   time.Time
	LastReason      string
	TriggerKind     string // "egress_blocked" | "no_progress"
	DetectedBlocked bool
}

type taskRotationState struct {
	NodeName        string
	Backend         string
	ExcludedNodes   []string
	RotatedFrom     string
	RotatedTo       string
	LastRotatedAt   time.Time
	LastReason      string
	TriggerKind     string
	DetectedBlocked bool

	handledFacts    map[int64]bool
	lastProgressKey string
	failLoopCount   int
	handledFailLoop int
	failLoopReason  string
}

func (s *Server) rotationNow() time.Time {
	s.rotMu.RLock()
	fn := s.rotNow
	s.rotMu.RUnlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

// SetRotationCooldown overrides the per-task rotation cooldown interval.
func (s *Server) SetRotationCooldown(d time.Duration) {
	s.rotMu.Lock()
	s.rotCooldown = d
	s.rotMu.Unlock()
}

func (s *Server) rotationCooldown() time.Duration {
	s.rotMu.RLock()
	d := s.rotCooldown
	s.rotMu.RUnlock()
	if d > 0 {
		return d
	}
	if raw := strings.TrimSpace(os.Getenv(EnvRotationCooldown)); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			return parsed
		}
	}
	return defaultRotationCooldown
}

func (s *Server) rotationStateLocked(taskID string) *taskRotationState {
	if s.rotations == nil {
		s.rotations = map[string]*taskRotationState{}
	}
	st := s.rotations[taskID]
	if st == nil {
		st = &taskRotationState{handledFacts: map[int64]bool{}}
		s.rotations[taskID] = st
	}
	return st
}

// TaskPlacement returns the last-known placement (node name, backend) recorded
// in memory for taskID.
func (s *Server) TaskPlacement(taskID string) (nodeName, backend string, ok bool) {
	s.rotMu.RLock()
	defer s.rotMu.RUnlock()
	st := s.rotations[taskID]
	if st == nil || (st.NodeName == "" && st.Backend == "") {
		return "", "", false
	}
	return st.NodeName, st.Backend, true
}

// TaskRotation returns a defensive snapshot of a task's placement and rotation state.
func (s *Server) TaskRotation(taskID string) TaskRotationSnapshot {
	s.rotMu.RLock()
	defer s.rotMu.RUnlock()
	st := s.rotations[taskID]
	if st == nil {
		return TaskRotationSnapshot{}
	}
	return TaskRotationSnapshot{
		NodeName:        st.NodeName,
		Backend:         st.Backend,
		ExcludedNodes:   slices.Clone(st.ExcludedNodes),
		RotatedFrom:     st.RotatedFrom,
		RotatedTo:       st.RotatedTo,
		LastRotatedAt:   st.LastRotatedAt,
		LastReason:      st.LastReason,
		TriggerKind:     st.TriggerKind,
		DetectedBlocked: st.DetectedBlocked,
	}
}

// RecordTaskPlacement records a task's worker host placement in memory.
func (s *Server) RecordTaskPlacement(taskID, nodeName, backend string) {
	if taskID == "" || (nodeName == "" && backend == "") {
		return
	}
	s.rotMu.Lock()
	st := s.rotationStateLocked(taskID)
	if nodeName != "" {
		st.NodeName = nodeName
	}
	if backend != "" {
		st.Backend = backend
	}
	s.rotMu.Unlock()
}

// RecordWorkerNoProgress notes a worker-side repeated-failure / sweep-loop
// no-progress signal for taskID so the rotation monitor can react to it.
func (s *Server) RecordWorkerNoProgress(taskID, reason string) {
	if taskID == "" {
		return
	}
	s.rotMu.Lock()
	st := s.rotationStateLocked(taskID)
	st.failLoopCount++
	st.failLoopReason = strings.TrimSpace(reason)
	s.rotMu.Unlock()
}

// ClearTaskRotation drops in-memory placement and rotation state for a deleted task.
func (s *Server) ClearTaskRotation(taskID string) {
	if taskID == "" {
		return
	}
	s.rotMu.Lock()
	delete(s.rotations, taskID)
	s.rotMu.Unlock()
}

// RefreshTaskPlacement queries the runner's placement endpoint for taskID and
// records the result in memory. Degrades cleanly when the runner does not
// implement placement reporting (older runner / 501 / 404).
func (s *Server) RefreshTaskPlacement(ctx context.Context, taskID string) (sandbox.TaskPlacement, bool) {
	if s.sandboxClient == nil || taskID == "" {
		return sandbox.TaskPlacement{}, false
	}
	pc, ok := s.sandboxClient.(taskPlacementClient)
	if !ok {
		return sandbox.TaskPlacement{}, false
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p, err := pc.Placement(pctx, taskID)
	if err != nil {
		if !errors.Is(err, sandbox.ErrNotSupported) && !errors.Is(err, sandbox.ErrNotFound) {
			log.Printf("[fleet-rotation] task %s placement lookup failed: %v", taskID, err)
		}
		return sandbox.TaskPlacement{}, false
	}
	s.RecordTaskPlacement(taskID, p.NodeName, p.Backend)
	return p, true
}

func extractFactText(raw json.RawMessage) string {
	var p struct {
		Summary string `json:"summary"`
		Text    string `json:"text"`
		Detail  string `json:"detail"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return ""
	}
	if agent.HasEgressBlockedMarker(p.Summary) {
		return strings.TrimSpace(p.Summary)
	}
	if agent.HasEgressBlockedMarker(p.Text) {
		return strings.TrimSpace(p.Text)
	}
	if agent.HasEgressBlockedMarker(p.Detail) {
		return strings.TrimSpace(p.Detail)
	}
	return ""
}

func nodeHasBlockingTaint(taints []string) bool {
	for _, t := range taints {
		if strings.HasSuffix(t, ":NoSchedule") || strings.HasSuffix(t, ":NoExecute") {
			return true
		}
	}
	return false
}

func schedulableFleetNodes(nodes []sandbox.NodeInfo) []string {
	var out []string
	for _, n := range nodes {
		if n.Name != "" && n.Ready && !n.Unschedulable && !nodeHasBlockingTaint(n.Taints) {
			out = append(out, n.Name)
		}
	}
	sort.Strings(out)
	return out
}

// shortNodeName turns a node hostname into a concise display label for prompt
// surfacing, stripping domain suffixes and never exposing IP addresses.
func shortNodeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "unknown host"
	}
	if net.ParseIP(name) != nil {
		return "another host"
	}
	if head, _, ok := strings.Cut(name, "."); ok && head != "" {
		if net.ParseIP(head) != nil {
			return "another host"
		}
		return head
	}
	return name
}

// CheckTaskRotation evaluates one active task for placement and block/no-progress
// signals, rotating its worker to a different Kubernetes node when appropriate.
// Returns (true, nil) when a rotation actually took place.
func (s *Server) CheckTaskRotation(ctx context.Context, t *Task) (bool, error) {
	if s == nil || t == nil || s.sandboxClient == nil || t.Store == nil {
		return false, nil
	}
	life := t.lifecycleSnapshot()
	if life.Paused || life.Queued || isTerminalStatus(life.Status) {
		return false, nil
	}
	if s.engine != nil && (s.engine.IsPaused(t.ID) || s.engine.IsDeleting(t.ID)) {
		return false, nil
	}

	s.RefreshTaskPlacement(ctx, t.ID)
	currentNode, backend, hasPlacement := s.TaskPlacement(t.ID)
	if !hasPlacement || (currentNode == "" && backend != sandbox.BackendDocker) {
		return false, nil
	}

	triggerKind, triggerReason, matchedFactID, matchedProgressKey, matchedFailLoop := s.detectRotationSignal(ctx, t)
	if triggerKind == "" {
		return false, nil
	}

	// Mark this signal handled so a no-op (cooldown, single-host, all-excluded)
	// does not spam logs on every monitor tick.
	s.rotMu.Lock()
	st := s.rotationStateLocked(t.ID)
	if matchedFactID > 0 {
		st.handledFacts[matchedFactID] = true
	}
	if matchedProgressKey != "" {
		st.lastProgressKey = matchedProgressKey
	}
	if matchedFailLoop > st.handledFailLoop {
		st.handledFailLoop = matchedFailLoop
	}
	prevExcluded := slices.Clone(st.ExcludedNodes)
	lastRotatedAt := st.LastRotatedAt
	s.rotMu.Unlock()

	now := s.rotationNow()

	// Single-host Docker backend: detect, record, and surface, but never rotate.
	if backend == sandbox.BackendDocker {
		log.Printf("[fleet-rotation] task %s: %s on single-host docker backend (%s) — rotation no-op (%s)", t.ID, triggerKind, shortNodeName(currentNode), triggerReason)
		s.rotMu.Lock()
		st := s.rotationStateLocked(t.ID)
		st.DetectedBlocked = true
		st.TriggerKind = triggerKind
		st.LastReason = triggerReason
		st.RotatedFrom = currentNode
		s.rotMu.Unlock()
		s.emitRotationActivity(t, fmt.Sprintf("Target block (%s) detected on single-host deployment; no alternative host available for rotation.", triggerKind))
		return false, nil
	}

	// Cooldown check: avoid thrashing between hosts.
	cooldown := s.rotationCooldown()
	if !lastRotatedAt.IsZero() && now.Sub(lastRotatedAt) < cooldown {
		log.Printf("[fleet-rotation] task %s: skipping rotation off %s (cooldown %v active, %v remaining)",
			t.ID, shortNodeName(currentNode), cooldown, cooldown-now.Sub(lastRotatedAt))
		return false, nil
	}

	// Verify fleet inventory and never-deadlock invariant: at least one
	// schedulable node must remain outside candidateExcluded.
	fleet := s.FleetSnapshot()
	if len(fleet.Nodes) == 0 {
		s.pollFleet()
		fleet = s.FleetSnapshot()
	}
	schedulable := schedulableFleetNodes(fleet.Nodes)
	if len(schedulable) < 2 {
		log.Printf("[fleet-rotation] task %s: %s detected on %s with %d schedulable host(s) — rotation no-op",
			t.ID, triggerKind, shortNodeName(currentNode), len(schedulable))
		s.rotMu.Lock()
		st := s.rotationStateLocked(t.ID)
		st.DetectedBlocked = true
		st.TriggerKind = triggerKind
		st.LastReason = triggerReason
		st.RotatedFrom = currentNode
		s.rotMu.Unlock()
		s.emitRotationActivity(t, fmt.Sprintf("Target block (%s) detected; fewer than 2 schedulable hosts available, rotation skipped.", triggerKind))
		return false, nil
	}

	candidateExcluded := append(slices.Clone(prevExcluded), currentNode)
	sort.Strings(candidateExcluded)
	candidateExcluded = slices.Compact(candidateExcluded)

	exclSet := make(map[string]struct{}, len(candidateExcluded))
	for _, n := range candidateExcluded {
		exclSet[n] = struct{}{}
	}
	remaining := 0
	for _, n := range schedulable {
		if _, blocked := exclSet[n]; !blocked {
			remaining++
		}
	}
	if remaining == 0 {
		log.Printf("[fleet-rotation] task %s: all schedulable nodes excluded (%v); rotation no-op (never deadlock)",
			t.ID, candidateExcluded)
		s.rotMu.Lock()
		st := s.rotationStateLocked(t.ID)
		st.DetectedBlocked = true
		st.TriggerKind = triggerKind
		st.LastReason = triggerReason
		s.rotMu.Unlock()
		return false, nil
	}

	rc, ok := s.sandboxClient.(taskRotateClient)
	if !ok {
		log.Printf("[fleet-rotation] task %s: sandbox client does not support rotation; skipping", t.ID)
		return false, nil
	}

	// Step 1: Stop the current worker via the existing kill path.
	kctx, kcancel := context.WithTimeout(ctx, 10*time.Second)
	if _, kerr := s.sandboxClient.Kill(kctx, t.ID); kerr != nil && !errors.Is(kerr, sandbox.ErrNotFound) {
		log.Printf("[fleet-rotation] task %s: kill before rotate: %v", t.ID, kerr)
	}
	kcancel()

	// Step 2: Recreate the task's worker+proxy runtime excluding the blocked node(s).
	var scopeDomains, scopeCIDRs []string
	if s.m != nil && s.m.pg != nil {
		dataDir := ""
		if s.engine != nil {
			dataDir = s.engine.sandboxDataDir
		}
		info := taskSandboxRunInfo(s.m.pg, dataDir, t.ID)
		scopeDomains, scopeCIDRs = info.ScopeDomains, info.ScopeCIDRs
	}
	rctx, rcancel := context.WithTimeout(ctx, 2*time.Minute)
	resp, err := rc.Rotate(rctx, t.ID, sandbox.RotateRequest{
		ExcludeNodes: candidateExcluded,
		ScopeDomains: scopeDomains,
		ScopeCIDRs:   scopeCIDRs,
	})
	rcancel()
	if err != nil {
		if errors.Is(err, sandbox.ErrNotSupported) || errors.Is(err, sandbox.ErrNotFound) {
			log.Printf("[fleet-rotation] task %s: runner does not support rotation (%v); degrading to no-op", t.ID, err)
			return false, nil
		}
		log.Printf("[fleet-rotation] task %s: rotate failed: %v", t.ID, err)
		return false, err
	}
	if !resp.Rotated {
		log.Printf("[fleet-rotation] task %s: runner declined rotation (%s)", t.ID, resp.Reason)
		return false, nil
	}

	newNode := resp.NodeName
	s.rotMu.Lock()
	st = s.rotationStateLocked(t.ID)
	st.ExcludedNodes = candidateExcluded
	if newNode != "" {
		st.NodeName = newNode
	}
	st.RotatedFrom = currentNode
	st.RotatedTo = newNode
	st.LastRotatedAt = now
	st.LastReason = triggerReason
	st.TriggerKind = triggerKind
	st.DetectedBlocked = true
	s.rotMu.Unlock()

	log.Printf("[fleet-rotation] task %s: rotated worker from %s to %s (%s: %s)",
		t.ID, shortNodeName(currentNode), shortNodeName(newNode), triggerKind, triggerReason)
	s.emitRotationActivity(t, fmt.Sprintf("Worker rotated from %s to %s after %s; resuming task.",
		shortNodeName(currentNode), shortNodeName(newNode), triggerKind))

	// Step 3: Resume planning on the existing task without resetting transcripts,
	// intents, goals, or workspace.
	if s.engine != nil {
		s.engine.ResumePlanning(t)
	}
	return true, nil
}

func (s *Server) detectRotationSignal(ctx context.Context, t *Task) (kind, reason string, factID int64, progressKey string, failLoop int) {
	s.rotMu.RLock()
	st := s.rotations[t.ID]
	var handledFacts map[int64]bool
	var lastProgressKey string
	var failLoopCount, handledFailLoop int
	var failLoopReason string
	if st != nil {
		handledFacts = make(map[int64]bool, len(st.handledFacts))
		for id := range st.handledFacts {
			handledFacts[id] = true
		}
		lastProgressKey = st.lastProgressKey
		failLoopCount = st.failLoopCount
		handledFailLoop = st.handledFailLoop
		failLoopReason = st.failLoopReason
	}
	s.rotMu.RUnlock()

	// Signal (a): new fact carrying the EGRESS-BLOCKED: marker.
	facts, err := t.Store.ListByKind(db.KindFact, 50)
	if err == nil {
		for _, f := range facts {
			if f == nil || handledFacts[f.ID] {
				continue
			}
			if text := extractFactText(f.Payload); text != "" {
				return rotationTriggerEgressBlocked, text, f.ID, "", 0
			}
		}
	}

	// Signal (b1): repeated worker tool failures / sweep loop tracked by engine.
	if failLoopCount > handledFailLoop {
		r := failLoopReason
		if r == "" {
			r = "repeated worker tool failures"
		}
		return rotationTriggerNoProgress, r, 0, "", failLoopCount
	}

	// Signal (b2): sustained planner no-progress (stalled / needs_attention).
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	prog, err := t.Store.PlanningProgress(pctx)
	cancel()
	if err == nil && (prog.State == "stalled" || prog.State == "needs_attention") {
		key := fmt.Sprintf("%s:%d:%s", prog.State, prog.Failures, prog.Fingerprint)
		if key != lastProgressKey {
			r := fmt.Sprintf("planner %s (failures=%d): %s", prog.State, prog.Failures, strings.TrimSpace(prog.Reason))
			return rotationTriggerNoProgress, r, 0, key, 0
		}
	}

	return "", "", 0, "", 0
}

func (s *Server) emitRotationActivity(t *Task, summary string) {
	if s.engine == nil || t == nil || t.Store == nil {
		return
	}
	s.engine.emitActivity(t, db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: summary,
	})
}

// CheckRotations runs one pass of the rotation monitor over all active tasks.
func (s *Server) CheckRotations(ctx context.Context) {
	if s == nil || s.m == nil || s.sandboxClient == nil {
		return
	}
	for _, t := range s.m.List() {
		if ctx.Err() != nil {
			return
		}
		_, _ = s.CheckTaskRotation(ctx, t)
	}
}

// watchRotations polls active tasks for placement updates and block/no-progress
// signals until the server context is cancelled.
func (s *Server) watchRotations() {
	if s.sandboxClient == nil {
		return
	}
	tick := time.NewTicker(rotationPollInterval)
	defer tick.Stop()
	var done <-chan struct{}
	if s.ctx != nil {
		done = s.ctx.Done()
	}
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			ctx := s.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			s.CheckRotations(ctx)
		}
	}
}
