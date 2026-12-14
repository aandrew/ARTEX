package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// TestSandboxFleetWatcherAndFacts verifies the in-memory fleet watcher
// snapshot semantics (success updates nodes/ready/timestamp and clears Err;
// errors preserve last-known nodes while recording Err) and the prompt fact
// rendering rules (nil runner, 0 nodes, or <2 ready nodes render empty; 2+
// ready nodes render counts only without hostnames or IPs).
func TestSandboxFleetWatcherAndFacts(t *testing.T) {
	s := &Server{}
	if got := s.fleetFacts(); got != "" {
		t.Fatalf("nil sandboxClient fleetFacts = %q, want empty", got)
	}

	stub := &stubSandboxClient{nodes: []sandbox.NodeInfo{
		{Name: "single-host", Ready: true, InternalIP: "10.0.0.1"},
	}}
	s.sandboxClient = stub
	s.pollFleet()

	st := s.FleetSnapshot()
	if len(st.Nodes) != 1 || st.Ready != 1 || st.Err != "" || st.CheckedAt.IsZero() {
		t.Fatalf("single-host snapshot = %+v", st)
	}
	if got := s.fleetFacts(); got != "" {
		t.Fatalf("single-host fleetFacts = %q, want empty", got)
	}

	// Multi-host fleet: 2 ready + 1 not ready + 1 cordoned -> 2 of 4 hosts ready.
	stub.mu.Lock()
	stub.nodes = []sandbox.NodeInfo{
		{Name: "worker-a.internal", Ready: true, InternalIP: "10.0.0.10"},
		{Name: "worker-b.internal", Ready: true, InternalIP: "10.0.0.11"},
		{Name: "worker-c.internal", Ready: false, InternalIP: "10.0.0.12"},
		{Name: "worker-d.internal", Ready: true, Unschedulable: true, InternalIP: "10.0.0.13"},
	}
	stub.mu.Unlock()
	s.pollFleet()

	st = s.FleetSnapshot()
	if len(st.Nodes) != 4 || st.Ready != 2 || st.Err != "" || st.CheckedAt.IsZero() {
		t.Fatalf("multi-host snapshot = %+v", st)
	}
	facts := s.fleetFacts()
	if !strings.Contains(facts, "Runtime fleet: 2 of 4 hosts ready.") {
		t.Fatalf("multi-host fleetFacts = %q", facts)
	}
	for _, forbidden := range []string{"worker-a", "worker-b", "10.0.0."} {
		if strings.Contains(facts, forbidden) {
			t.Fatalf("fleetFacts leaked host/IP %q: %q", forbidden, facts)
		}
	}

	// Mutating the returned snapshot slice must not affect the server's state.
	st.Nodes[0].Name = "mutated"
	if s.FleetSnapshot().Nodes[0].Name != "worker-a.internal" {
		t.Fatal("FleetSnapshot did not return a defensive copy of Nodes")
	}

	// Runner error keeps last-known nodes and records Err.
	checkedBefore := st.CheckedAt
	stub.mu.Lock()
	stub.nodesEr = errors.New("runner unreachable")
	stub.mu.Unlock()
	s.pollFleet()

	stErr := s.FleetSnapshot()
	if len(stErr.Nodes) != 4 || stErr.Ready != 2 || stErr.Err != "runner unreachable" || !stErr.CheckedAt.Equal(checkedBefore) {
		t.Fatalf("error snapshot = %+v", stErr)
	}
	if got := s.fleetFacts(); got == "" {
		t.Fatal("fleetFacts dropped last-known fleet on transient error")
	}

	// Recovery clears Err.
	stub.mu.Lock()
	stub.nodesEr = nil
	stub.nodes = []sandbox.NodeInfo{
		{Name: "worker-a.internal", Ready: true},
		{Name: "worker-b.internal", Ready: true},
		{Name: "worker-c.internal", Ready: true},
	}
	stub.mu.Unlock()
	s.pollFleet()

	stRec := s.FleetSnapshot()
	if len(stRec.Nodes) != 3 || stRec.Ready != 3 || stRec.Err != "" {
		t.Fatalf("recovered snapshot = %+v", stRec)
	}
	if got := s.fleetFacts(); !strings.Contains(got, "Runtime fleet: 3 of 3 hosts ready.") {
		t.Fatalf("recovered fleetFacts = %q", got)
	}
}
