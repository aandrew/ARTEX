package server

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

const fleetPollInterval = 30 * time.Second

// FleetState is the panel's in-memory snapshot of the sandbox runner's host
// inventory, refreshed periodically by watchFleet.
type FleetState struct {
	Nodes     []sandbox.NodeInfo
	Ready     int // schedulable nodes reporting Ready=true
	CheckedAt time.Time
	Err       string
}

// FleetSnapshot returns a race-free copy of the last-known fleet state.
func (s *Server) FleetSnapshot() FleetState {
	s.fleetMu.RLock()
	st := s.fleet
	st.Nodes = slices.Clone(st.Nodes)
	s.fleetMu.RUnlock()
	return st
}

// pollFleet refreshes the in-memory fleet snapshot from the configured sandbox
// runner. On error it keeps the last-known nodes and records Err.
func (s *Server) pollFleet() {
	if s.sandboxClient == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes, err := s.sandboxClient.Nodes(ctx)
	if err != nil {
		s.fleetMu.Lock()
		s.fleet.Err = err.Error()
		s.fleetMu.Unlock()
		return
	}
	ready := 0
	for _, n := range nodes {
		if n.Ready && !n.Unschedulable {
			ready++
		}
	}
	s.fleetMu.Lock()
	s.fleet = FleetState{
		Nodes:     slices.Clone(nodes),
		Ready:     ready,
		CheckedAt: time.Now(),
	}
	s.fleetMu.Unlock()
}

// watchFleet polls the sandbox runner's host inventory every 30s until the
// server context is cancelled. Started only when s.sandboxClient != nil.
func (s *Server) watchFleet() {
	if s.sandboxClient == nil {
		return
	}
	s.pollFleet()
	tick := time.NewTicker(fleetPollInterval)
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
			s.pollFleet()
		}
	}
}

// fleetFacts renders a compact runtime-fleet summary for planner and mainagent
// system prompts. Single-host deployments (or no runner) return "" so their
// prompts are unchanged. Hostnames and IPs are omitted — counts only.
func (s *Server) fleetFacts() string {
	if s.sandboxClient == nil {
		return ""
	}
	st := s.FleetSnapshot()
	if len(st.Nodes) == 0 || st.Ready < 2 {
		return ""
	}
	return fmt.Sprintf(
		"Runtime fleet: %d of %d hosts ready. Task workers are placed and spread across hosts by the platform automatically; concurrent tasks will run on different hosts. Findings and egress traffic are attributed per host.",
		st.Ready, len(st.Nodes),
	)
}
