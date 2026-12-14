package sandbox

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
)

// Backend is the container lifecycle backend used by RunnerServer (DockerBackend in production,
// fake backend in unit tests).
type Backend interface {
	Ping(ctx context.Context) error
	Recover(ctx context.Context) (int, error)
	WorkerCount() int
	Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error)
	Kill(ctx context.Context, taskID string) error
	Delete(ctx context.Context, taskID string) error
}

// RunnerServer implements the pinned HTTP API from CONTRACT.md §3.
type RunnerServer struct {
	token   string
	version string
	backend Backend
	mux     *http.ServeMux
}

// NewRunnerServer builds an authenticated RunnerServer. Empty token is refused.
func NewRunnerServer(token, version string, backend Backend) (*RunnerServer, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("ARTEX_RUNNER_TOKEN is required")
	}
	if version == "" {
		version = "dev"
	}
	rs := &RunnerServer{
		token:   token,
		version: version,
		backend: backend,
		mux:     http.NewServeMux(),
	}
	rs.mux.HandleFunc("POST /v1/tasks/{id}/mcp", rs.withAuth(rs.handleMCP))
	rs.mux.HandleFunc("GET /v1/health", rs.withAuth(rs.handleHealth))
	rs.mux.HandleFunc("GET /v1/nodes", rs.withAuth(rs.handleNodes))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/exec", rs.withAuth(rs.handleExec))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/kill", rs.withAuth(rs.handleKill))
	rs.mux.HandleFunc("GET /v1/tasks/{id}/placement", rs.withAuth(rs.handlePlacement))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/rotate", rs.withAuth(rs.handleRotate))
	rs.mux.HandleFunc("DELETE /v1/tasks/{id}", rs.withAuth(rs.handleDelete))
	return rs, nil
}

// Handler returns the HTTP handler for artex-runner.
func (rs *RunnerServer) Handler() http.Handler { return rs.mux }

func (rs *RunnerServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			writeRunnerErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		got := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(rs.token)) != 1 {
			writeRunnerErr(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
		next(w, r)
	}
}

func (rs *RunnerServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	dockerOK := rs.backend != nil && rs.backend.Ping(r.Context()) == nil
	workers := 0
	if rs.backend != nil {
		workers = rs.backend.WorkerCount()
	}
	resp := HealthResponse{
		OK:      dockerOK,
		Docker:  dockerOK,
		Workers: workers,
		Version: rs.version,
	}
	if !dockerOK {
		writeRunnerJSON(w, http.StatusConflict, resp)
		return
	}
	writeRunnerJSON(w, http.StatusOK, resp)
}

// handleNodes lists the hosts the backend can run tasks on: the panel's
// Hosts screen. Optional capability — a backend without NodesLister answers
// 501 so the panel can say the deployment does not expose hosts.
func (rs *RunnerServer) handleNodes(w http.ResponseWriter, r *http.Request) {
	lister, ok := rs.backend.(NodesLister)
	if !ok || lister == nil {
		writeRunnerErr(w, http.StatusNotImplemented, "this backend does not list hosts")
		return
	}
	nodes, err := lister.Nodes(r.Context())
	if err != nil {
		writeRunnerErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if nodes == nil {
		nodes = []NodeInfo{}
	}
	writeRunnerJSON(w, http.StatusOK, NodesResponse{Nodes: nodes})
}

func (rs *RunnerServer) handleExec(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req ExecRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if err := ValidateExecRequest(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if d := req.droppedScope; len(d) > 0 {
		if len(d) > 20 {
			d = append(d[:20:20], fmt.Sprintf("... %d more", len(req.droppedScope)-20))
		}
		log.Printf("[runner] task %s: dropped %d invalid scope entries: %q", taskID, len(req.droppedScope), d)
	}
	res, err := rs.backend.Exec(r.Context(), taskID, req)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, res)
}

func (rs *RunnerServer) handleKill(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := rs.backend.Kill(r.Context(), taskID); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, KillResponse{Killed: true})
}

func (rs *RunnerServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := rs.backend.Delete(r.Context(), taskID); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, DeleteResponse{Deleted: true})
}

// handlePlacement reports which host currently runs a task's worker.
// Optional capability — backends without PlacementReporter answer 501.
func (rs *RunnerServer) handlePlacement(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	reporter, ok := rs.backend.(PlacementReporter)
	if !ok || reporter == nil {
		writeRunnerErr(w, http.StatusNotImplemented, "this backend does not report task placement")
		return
	}
	p, err := reporter.Placement(r.Context(), taskID)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, p)
}

// handleRotate stops and recreates a task's runtime excluding the specified nodes.
// Optional capability — single-host backends (Docker) do not implement TaskRotator
// and answer 501.
func (rs *RunnerServer) handleRotate(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rotator, ok := rs.backend.(TaskRotator)
	if !ok || rotator == nil {
		writeRunnerErr(w, http.StatusNotImplemented, "this backend does not support worker rotation")
		return
	}
	var req RotateRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeRunnerErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if err := ValidateRotateRequest(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := rotator.Rotate(r.Context(), taskID, req)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, res)
}

func (rs *RunnerServer) writeBackendErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrBadRequest):
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrNotFound):
		writeRunnerErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrDockerUnavailable):
		writeRunnerErr(w, http.StatusConflict, err.Error())
	default:
		log.Printf("[runner] backend error: %v", err)
		writeRunnerErr(w, http.StatusInternalServerError, fmt.Sprintf("runner error: %v", err))
	}
}

func writeRunnerJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRunnerErr(w http.ResponseWriter, code int, msg string) {
	writeRunnerJSON(w, code, map[string]string{"error": msg})
}
