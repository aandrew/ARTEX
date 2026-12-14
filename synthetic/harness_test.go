package synthetic

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"iter"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server"
	"github.com/Autumn-27/norma/llm"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestMain(m *testing.M) {
	tmp, err := os.MkdirTemp("", "artex-synthetic-tmp-")
	if err != nil {
		log.Fatalf("synthetic temp dir: %v", err)
	}
	_ = os.Chmod(tmp, 0o777|os.ModeSticky)
	os.Setenv("TMPDIR", tmp)
	run := func() int {
		code := m.Run()
		_ = os.RemoveAll(tmp)
		return code
	}

	// Only initialize the synthetic test DB when the gate is active.
	if os.Getenv("ARTEX_SYNTHETIC") != "1" {
		os.Exit(run())
	}

	db.SuffixTestDatabase("synthetic")
	os.Setenv("ARTEX_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741099)`); err != nil {
		os.Exit(run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741099)`) //nolint:errcheck
	os.Exit(run())
}

// requireSynthetic enforces the opt-in gate (ARTEX_SYNTHETIC=1) and DSN availability.
func requireSynthetic(t *testing.T) {
	t.Helper()
	if os.Getenv("ARTEX_SYNTHETIC") != "1" {
		t.Skip("set ARTEX_SYNTHETIC=1 to run synthetic end-to-end fleet tests")
	}
	if _, _, err := db.DSN(); err != nil {
		db.SkipPGUnavailable(t, err)
	}
}

// rejectingTarget is a local HTTP server that returns 403/429 WAF rejections
// to every request, simulating a target that blocks the worker's egress IP.
type rejectingTarget struct {
	srv  *httptest.Server
	hits atomic.Int32
}

func newRejectingTarget(t *testing.T) *rejectingTarget {
	t.Helper()
	rt := &rejectingTarget{}
	rt.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := rt.hits.Add(1)
		if n%2 == 1 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("403 Forbidden - WAF block from your egress IP"))
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("429 Too Many Requests - rate limit / egress IP blocked"))
	}))
	t.Cleanup(rt.srv.Close)
	return rt
}

func (rt *rejectingTarget) probe() (int, string, error) {
	resp, err := http.Get(rt.srv.URL + "/probe")
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

// stubLLMProvider is a deterministic llm.Provider (zero network / LLM traffic).
type stubLLMProvider struct {
	calls    atomic.Int32
	response func(call int, req llm.CompletionRequest) (llm.Message, string, error)
}

func (p *stubLLMProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m, stop, err := p.response(int(p.calls.Add(1)), req)
	return m, stop, llm.Usage{}, err
}

func (p *stubLLMProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, context.Canceled)
	}
}

func llmText(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: text}}}
}

func llmTool(id, name string, input any) llm.Message {
	raw, _ := json.Marshal(input)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: id, Name: name, Input: raw}}}
}

type syntheticStack struct {
	kube      *fakeKubeAPI
	kubeBack  *sandbox.KubernetesBackend
	runnerSrv *httptest.Server
	client    *sandbox.Client
	m         *server.Manager
	s         *server.Server
	dataDir   string
	cancel    context.CancelFunc
}

func newSyntheticKubeStack(t *testing.T, nodes []map[string]any, kubeMods ...func(*sandbox.KubeConfig)) *syntheticStack {
	t.Helper()
	prevExec := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prevExec) })

	fk := newFakeKubeAPI(t, nodes...)
	dataDir := t.TempDir()
	keyDir := t.TempDir()

	cfg := sandbox.KubeConfig{
		APIServer:       fk.srv.URL,
		TokenPath:       fk.tkPath,
		CAPath:          fk.caPath,
		Namespace:       fk.ns,
		DataClaim:       "artex-data",
		WorkerImage:     "artex-worker:synthetic",
		ProxyImage:      "artex-egress-proxy:synthetic",
		WorkspaceRoot:   filepath.Join(dataDir, "tasks"),
		AuditRoot:       filepath.Join(dataDir, "egress-audit"),
		PodReadyTimeout: 5 * time.Second,
	}
	for _, mod := range kubeMods {
		mod(&cfg)
	}
	kb, err := sandbox.NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatalf("NewKubernetesBackend: %v", err)
	}
	rs, err := sandbox.NewRunnerServer("synthetic-runner-token", "synthetic", kb)
	if err != nil {
		t.Fatalf("NewRunnerServer: %v", err)
	}
	runnerSrv := httptest.NewServer(rs.Handler())
	t.Cleanup(runnerSrv.Close)

	client := sandbox.NewClient(runnerSrv.URL, "synthetic-runner-token")

	m, err := server.NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	s := server.New(ctx, m, filepath.Join("..", "skills"), dataDir, keyDir, server.WithSandbox(client, sandbox.ModeRequired))
	t.Cleanup(func() {
		cancel()
		for _, task := range m.List() {
			s.Engine().BeginDelete(task.ID)
			s.Engine().StopTask(task.ID)
			if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
				_ = m.PG().DeleteTask(id)
			}
		}
		wctx, wcancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = s.Wait(wctx)
		wcancel()
	})
	s.PollFleet()

	return &syntheticStack{
		kube:      fk,
		kubeBack:  kb,
		runnerSrv: runnerSrv,
		client:    client,
		m:         m,
		s:         s,
		dataDir:   dataDir,
		cancel:    cancel,
	}
}

func newSyntheticDockerStack(t *testing.T) *syntheticStack {
	t.Helper()
	prevExec := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prevExec) })

	dataDir := t.TempDir()
	keyDir := t.TempDir()

	dbBack := sandbox.NewDockerBackend(sandbox.DockerConfig{
		SocketPath:    filepath.Join(dataDir, "nonexistent.sock"),
		WorkspaceRoot: filepath.Join(dataDir, "tasks"),
		AuditRoot:     filepath.Join(dataDir, "egress-audit"),
	})
	rs, err := sandbox.NewRunnerServer("synthetic-runner-token", "synthetic", dbBack)
	if err != nil {
		t.Fatalf("NewRunnerServer: %v", err)
	}
	runnerSrv := httptest.NewServer(rs.Handler())
	t.Cleanup(runnerSrv.Close)

	client := sandbox.NewClient(runnerSrv.URL, "synthetic-runner-token")

	m, err := server.NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	s := server.New(ctx, m, filepath.Join("..", "skills"), dataDir, keyDir, server.WithSandbox(client, sandbox.ModeRequired))
	t.Cleanup(func() {
		cancel()
		for _, task := range m.List() {
			s.Engine().BeginDelete(task.ID)
			s.Engine().StopTask(task.ID)
			if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
				_ = m.PG().DeleteTask(id)
			}
		}
		wctx, wcancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = s.Wait(wctx)
		wcancel()
	})
	s.PollFleet()

	return &syntheticStack{
		runnerSrv: runnerSrv,
		client:    client,
		m:         m,
		s:         s,
		dataDir:   dataDir,
		cancel:    cancel,
	}
}

func createRunningTask(t *testing.T, st *syntheticStack, desc, goal string) *server.Task {
	t.Helper()
	task, err := st.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	if _, err := task.Store.AddGoal(map[string]any{"text": goal}, "synthetic"); err != nil {
		t.Fatalf("AddGoal: %v", err)
	}
	if err := st.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatalf("SetTaskStatus: %v", err)
	}
	t.Cleanup(func() {
		st.s.Engine().StopTask(task.ID)
		if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
			_ = st.m.PG().DeleteTask(id)
		}
	})
	return task
}

func mustExecWorker(t *testing.T, st *syntheticStack, taskID string, argv ...string) sandbox.ExecResponse {
	t.Helper()
	resp, err := st.client.Exec(context.Background(), taskID, sandbox.ExecRequest{
		Argv:         argv,
		ScopeDomains: []string{"target.example.com"},
	})
	if err != nil {
		t.Fatalf("client.Exec(%s, %v): %v", taskID, argv, err)
	}
	return resp
}

func fmtGoalCount(t *testing.T, task *server.Task) int {
	t.Helper()
	goals, err := task.Store.ListByKind(db.KindGoal, 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(goals)
}

func fmtIntentCount(t *testing.T, task *server.Task) int {
	t.Helper()
	intents, err := task.Store.ListByKind(db.KindIntent, 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(intents)
}

func fmtFactCount(t *testing.T, task *server.Task) int {
	t.Helper()
	facts, err := task.Store.ListByKind(db.KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(facts)
}
