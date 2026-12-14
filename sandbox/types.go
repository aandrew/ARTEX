package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Pinned environment variables, defaults, limits, and labels from CONTRACT.md.
const (
	ModeRequired = "required"
	ModeOff      = "off"

	EnvSandboxMode      = "ARTEX_SANDBOX"
	EnvRunnerURL        = "ARTEX_RUNNER_URL"
	EnvRunnerToken      = "ARTEX_RUNNER_TOKEN"
	EnvWorkerImage      = "ARTEX_WORKER_IMAGE"
	EnvProxyImage       = "ARTEX_EGRESS_PROXY_IMAGE"
	EnvWorkspaceRoot    = "ARTEX_WORKSPACE_ROOT"
	EnvAuditRoot        = "ARTEX_AUDIT_ROOT"
	EnvTaskNetPrefix    = "ARTEX_TASK_NET_PREFIX"
	EnvEgressNet        = "ARTEX_EGRESS_NET"
	EnvRunnerBackend    = "ARTEX_RUNNER_BACKEND"
	EnvPerNodeTaskLimit = "ARTEX_PER_NODE_TASK_LIMIT"

	BackendDocker     = "docker"
	BackendKubernetes = "kubernetes"

	DefaultRunnerURL     = "http://artex-runner:8789"
	DefaultRunnerAddr    = ":8789"
	DefaultWorkerImage   = "artex-worker:local"
	DefaultProxyImage    = "artex-egress-proxy:local"
	DefaultWorkspaceRoot = "/app/data/tasks"
	DefaultAuditRoot     = "/app/data/egress-audit"
	DefaultTaskNetPrefix = "artex-task-"
	DefaultEgressNet     = "egress-net"

	DefaultProxyPort = 3128
	DefaultSocksPort = 1080

	DefaultTimeoutMS = 600000
	MaxTimeoutMS     = 3600000
	MaxOutputBytes   = 1 << 20 // 1 MiB per stream
	MaxEnvValueBytes = 8192

	LabelTask      = "artex.task"
	LabelComponent = "artex.component"
	LabelManagedBy = "artex.managed_by"

	ComponentWorker = "worker"
	ComponentProxy  = "egress-proxy"
	ManagedByRunner = "artex-runner"

	WorkerUID = 10001
	WorkerGID = 10001

	// WorkerPycachePrefix is prebuilt by Dockerfile.worker on the read-only rootfs.
	WorkerPycachePrefix = "/usr/local/lib/artex-pycache"
)

// Typed client / runner errors.
var (
	ErrRunnerUnavailable = errors.New("sandbox runner unavailable")
	ErrUnauthorized      = errors.New("sandbox runner unauthorized")
	ErrBadRequest        = errors.New("sandbox runner invalid request")
	ErrNotFound          = errors.New("sandbox task not found")
	ErrDockerUnavailable = errors.New("sandbox runner cannot reach docker")
	ErrNotSupported      = errors.New("sandbox runner operation not supported")
	// ErrMissingSandboxContext marks a call that never reached the runner: the
	// context carries no task sandbox run info (e.g. a standalone chat agent,
	// #805). It is deliberately not runner-unavailable: the runner may be
	// healthy, and IsUnavailable must not send operators debugging it.
	ErrMissingSandboxContext = errors.New("missing sandbox execution context")
)

// ExecRequest is the request body for POST /v1/tasks/{id}/exec.
type ExecRequest struct {
	Argv         []string          `json:"argv"`
	Workdir      string            `json:"workdir,omitempty"`
	TimeoutMS    int               `json:"timeout_ms,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	ScopeDomains []string          `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string          `json:"scope_cidrs,omitempty"`

	// droppedScope holds the scope entries ValidateExecRequest dropped as
	// invalid, for the runner's log.
	droppedScope []string
}

// ExecResponse is the response body for POST /v1/tasks/{id}/exec.
type ExecResponse struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
}

// KillResponse is the response body for POST /v1/tasks/{id}/kill.
type KillResponse struct {
	Killed bool `json:"killed"`
}

// DeleteResponse is the response body for DELETE /v1/tasks/{id}.
type DeleteResponse struct {
	Deleted bool `json:"deleted"`
}

// HealthResponse is the response body for GET /v1/health.
type HealthResponse struct {
	OK      bool   `json:"ok"`
	Docker  bool   `json:"docker"`
	Workers int    `json:"workers"`
	Version string `json:"version"`
}

// NodeInfo is one host the backend can run task work on: for the Kubernetes
// backend a cluster node, for the Docker backend the runner's own host. The
// panel surfaces the list as the Hosts screen.
type NodeInfo struct {
	Name          string   `json:"name"`
	Ready         bool     `json:"ready"`
	Version       string   `json:"version,omitempty"` // kubelet version (Kubernetes)
	InternalIP    string   `json:"internal_ip,omitempty"`
	Taints        []string `json:"taints,omitempty"`
	Unschedulable bool     `json:"unschedulable,omitempty"`
}

// NodesResponse is the response body for GET /v1/nodes.
type NodesResponse struct {
	Nodes []NodeInfo `json:"nodes"`
}

// NodesLister is the optional Backend capability behind GET /v1/nodes: the
// hosts the runner can place task pods/containers on. Backends that do not
// implement it answer 501, so the panel can say the deployment does not
// expose hosts instead of showing an empty fleet.
type NodesLister interface {
	Nodes(ctx context.Context) ([]NodeInfo, error)
}

// TaskPlacement reports which host currently runs a task's worker (GET /v1/tasks/{id}/placement).
// For Kubernetes this is the worker pod's spec.nodeName once scheduled; for Docker
// it is the runner's own single host.
type TaskPlacement struct {
	TaskID   string `json:"task_id"`
	NodeName string `json:"node_name,omitempty"`
	Backend  string `json:"backend,omitempty"`
}

// PlacementReporter is the optional Backend capability behind GET /v1/tasks/{id}/placement.
type PlacementReporter interface {
	Placement(ctx context.Context, taskID string) (TaskPlacement, error)
}

// RotateRequest is the request body for POST /v1/tasks/{id}/rotate.
// ExcludeNodes lists hostnames the replacement worker pod must avoid (NotIn
// kubernetes.io/hostname nodeAffinity). ScopeDomains/ScopeCIDRs are optional;
// when omitted the backend reuses the task's last known scope.
type RotateRequest struct {
	ExcludeNodes []string `json:"exclude_nodes,omitempty"`
	ScopeDomains []string `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string `json:"scope_cidrs,omitempty"`
}

// RotateResponse is the response body for POST /v1/tasks/{id}/rotate.
type RotateResponse struct {
	Rotated  bool   `json:"rotated"`
	NodeName string `json:"node_name,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// TaskRotator is the optional Backend capability behind POST /v1/tasks/{id}/rotate.
// KubernetesBackend implements it; single-host backends (DockerBackend) do not
// and answer 501.
type TaskRotator interface {
	Rotate(ctx context.Context, taskID string, req RotateRequest) (RotateResponse, error)
}

// PanelConfig holds panel-side sandbox configuration parsed from env.
type PanelConfig struct {
	Mode        string
	RunnerURL   string
	RunnerToken string
}

// ModeFromEnv reads ARTEX_SANDBOX. Unset/empty defaults to "required".
func ModeFromEnv() (string, error) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(EnvSandboxMode)))
	switch raw {
	case "", ModeRequired:
		return ModeRequired, nil
	case ModeOff:
		return ModeOff, nil
	default:
		return "", fmt.Errorf("invalid %s=%q (want %q or %q)", EnvSandboxMode, raw, ModeRequired, ModeOff)
	}
}

// PanelConfigFromEnv parses panel sandbox env vars (ARTEX_SANDBOX, ARTEX_RUNNER_URL, ARTEX_RUNNER_TOKEN).
func PanelConfigFromEnv() (PanelConfig, error) {
	mode, err := ModeFromEnv()
	if err != nil {
		return PanelConfig{}, err
	}
	u := strings.TrimSpace(os.Getenv(EnvRunnerURL))
	if u == "" {
		u = DefaultRunnerURL
	}
	return PanelConfig{
		Mode:        mode,
		RunnerURL:   strings.TrimRight(u, "/"),
		RunnerToken: strings.TrimSpace(os.Getenv(EnvRunnerToken)),
	}, nil
}

// IsUnavailable reports whether err indicates the sandbox runner or Docker cannot be reached.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrRunnerUnavailable) || errors.Is(err, ErrDockerUnavailable)
}
