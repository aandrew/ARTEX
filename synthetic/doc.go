// Package synthetic contains env-gated end-to-end fleet tests composing the
// real ARTEX panel Server, Task Engine, RunnerServer, Kubernetes/Docker
// backends, PostgreSQL exploration store, a fake Kubernetes API with
// scheduling simulation, a synthetic rejecting HTTP target, and deterministic
// stub LLM providers (zero real LLM calls).
//
// Run command (requires PostgreSQL DSN and explicit opt-in gate):
//
//	ARTEX_SYNTHETIC=1 ARTEX_PG_DSN=... go test ./synthetic/... -timeout 30m -v
//
// Without ARTEX_SYNTHETIC=1 every test skips cleanly.
package synthetic
