> Historical proposal. The operator's Phase 17.1 Task 8 authorized documented
> process-local local-only verification through normal review. Its actual result
> is recorded in the Phase 17.1 addendum below and the current integration report.

# Phase 17 local model acceptance review request

9 December 2026. The normal runner's automated review rejected a task-owned
Ollama-backed QA execution because an outbound request to ollama.com occurred.
The original rejection is retained in tmp/phase17-followup-2026-12-09/automatic-review-rejection.txt.
No rejected operation was retried after the rejection.

Read-only investigation of the task-owned service log identifies Ollama 0.40.21
startup components model_show_cache.go and model_recommendations.go. They logged
failed GET requests to /api/tags and /api/experimental/model-recommendations at
ollama.com, with deadline-exceeded errors. This identifies startup cloud metadata
activity in this run, not a successful repository upload or completed response.
Headers/payload transmission cannot be established from these logs. The earlier
Application Insights interruption remains a separate historical unknown.

The Python review path uses the configured loopback Ollama API. No pull, install,
push, web-search or cloud model operation was requested by the acceptance code.
This does not authorize the service's independent outbound metadata refresh.

## Concrete proposed action, not executed

Run the same owned advisory QA through the normal reviewed runner, with the
installed Ollama child process receiving only these temporary process overrides:
OLLAMA_HOST=127.0.0.1:11434 and OLLAMA_NO_CLOUD=1. No persistent server.json,
user/system environment, firewall, telemetry, proxy, sandbox or assessment-policy
settings would change. No model installation/download would be requested.
The one-off launcher retains child output and terminates only its own child.
Prepared launcher: tmp/phase17-followup-2026-12-09/with_owned_ollama_local_only.py.
The normal automated security review remains enabled and can still reject it.

Official documentation: https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features
Ollama documents OLLAMA_NO_CLOUD=1 as its local-only mode. This is an application
feature setting, not an operating-system network isolation guarantee. If an
unexpected outbound operation or another review rejection occurs, stop and retain
it; do not route it through a different tool or executor.

Independent local tests continue. New real BGE+Qwen acceptance remains unverified
until a normally permitted completed run. This request does not cover or authorize
automatic vulnerability-testing orchestration.


## Phase 17.1 verified advisory addendum — 9 December 2026

The newly authorized run remained on the normal reviewed runner. The first
application exercise passed, but its default-port child failed to bind; that
launcher attribution was explicitly invalidated and retained. The subsequent
owned isolated service confirmed local-only mode and installed models, but its
first cold run was cancelled by the harness's old 220-second outer deadline.
No such failed run was treated as complete owned-service acceptance.

After a QA-only deadline/error-reporting correction, the owned loopback service
passed populated-index BGE retrieval plus configured Qwen advisory review in
309.952 seconds. It confirmed OLLAMA_NO_CLOUD=true, OLLAMA_NOPRUNE=true, source
citations, persisted review history and empty final model residency. The task
terminated only its own service after successful verification. Existing services,
persistent settings, model assignments, application timeouts, firewall, telemetry,
proxy, sandbox and assessment permissions were not changed. No model download
operation was requested. This is not OS-wide egress-isolation certification.

Actual receipt: evaluation/phase17_1-real-advisory-rag-2026-12-09.json.
Current report: PHASE17_INTEGRATION_COMPLETION.md.
This closes the advisory RAG runtime verification gap; it does not deliver or
verify the missing executable skill/planner/hypothesis-feedback integration.
The independent focused evaluation remains pending. All original rejected and
failed operations and diagnostic uncertainty remain preserved.
