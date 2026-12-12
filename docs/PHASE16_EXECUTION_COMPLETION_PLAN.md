# Phase 16 execution completion plan — 8 December 2026

The previous checkpoint passed 769 tests but did not implement a live native
dispatcher. The operator requested completion, preserving all existing changes.

## Proposed optional execution host

Use an explicitly configured, locally installed Docker engine and an immutable
operator-approved Linux image. Docker remains optional; no core startup or
existing Python/MCP path depends on it. Target tools run with **network none**,
no published ports, no Docker socket, no host namespace, no writable host mount,
read-only root filesystem, dropped capabilities, no-new-privileges, a non-root
UID, bounded memory/CPU/processes and a private temporary filesystem.

A small reviewed in-container HTTP proxy relays bounded messages over attached
stdin/stdout. The parent brokers those messages exclusively through the existing
ScopeAwareClient and database request observer. Only HTTP GET/HEAD to the
original canonical origin and frozen allowed paths are supported initially.
CONNECT, HTTPS, credentials, request bodies, arbitrary headers, external
providers and additional origins are denied. Native tools have no direct route
to host/public targets, even if they ignore proxy options. No output filter or
pre-launch URL check is claimed to enforce egress.

Image identity and binary hashes/help contracts must be independently recorded
before a native choice appears. The model sees only canonical choices, never
commands. An additive exact native allowlist in the frozen policy serializes
away when empty so historical policy/scope hashes remain compatible. Existing
policies grant none of these capabilities automatically. Selected actions use
the existing PlanningJournal fingerprint/claim/recovery and evidence bindings.

Initial runnable contract targets HTTPx HTTP metadata; Katana/WAFW00F may be
enabled only after their installed proxy/mode contracts pass owned fixtures.
Subfinder provider calls and DNSx UDP do not automatically fit the HTTP broker:
keep those independent capabilities unavailable until their own enforced
provider/DNS contracts are implemented. Do not infer full five-tool acceptance.

## Environment evidence and approval boundary

Read-only checks found Docker CLI installed but no running Linux engine:
`open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified`.
`wsl --list --quiet` returned `Wsl/E_ACCESSDENIED`; retain this error and do not
retry through another mechanism. This is not evidence that Docker execution
itself has been approved or rejected. No host firewall/sandbox setting changes
are proposed.

No reviewed selected tool is installed. The original instruction prohibits
automatic installation. Prepare code/tests and a concrete provisioning manifest
before seeking approval to download/install releases or start host services.
Candidate upstream releases verified from official release pages: HTTPx 1.9.0,
DNSx 1.3.1, Katana 1.8.0, Subfinder 2.17.0, WAFW00F 2.4.2. Release archive checksums,
licenses, actual help/version and image digest must be verified before use;
version names alone do not establish executable provenance.

## Completion evidence

Test broker denials, budgets, pause/stop, malformed frames, cancellation,
container arguments/cleanup and old frozen serialization first. Then wire
availability, actual dispatch, response/output evidence and result-driven
replanning into the existing application. Prepare an owned local HTTP fixture
outside the tool container with excluded destinations and assert zero traffic
to them. Genuine native/Ollama acceptance is mandatory; mocks do not close it.
Retain all previous checkpoints. Run the complete current suite after changes.
