# Phase 16 system executable correction

Operator direction, 9 December 2026: reuse host-installed tools through normal
subprocess calls. Do not require every tool on Windows, create a tool environment
for each installation, or make Docker a prerequisite. Missing tools should get
platform-appropriate installation guidance, including apt on Kali.

Implementation scope: prefer explicit paths then system PATH (including Kali's
httpx-toolkit alias), retain existing managed inputs as a fallback, provide
missing-tool prompts without automatic package installation, and reuse bounded
shell=False process execution. Preserve existing explicit optional container
configuration and all frozen assessment permissions.

The first direct execution contract is the existing HTTPx metadata operation on
an explicitly authorised literal loopback HTTP fixture, with the existing scoped
HTTP broker, evidence ledger, journal and result parsing. This does not certify
host-wide egress containment. Public/unattended native execution and the other
four network mappings remain unavailable until their scope contracts are reviewed.
No Docker permission check is retried or rerouted by this change.

Tests will cover system executable precedence, missing-tool installation advice,
Kali binary naming, fixed subprocess argv, identity changes, cancellation,
proxy denial, evidence and lifecycle controls. Use the existing owned acceptance
harness and retain separate current regression artifacts.


## Verification outcome

Implemented and verified on 9 December 2026: system-first discovery, Kali's
httpx-toolkit alias, missing-tool installation guidance/recheck prompt, and the
installed HTTPx owned-loopback execution mapping. Real Qwen + actual console
acceptance passed in 60.441 s with one native request, evidence, execute/stop
proposals and restart without replay. Finding-report drafting was not applicable
because no finding was created; readable assessment summary passed.

The final complete suite passed 834/834 tests in 296.62 s with no failures or
skips; all previous 813 identities remain and 218 runtime inputs stayed stable.
A temporary fixture activity mismatch and oversized terminal planning context
were corrected after retained failed attempts. No existing assessment policy,
production integration switch, model assignment or core dependency changed.
Other four live mappings and general public/HTTPS system execution remain
unverified. Docker remains optional, and no tool must be ported to every OS.
See PHASE16_NATIVE_TOOL_INTEGRATION.md and the system-tools verification manifest.
