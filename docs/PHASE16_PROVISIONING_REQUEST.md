# Phase 16 — provisioning and execution approval request

The operator **approved the listed provisioning inputs on 8 December 2026**,
subject to checksum/license verification and normal execution permissions.
[Approval receipt](evaluation/phase16-provisioning-approval-2026-12-08.json).
Do not request this installation approval again. The five tool inputs have now been provisioned and version/help checked separately. This approval does not authorize bypassing runner restrictions or establish native target acceptance.

## Normal execution environment required

Docker Desktop is installed and the operator reported its engine running.
This task's normal runner receives permission denied on the local Docker named
pipe. Its normal read-only escalation was rejected because sandbox approval is
disabled. A task environment whose normal permission policy authorizes the
local Docker operations is required. Do not change ACLs/firewall settings,
disable review, expose an unauthenticated TCP daemon or route rejected commands
through a remote agent. Reconnecting must preserve this working tree.

## Proposed reviewed inputs

| Optional tool | Candidate pinned release | Official source | Intended initial use |
| --- | --- | --- | --- |
| HTTPx | 1.9.0 | https://github.com/projectdiscovery/httpx/releases/tag/v1.9.0 | First genuine isolated owned-HTTP acceptance |
| DNSx | 1.3.1 | https://github.com/projectdiscovery/dnsx/releases/tag/v1.3.1 | Version/output review; no UDP dispatch until its separate contract is implemented |
| Katana | 1.8.0 | https://github.com/projectdiscovery/katana/releases/tag/v1.8.0 | Version/proxy/crawl review; no live dispatch until accepted |
| Subfinder | 2.17.0 | https://github.com/projectdiscovery/subfinder/releases/tag/v2.17.0 | Version/provider review; no public discovery-provider request |
| WAFW00F | 2.4.2 | https://github.com/EnableSecurity/wafw00f/releases/tag/v2.4.2 | Version/proxy/output review; no detector dispatch until accepted |

An official local Linux-amd64 Python 3.11 base image is also needed for the
stdlib-only worker. Record its official repository provenance and immutable
digest/ID before use. Do not download models or change the primary environment's
dependencies. Review WAFW00F's isolated Python package dependencies separately;
approval to review/provision it is not approval to change core dependencies.

For every archive/package: obtain its official release metadata/checksum, verify
the exact bytes, retain license/source/version provenance, extract only expected
bounded files and record the actual executable hash. The candidate release
labels above are not fabricated hashes or certificates of installed behavior.
If an upstream checksum/source cannot be verified, stop that tool's provisioning.
Keep optional binaries under ignored `tools/native/` or a separately approved
local image. Do not commit or redistribute binaries, private data or images.

## Concrete first installation action after approval

1. Obtain the official HTTPx 1.9.0 Linux-amd64 ZIP and upstream checksum file;
   retain provenance and license. Obtain/reuse an approved official local Python
   base image and record its immutable identity.
2. Run `tools/qa/prepare_native_image.py` with those local inputs and a fresh
   output directory. Preparation validates the checksum/license before creating
   a minimal context. Its explicit build step uses a new local container with
   pull never/network none, copies only the tool/license, runs a fixed trusted
   Python installation setup, commits a separate image and confirms cleanup.
   It performs no downloads, pulls or production-config updates itself.
3. Review the resulting immutable image/binary/Docker CLI identities in the
   separate manifest. Enable only the temporary owned acceptance profile.
4. Run the existing `tools/qa/engagement_e2e.py --native-manifest ... --output NEW.json`
   through the normally authorized runner. Retain actual model, HTTP, tool,
   evidence, replan/restart, scope-denial and resource/cleanup results.
5. Complete the independent reviewed runtime mappings and owned fixtures for
   other tools where safely supported. Otherwise record their precise unsupported
   context without claiming all five are operational.

The runtime does not pull images or install/enable tools. The original instruction
prohibits automatic installation, and that explicit operator approval has now been received for these inputs. Normal Docker authorization is a separate prerequisite; a chat
approval cannot override this task's sandbox policy.

## Provisioning checkpoint

All five approved tool versions are local and their Windows version/help probes passed. WAFW00F dependencies use a separate locked environment; the core environment is unchanged. Official Python image metadata is retained, but no image was pulled. The normal Docker query after confirmed reconnection still returned the same named-pipe permission denial. See the current integration report for exact evidence and remaining execution requirements.
