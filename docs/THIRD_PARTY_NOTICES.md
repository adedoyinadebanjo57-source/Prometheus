# Third-party components and redistribution review

Original project code is designated [AGPL-3.0-only](../LICENSE). **That designation does not relicense third-party components.** This inventory records current evidence, not a grant of redistribution rights or a substitute for upstream license text. Local Python metadata was inspected on 29 November 2026; exact versions, transitive components and bundle contents must be rechecked for each release.

| Component and source | License / holder evidence | Installed or bundled? | Notice and redistribution concern |
|---|---|---|---|
| Core PyPI packages: Pydantic, PyYAML, Rich, Typer, HTTPX, jsbeautifier, python-dotenv | Local metadata identifies MIT for Pydantic, PyYAML, Rich, Typer and jsbeautifier; BSD-3-Clause for HTTPX and python-dotenv. Holders vary by package. | Installed by core package; some may be included in native bundles. | Preserve each actual wheel's copyright/license text and review transitive dependencies. AGPL does not replace their terms. |
| Qdrant client, Beautiful Soup, PyMuPDF from the `rag` extra | Local metadata identified Apache-2.0 for Qdrant client and MIT for Beautiful Soup. PyMuPDF metadata says **AGPL-3.0 or an Artifex commercial license**. | Optional install; PyMuPDF may enter bundles built with `.[rag,mcp,portable]`. | Decide the applicable PyMuPDF path and corresponding source/notice obligations for exact bundles. This remains a release blocker, not automatically resolved by licensing Prometheus under AGPL. |
| Official MCP Python SDK and jsonschema from the `mcp` extra | Local metadata identifies both as MIT; jsonschema includes `COPYING`. Holders require exact-wheel review. | Optional install; MCP package may be bundled. | Preserve upstream notices and audit transitive packages. |
| PyInstaller build tool | Local metadata says GPLv2-or-later with a special exception for generated programs. | Build environment; bootloader enters native bundles. | Review exact exception and bundled bootloader notices. |
| Google Cloud Translation client and optional openai-whisper/FFmpeg | Translation client local metadata says Apache-2.0; Whisper was not installed in the inspected environment. | Separately selected extras; FFmpeg installed separately. | Verify exact source and FFmpeg build license before redistribution; cloud API access terms remain separate. |
| Caido MCP v4.4.0, [pinned upstream repository](https://github.com/c0tton-fluff/caido-mcp-server) | [Local adapter review](caido-mcp-review.md) records MIT for pinned source; recheck upstream `LICENSE` for the exact release and holder. | Previously staged in ignored `tools/vendor`; removed from the local checkout on 10 December 2026. | Keep upstream copyright/MIT notice if separately installing/distributing the adapter binary. Caido application/OAuth terms are separate. |
| HexStrike MCP pinned source, [upstream repository](https://github.com/0x4m4/hexstrike-ai) | Historical pinned checkout `LICENSE` is MIT, copyright © 2026 Muhammad Osama (0x4m4). | Previously staged in ignored `tools/vendor/hexstrike`; removed from the local checkout on 10 December 2026. | Preserve this upstream license/notice if separately installing/distributing a copy; audit all its dependencies and tools. |
| Ollama and Qwen3.5/Qwen2.5/Gemma3/BGE-M3/Whisper model files | Separate upstream services and model providers; exact model/checkpoint terms not established here. | Not tracked or copied by current native builders. | Inspect exact tag/checkpoint, attribution and redistribution/training terms before sharing weights or derivatives. |
| Other external security utilities, WSL/Docker images and provider services | Each upstream project or provider has its own terms. | Installed separately or under ignored vendor paths. | Do not treat their installation or MCP discovery as a license or execution authorization. |
| `skills/*.md`, `evaluation/`, PRD DOCX/PDF/ZIP and documentation references | Project-authored portions are eligible only where rights are confirmed; third-party quotations or source datasets may have separate terms. | Skills are copied into native bundles; tracked historical document artifacts remain in source. | Manually review authorship, quotes, dataset rights, privacy and necessity. No third-party content receives a project SPDX header by default. |

The public **source-only** release and the `prometheus` wheel do not embed third-party Python packages, external tools, or model weights. Users install optional dependencies separately under their upstream terms. The Windows native bundle inspected on 30 November 2026 **does** contain third-party binaries, including PyMuPDF DLL/PYD files; its internal directory has 357 files and 28 files named as licenses/notices, but no complete package-by-package redistribution and Corresponding Source manifest. The native bundle builders copy the project's AGPL and notice files, which does not satisfy every upstream obligation by itself. **Do not publish native bundles yet.** Review the exact build and its transitive components before enabling binary release. See [LICENSING_AUDIT.md](LICENSING_AUDIT.md) and [PUBLIC_RELEASE_AUDIT.md](PUBLIC_RELEASE_AUDIT.md).

## Phase 16 approved local optional tools (8 December 2026)

Separate ignored inputs now include official ProjectDiscovery HTTPx 1.9.0,
Subfinder 2.17.0, DNSx 1.3.1 and Katana 1.8.0 Windows/Linux-amd64 archives,
verified against release checksums and API digests with their MIT license files
retained. WAFW00F 2.4.2 (BSD-3-Clause) is in its own virtual environment. Its
hash-locked dependencies are requests 2.34.2 (Apache-2.0), charset-normalizer
3.5.3 (MIT), idna 3.21 (BSD-3-Clause), urllib3 2.8.0 (MIT), certifi 2026.11.20
(MPL-2.0), and PySocks 1.7.1 (BSD). Wheel license contents/hashes were retained.
No tools were added to the project wheel or redistributed; project licensing
remains AGPL-3.0-only. Official Python base-image metadata was retained, but no
image was pulled or built. Exact receipts remain under
`tmp/phase16-provisioning-2026-12-08/` and ignored `tools/native/*/PROVENANCE.json`.
This local provisioning is not a binary-release licensing audit.
