# Public source release procedure

**Release scope:** the original Prometheus source tree and its Python wheel. Native executable bundles, separately installed MCP servers, security utilities, datasets and model weights are outside this clearance. See [third-party notices](THIRD_PARTY_NOTICES.md) and the [release audit](PUBLIC_RELEASE_AUDIT.md).

**Current transfer status (12 December 2026):** the separate public repository [rsihcahna/Prometheus](https://github.com/rsihcahna/Prometheus) exists but is empty. A 679-file history-free source archive has been created locally for review; no source files have been pushed. The original repository and its commit history remain private.

## Protect the existing commit email

The operator confirmed that an author email in the original repository's Git history must remain private. **Do not change that repository's visibility or push its history to a public remote.** The local candidate archive contains source and documentation without `.git`, local assessment state, vendor installations or model weights; binary PRD exports are excluded.

The previous snapshot and source-only build candidates were refreshed for the permanent Prometheus name on 1 December 2026, but they predate later changes and are superseded. Review the exact current archive and its manifest before any initial commit; subsequent edits do not automatically update it.

Before the new repository's first commit, enable [GitHub commit-email privacy](https://docs.github.com/en/account-and-profile/how-tos/email-preferences/setting-your-commit-email-address) and configure the author email to the verified no-reply address GitHub gives you. Check commit metadata before pushing. The new repository does not carry the existing issues, pull requests or Git history. Do not assume deleting an email from the current working tree removes it from existing commits. GitHub documents the coordination and residual exposure involved in [rewriting published history](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).

## Source release checks

1. Inspect the exact local source archive and its manifest. It should have no `.git`, `.env`, local `state/`, `tmp/`, `tools/vendor/`, `dist/`, model files, assessment evidence or binary PRD exports.
2. Run the existing offline test suite and a secret scan on the **exact** tree that will be committed. A clean scanner result is evidence, not a guarantee against every possible secret or private fact.
3. Build the Python wheel from the exact tree. Check its `License-Expression: AGPL-3.0-only`, included legal files, source contents and dependency metadata. The wheel must not embed optional third-party packages or model weights.
4. Use a verified no-reply commit address. Inspect author metadata and the diff before any push. The public source URL already exists; `PROMETHEUS_SOURCE_URL` remains optional for the current local CLI.
5. Publish only the reviewed source and wheel. **Do not attach the existing Windows native bundle or run the manual bundle-upload workflow for a public release** until its exact third-party license, notice and Corresponding Source obligations have been resolved.

The project license is the [unmodified AGPLv3 text](../LICENSE). The [AGPL compliance guide](AGPL_COMPLIANCE.md) describes source obligations for covered distributions and qualifying modified network-facing versions. This procedure does not add restrictions to the license or authorize testing any target.
