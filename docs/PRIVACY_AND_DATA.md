# Privacy and local data

Prometheus is local-first, not automatically offline. Operators control the program profile, source material, optional providers and target contact. This page describes implementation paths; it is not a guarantee that upstream tools or services retain no data.

| Data | Where it is handled | Sharing boundary |
|---|---|---|
| Program profiles, authorization notes, frozen hashes and run state | YAML and SQLite under configured/local state paths | Local unless the operator copies a profile or backup. |
| Raw HTTP responses, extracted endpoints and immutable artifacts | `recon_data/`, with references/hashes in SQLite | Target requests go to the authorized host; raw files stay local by default. |
| Prompts, model status, analysis and citations | Local SQLite/artifacts; selected redacted chunks sent to configured Ollama origin | Default Ollama origin is localhost; changing it can transfer source text to another host. |
| Knowledge documents, translations, embeddings and index | `knowledge/` sources and Qdrant local index; BGE-M3 through configured Ollama | Optional Google Cloud Translation sends selected source segments only after explicit transfer confirmation. |
| Caido and HexStrike traffic/tool results | Their separate local backends plus bounded Gateway evidence records | Actual Replay or tool execution can contact an approved target; upstream tools have their own storage/logging. |
| Report drafts, exports and backups | `reports/`, state and chosen backup destination | No built-in external submission; sharing files is an operator action. |
| Tokens and credentials | Environment variables or ignored `.env`; Caido OAuth store is external to this package | Do not commit, paste in issues, or embed in sample configs. |

`PROMETHEUS_HOME` can relocate writable local state. `.gitignore` excludes `.env`, state, reports, recon data, evidence, knowledge, vendor installs and build outputs. Redaction removes configured sensitive patterns before prompts and report output; it does not erase immutable raw evidence. Review reports and backups before sharing, use filesystem permissions/encrypted storage appropriate to the engagement, and follow the program's retention requirements. Backup/restore/delete commands are local and explicit; deletion does not erase external provider copies, user-made exports or Git history. The application does not implement an automatic retention schedule.

`video_transcription.py` requires an existing local Whisper checkpoint and FFmpeg; it deliberately rejects model aliases that could download weights. `translation.py` is the explicitly selected cloud path. `providers.py` can call configured SearXNG or GitHub services; `network.py` contacts only a scoped target through the policy-aware client. An installed MCP server or changed Ollama origin may have independent privacy terms. See [security](../SECURITY.md), [MCP integrations](MCP_INTEGRATIONS.md), and [public-release audit](PUBLIC_RELEASE_AUDIT.md).
