# SPDX-License-Identifier: AGPL-3.0-only
"""Plain-language, command-derived help for the Prometheus CLI."""

from __future__ import annotations

import inspect
from collections.abc import Sequence
from difflib import get_close_matches
from typing import Any

import typer
from rich.console import Console

# These are templates, never authorization or real engagement data. The remaining
# commands receive an example generated from their registered required options.
EXAMPLES: dict[tuple[str, ...], str] = {
    ("help",): "prometheus help knowledge ingest",
    ("license",): "prometheus license",
    ("results",): "prometheus results",
    ("analyze",): "prometheus analyze",
    ("program", "create"): "prometheus program create",
    ("program", "validate"): "prometheus program validate --file config/programs/example-program.yaml",
    ("assessment", "state"): "prometheus assessment state",
    ("assessment", "investigate"): "prometheus assessment investigate --program config/programs/YOUR-PROGRAM.yaml",
    ("assessment", "recover-planning"): "prometheus assessment recover-planning --acknowledge-interruption",
    ("assessment", "start"): (
        "prometheus assessment start --program config/programs/YOUR-PROGRAM.yaml "
        '--operator "researcher" --confirm-scope-hash SCOPE_HASH '
        "--confirm-policy-hash POLICY_HASH"
    ),
    ("assessment", "plan"): ("prometheus assessment plan --program config/programs/YOUR-PROGRAM.yaml --run RUN_ID"),
    ("assessment", "sequence"): (
        "prometheus assessment sequence --program config/programs/YOUR-PROGRAM.yaml "
        "--run RUN_ID --target https://app.example.test/"
    ),
    ("assessment", "auth-check"): "prometheus assessment auth-check",
    ("recon", "run"): "prometheus recon run --target https://app.example.test/ --plan-only",
    ("recon", "dossier"): "prometheus recon dossier --run-id RUN_ID --save",
    ("recon", "authz-diff"): (
        "prometheus recon authz-diff --run-id RUN_ID --program config/programs/YOUR-PROGRAM.yaml"
    ),
    ("models", "status"): "prometheus models status",
    ("analysis", "artifacts"): "prometheus analysis artifacts --run-id RUN_ID",
    ("analysis", "run"): "prometheus analysis run --run-id RUN_ID --artifact-id ARTIFACT_ID",
    ("analysis", "benchmark"): "prometheus analysis benchmark",
    ("knowledge", "domains"): "prometheus knowledge domains",
    ("knowledge", "taxonomies"): "prometheus knowledge taxonomies",
    ("knowledge", "subtopics"): "prometheus knowledge subtopics --domain web_application_security",
    ("knowledge", "ingest-dir"): (
        'prometheus knowledge ingest-dir --directory "path/to/Research" --recursive --apply --confirm-use'
    ),
    ("knowledge", "ingest"): (
        'prometheus knowledge ingest --file "path/to/guide.pdf" '
        '--domain web_application_security --attribution "Actual author or publisher" '
        '--license-note "Your permitted local use"'
    ),
    ("knowledge", "sources"): "prometheus knowledge sources",
    ("knowledge", "add"): "prometheus knowledge add --url https://docs.example.test/lesson",
    ("knowledge", "remove"): 'prometheus knowledge remove "saved-lesson"',
    ("knowledge", "ask"): 'prometheus knowledge ask --question "What does the source say about authorization?"',
    ("knowledge", "index"): "prometheus knowledge index",
    ("knowledge", "search"): ('prometheus knowledge search --query "How is object authorization checked?" --top-k 5'),
    ("knowledge", "transcribe"): (
        'prometheus knowledge transcribe --video "path/to/lesson.mp4" '
        '--model-file "path/to/whisper-checkpoint.pt" --domain web_application_security '
        '--attribution "Actual author or publisher" '
        '--license-note "Your permitted local transcription"'
    ),
    ("knowledge", "evaluate"): "prometheus knowledge evaluate",
    ("mcp", "status"): "prometheus mcp status",
    ("finding", "list"): "prometheus finding list",
    ("finding", "show"): "prometheus finding show",
    ("finding", "verify"): "prometheus finding verify",
    ("evidence", "list"): "prometheus evidence list",
    ("evidence", "show"): "prometheus evidence show",
    ("action", "synthesize"): (
        "prometheus action synthesize --run-id RUN_ID --program config/programs/YOUR-PROGRAM.yaml"
    ),
    ("report", "draft"): "prometheus report draft --finding-id FINDING_ID",
}


MORE_EXAMPLES: dict[tuple[str, ...], tuple[str, ...]] = {
    ("knowledge", "ingest"): (
        'prometheus knowledge ingest --file "path/to/saved-lesson.html" '
        '--domain networking_infrastructure --attribution "Actual author or publisher" '
        '--license-note "Your permitted local use" '
        "--source-url https://docs.example.test/lesson",
    ),
}


NOTES: dict[tuple[str, ...], str] = {
    ("finding", "verify"): (
        "Uses the latest assessment and numbered findings and linked test evidence. "
        "Operator label and rationale are prompted when omitted. Requires personal "
        "confirmation in an interactive terminal; model output cannot verify a finding. "
        "Use --assessment 2 for the second-newest assessment. No target request is sent."
    ),
    ("results",): "Shows a readable summary of the latest local assessment without looking up IDs.",
    ("analyze",): "Analyzes already saved pages locally; it does not make a target request.",
    ("program", "validate"): (
        "Start here for a saved program profile. Use its displayed scope and policy hashes "
        "when starting the assessment."
    ),
    ("assessment", "start"): (
        "The program file holds reviewed written scope and permissions. This freezes its "
        "scope and policy for one run; it does not infer permission from a URL."
    ),
    ("assessment", "plan"): (
        "Read-only preview of supported candidate next steps. It shows the selected "
        "validator, scope/policy outcome, and active-index knowledge source references "
        "when available. It makes no target request and does not turn PDF commands "
        "into executable actions."
    ),
    ("assessment", "sequence"): (
        "Defaults to an automatic NIST-ordered sequence; the deterministic planner selects "
        "only supported checks enabled by the unchanged frozen program policy. Native checks "
        "are limited to security-header observation and source-grounded inert-marker XSS. "
        "Other areas are reported as unsupported or untested. Explicit stage or WSTG choices "
        "can narrow the plan but cannot grant permission. Use --plan-only to review coverage "
        "without target requests."
    ),
    ("recon", "run"): (
        "--target selects a URL, not permission. First use asks for a written permission "
        "source and which supported checks it permits. Omit --authorized-check for "
        "passive-only operation; --plan-only previews the scope and sends no target request."
    ),
    ("recon", "dossier"): (
        "Correlates stored endpoints, artifacts, requests, and Caido entries into a compact, "
        "secret-redacted dossier highlighting ID flows and sibling-route anomalies. Sends no target request."
    ),
    ("recon", "authz-diff"): (
        "Replays scoped GET endpoints across configured environment identities (User A, optional User B, "
        "optional unauthenticated) through ScopeAwareClient to flag candidate AuthZ parity without printing secrets."
    ),
    ("assessment", "auth-check"): (
        "Checks whether test-account environment variables are populated for authz-diff without printing secrets or hitting any target."
    ),
    ("analysis", "run"): (
        "Use 'prometheus analysis artifacts --run-id RUN_ID' to find an artifact ID. "
        "For the latest run without IDs, try 'prometheus analyze'."
    ),
    ("knowledge", "ingest"): (
        "--file needs an existing file, including its extension. Run this command with "
        "--help by itself to see help; '--file --help' treats --help as a filename. "
        "--domain is a search category (list them with 'knowledge domains'); --attribution "
        "records the actual author or publisher; --license-note records your permitted "
        "use, not an automatic license check or permission to train weights. Saved HTML "
        "also needs --source-url with its original HTTP(S) page URL; the URL is recorded "
        "but never fetched. Supported inputs include PDF, Markdown, text, HTML, SRT and VTT. "
        "Convert DOCX first. "
        "After ingesting, run 'prometheus knowledge index'."
    ),
    ("knowledge", "index"): (
        "Requires the configured BGE-M3 embedding model in Ollama. This builds a searchable "
        "RAG index; it does not change Qwen, Gemma or BGE-M3 model weights."
    ),
    ("knowledge", "ingest-dir"): (
        "Preview a folder first to see inferred categories and each detected PDF section. "
        "--apply --confirm-use imports clearly classified files and builds the RAG index once. "
        "Ambiguous files are skipped and uncertain passages are labeled in the local JSON report. "
        "--domain overrides the primary source category for a "
        "single-topic folder; --attribution and --license-note apply only when truthful "
        "for the whole batch. Run knowledge index --rebuild after a schema upgrade. "
        "No Google or Scholar search is sent."
    ),
    ("knowledge", "taxonomies"): (
        "Shows official source catalogs used as classification references. This command "
        "does not download their full content or change model weights."
    ),
    ("knowledge", "add"): (
        "Fetches only the selected public HTTPS page or PDF and indexes it locally. "
        "A single permission prompt confirms local use; publisher and license remain "
        "unverified unless supplied. --domain can override the default web category. "
        "This is RAG retrieval, not model weight training."
    ),
    ("knowledge", "remove"): (
        "Use a unique filename fragment from 'knowledge sources', an exact filename, or its source ID. "
        "The source immediately stops being used; historical raw data stays in the local audit. "
        "Run 'knowledge index' to rebuild from remaining sources."
    ),
    ("knowledge", "ask"): (
        "Retrieves from the active index, asks the configured local chat model for a cited answer, "
        "and runs no target or MCP tool."
    ),
    ("knowledge", "transcribe"): (
        "For a permitted video without subtitles. Requires FFmpeg and an existing local "
        "Whisper checkpoint; it does not download one. Existing SRT/VTT files can be "
        "ingested directly."
    ),
    ("caido", "replay"): (
        "Requires an active assessment whose frozen policy permits this exact Caido action. "
        "The general MCP profile does not enable active Replay by default."
    ),
    ("mcp", "discover"): (
        "Shows actual schemas of a reviewed server; discovery does not execute its tools or authorize target testing."
    ),
    ("action", "synthesize"): (
        "Uses the local specialist/primary model and the TargetDossier to draft bounded Tier 2 custom probes. "
        "Every valid draft is saved in awaiting_approval and requires interactive operator approval (--execute) before dispatch."
    ),
}


OPTION_HINTS = {
    "action_id": "Action ID printed by an action preview or list.",
    "attribution": "Actual author, publisher, or source owner.",
    "bundle": "Existing local backup directory to restore.",
    "case_id": "Case ID from the saved evaluation result.",
    "config_file": "Path to the application or MCP YAML configuration.",
    "confirm_license": "Confirm review of the source's permitted use.",
    "confirm_policy_hash": "Exact policy hash printed by program validation.",
    "confirm_privacy": "Confirm review of personal and sensitive data.",
    "confirm_scope_hash": "Exact scope hash printed by program validation.",
    "correction": "Your reviewed correction for this evaluation case.",
    "data_root": "New destination for restored artifact files.",
    "database_path": "Local SQLite database path; the default is under state/.",
    "destination": "New local output directory; existing destinations may be refused.",
    "domain": "Knowledge category; list valid values with 'prometheus knowledge domains'.",
    "duplicate_review": "Your completed duplicate-report review decision.",
    "entry_ordinal": "Number of the saved HAR entry to inspect.",
    "evaluation_id": "Evaluation ID shown by the evaluation command.",
    "evidence_id": "Internal evidence ID retained in local audit records and JSON exports.",
    "expected_impact": "Expected effect of this proposed action.",
    "expires_minutes": "Minutes before this approval expires.",
    "finding_id": "Internal finding ID retained in local audit records and JSON exports.",
    "fixtures": "Existing local evaluation fixture file.",
    "host": "Exact host allowed by the active assessment scope.",
    "import_id": "Import ID printed by the Caido HAR import.",
    "include_schemas": "Include discovered tool schemas in the output.",
    "language": "Reviewed source or transcript language tag, such as en or es.",
    "license_note": "Your source usage rights; this does not grant training rights.",
    "limit": "Maximum number of records to display.",
    "max_artifacts": "Maximum number of saved artifacts to process.",
    "maximum_actions": "Maximum policy-permitted actions to run.",
    "method": "HTTP method permitted by the frozen policy.",
    "model_file": "Existing local Whisper checkpoint file; no download occurs.",
    "operator": "Your operator label for the audit record.",
    "output": "New local output file path.",
    "port": "Exact port allowed by the active assessment scope.",
    "program_file": "Reviewed program YAML file containing scope and permissions.",
    "purpose": "Reason for the proposed action.",
    "query": "Search or retrieval question.",
    "rationale": "Operator's reason for this decision.",
    "raw_file": "Existing local HTTP request file for Replay.",
    "reason": "Operator's reason for this state change.",
    "report_id": "Report ID printed when the draft is created.",
    "report_root": "Directory for local report output.",
    "request_id": "Request ID shown by the saved traffic list.",
    "reviewer": "Reviewer label recorded with this decision.",
    "reviewer_qualification": "Relevant qualification of the human reviewer.",
    "risk": "Risk level of the proposed action.",
    "run_id": "Assessment run ID printed when the run starts.",
    "server_name": "Configured MCP server name; inspect 'prometheus mcp status'.",
    "severity_rationale": "Operator's reason for the selected severity.",
    "source_chunk_id": "Exact knowledge chunk ID shown by the translation preview.",
    "source_content_hash": "SHA-256 of the reviewed source chunk.",
    "source_id": "Knowledge source ID shown by 'prometheus knowledge sources'.",
    "subtopics": "Optional category tag; repeat --subtopic for multiple tags.",
    "target_language": "Destination language code, such as en.",
    "target_url": "Exact in-scope URL for this action.",
    "threat_model": "Reviewed threat model for this finding.",
    "tls": "Use TLS for the configured connection.",
    "top_k": "Maximum number of retrieved results.",
    "translation_hash": "SHA-256 of the exact reviewed translation.",
    "video": "Existing local video file you are permitted to transcribe.",
    "work_root": "Local working directory for this operation.",
}


SAMPLES = {
    "action_id": "ACTION_ID",
    "artifact_id": "ARTIFACT_ID",
    "attribution": '"Actual author or publisher"',
    "bundle": "path/to/backup",
    "case_id": "CASE_ID",
    "confirm_policy_hash": "POLICY_HASH",
    "confirm_run_id": "RUN_ID",
    "confirm_scope_hash": "SCOPE_HASH",
    "correction": '"Reviewed correction"',
    "database_path": "path/to/restored.sqlite3",
    "decision": "approve",
    "destination": "path/to/new-output",
    "domain": "web_application_security",
    "entry_ordinal": "1",
    "evaluation_id": "EVALUATION_ID",
    "evidence_id": "EVIDENCE_ID",
    "evidence_plan": '"Save request and response"',
    "expected_impact": '"Read-only response comparison"',
    "finding_id": "FINDING_ID",
    "fixtures": "path/to/fixtures.json",
    "host": "app.example.test",
    "import_id": "IMPORT_ID",
    "license_note": '"Your permitted local use"',
    "model_file": '"path/to/whisper-checkpoint.pt"',
    "operator": '"researcher"',
    "output": "path/to/new-output.json",
    "port": "443",
    "program_file": "config/programs/YOUR-PROGRAM.yaml",
    "purpose": '"Review observed parameter"',
    "query": '"search terms"',
    "rationale": '"Reviewed evidence"',
    "raw_file": '"path/to/request.txt"',
    "reason": '"Operator decision"',
    "report_id": "REPORT_ID",
    "reviewer": '"reviewer"',
    "reviewer_qualification": '"Relevant qualification"',
    "risk": "low",
    "run_id": "RUN_ID",
    "server_name": "SERVER_NAME",
    "source_chunk_id": "SOURCE_CHUNK_ID",
    "source_content_hash": "SOURCE_SHA256",
    "source_id": "SOURCE_ID",
    "target": "https://app.example.test/",
    "target_url": "https://app.example.test/path",
    "translation_hash": "TRANSLATION_SHA256",
    "video": '"path/to/lesson.mp4"',
}


def _option_hint(path: tuple[str, ...], name: str) -> str:
    if path == ("assessment", "sequence") and name == "data_root":
        return "Local evidence directory used by this assessment."
    if name == "file":
        if path[:1] == ("program",):
            return "Existing local program YAML file."
        if path[:1] == ("knowledge",):
            return "Existing local document, including its file extension."
        if path[:1] == ("caido",):
            return "Existing local Caido HAR export file."
        return "Existing local input file."
    return OPTION_HINTS.get(name, f"Value for {name.replace('_', ' ')}.")


def _fill_option_help(group: typer.Typer, prefix: tuple[str, ...] = ()) -> None:
    """Fill missing option descriptions in the existing Typer definitions."""
    for info in group.registered_commands:
        name = info.name or info.callback.__name__.replace("_", "-")
        for parameter in inspect.signature(info.callback).parameters.values():
            option_info = parameter.default
            if isinstance(option_info, typer.models.OptionInfo) and not option_info.help:
                option_info.help = _option_hint((*prefix, name), parameter.name)
    for info in group.registered_groups:
        _fill_option_help(info.typer_instance, (*prefix, info.name or ""))


def _is_group(command: Any) -> bool:
    return isinstance(getattr(command, "commands", None), dict)


def _is_option(param: Any) -> bool:
    return any(opt.startswith("-") for opt in getattr(param, "opts", ()))


def _sample_value(path: tuple[str, ...], param: Any) -> str:
    if param.name == "file":
        if path[:1] == ("program",):
            return "config/programs/example-program.yaml"
        if path[:1] == ("knowledge",):
            return '"path/to/guide.pdf"'
        if path[:1] == ("caido",):
            return '"path/to/export.har"'
    choices = getattr(getattr(param, "type", None), "choices", None)
    if choices:
        return str(choices[0])
    return SAMPLES.get(param.name or "", (param.name or "VALUE").upper())


def example_for(path: tuple[str, ...], command: Any) -> str:
    """Return one syntax-correct template from the registered required parameters."""
    if path in EXAMPLES:
        return EXAMPLES[path]
    parts = ["prometheus", *path]
    for param in command.params:
        if not param.required:
            continue
        if _is_option(param):
            parts.append(next((opt for opt in param.opts if opt.startswith("--")), param.opts[0]))
            if not param.is_flag:
                parts.append(_sample_value(path, param))
        else:
            parts.append(_sample_value(path, param))
    return " ".join(parts)


def _walk_commands(group: Any, path: tuple[str, ...] = ()):
    for name, command in group.commands.items():
        child_path = (*path, name)
        yield child_path, command
        if _is_group(command):
            yield from _walk_commands(command, child_path)


def configure_help(app: typer.Typer) -> None:
    """Attach current command examples to every built-in --help screen."""
    _fill_option_help(app)
    root = typer.main.get_command(app)
    if not _is_group(root):
        raise RuntimeError("Prometheus help requires a command group")
    commands = dict(_walk_commands(root))

    def attach(group: typer.Typer, prefix: tuple[str, ...] = ()) -> None:
        for info in group.registered_commands:
            name = info.name or info.callback.__name__.replace("_", "-")
            path = (*prefix, name)
            command = commands[path]
            extra = f"Example: {example_for(path, command)}\nMore guidance: prometheus help {' '.join(path)}"
            if path in MORE_EXAMPLES:
                extra += "\nSaved HTML example: " + "\n".join(MORE_EXAMPLES[path])
            if path in NOTES:
                extra += f"\nNote: {NOTES[path]}"
            info.epilog = f"{info.epilog}\n\n{extra}" if info.epilog else extra
        for info in group.registered_groups:
            name = info.name or ""
            child_path = (*prefix, name)
            child = info.typer_instance
            extra = f"Examples and explanations: prometheus help {' '.join(child_path)}"
            child.info.epilog = f"{child.info.epilog}\n\n{extra}" if child.info.epilog else extra
            attach(child, child_path)

    attach(app)
    app.info.epilog = (
        "New here? Run 'prometheus help' for the guided menu, "
        "'prometheus help knowledge ingest' for one command, or "
        "'prometheus help all' for the full command index."
    )


def _print(console: Console, value: str = "") -> None:
    console.print(value, markup=False, highlight=False)


def _purpose(command: Any) -> str:
    return (command.help or command.short_help or "No description available.").strip().splitlines()[0]


def _command_index(console: Console, group: Any, prefix: tuple[str, ...], *, all_commands: bool) -> None:
    for path, command in _walk_commands(group, prefix):
        if not all_commands and len(path) != len(prefix) + 1:
            continue
        _print(console, f"  {' '.join(path):<34} {_purpose(command)}")
        if not _is_group(command):
            _print(console, f"    Example: {example_for(path, command)}")


def render_guide(app: typer.Typer, path: Sequence[str], console: Console) -> bool:
    """Show a menu, a group index, or detailed help for one command."""
    root = typer.main.get_command(app)
    if not _is_group(root):
        return False
    tokens = tuple(path)
    if not tokens or tokens == ("start",):
        _print(console, "Prometheus - guided command help")
        _print(console, "Use 'prometheus help GROUP COMMAND' for examples and option meanings.")
        _print(console, "Start with:")
        _print(console, "  prometheus models status                 Check local Ollama models")
        _print(console, "  prometheus knowledge domains             Choose a knowledge category")
        _print(console, "  prometheus knowledge add --url URL       Add one permitted web source")
        _print(console, "  prometheus help knowledge ingest         Add a local PDF or subtitle file")
        _print(console, "  prometheus knowledge index               Build searchable RAG knowledge")
        _print(console, "  prometheus knowledge ask --question TEXT Ask using indexed knowledge")
        _print(console, "  prometheus recon run --target URL --plan-only  Preview authorized recon")
        _print(console, "  prometheus assessment sequence           Choose ordered assessment stages")
        _print(console, "  prometheus results                       Read the latest assessment")
        _print(console, "A URL does not grant testing permission. RAG indexing does not train model weights.")
        _print(console, "Command groups:")
        _command_index(console, root, (), all_commands=False)
        _print(console, "For the complete index: prometheus help all")
        return True
    if tokens == ("training",):
        _print(console, "Training and knowledge are different:")
        _print(console, "  prometheus help knowledge add     - import one permitted HTTPS page or PDF")
        _print(console, "  prometheus help knowledge ingest  - register a permitted local document")
        _print(console, "  prometheus knowledge index        - make it searchable with BGE-M3")
        _print(console, '  prometheus knowledge ask --question "question" - answer with citations')
        _print(console, "These commands do not change model weights. No 'prometheus train' command exists yet.")
        _print(console, "Fine-tuning needs the reviewed Phase 12 corpus and a separately authorized Phase 13 run.")
        return True
    if tokens == ("all",):
        _print(console, "All Prometheus commands (examples use placeholders, not real targets):")
        _command_index(console, root, (), all_commands=True)
        _print(console, "For option details: prometheus help GROUP COMMAND, or append --help.")
        return True

    command: Any = root
    for token in tokens:
        if not _is_group(command) or token not in command.commands:
            choices = list(command.commands) if _is_group(command) else []
            suggestion = get_close_matches(token, choices, n=1)
            _print(console, f"Unknown help topic: {' '.join(tokens)}")
            if suggestion:
                _print(console, f"Did you mean: {' '.join((*tokens[:-1], suggestion[0]))}?")
            _print(console, "Run 'prometheus help' to list available topics.")
            return False
        command = command.commands[token]

    _print(console, f"prometheus {' '.join(tokens)}")
    _print(console, _purpose(command))
    if _is_group(command):
        _print(console, "Commands in this group:")
        _command_index(console, command, tokens, all_commands=False)
        _print(console, f"For one command's options: prometheus help {' '.join(tokens)} COMMAND")
        return True

    arguments = [p for p in command.params if not _is_option(p)]
    if arguments:
        _print(console, "Arguments (* required):")
        for argument in arguments:
            suffix = " *" if argument.required else ""
            _print(console, f"  {argument.name.upper()}{suffix}: {argument.help or 'Command argument.'}")
    options = [p for p in command.params if _is_option(p) and p.name != "help"]
    if options:
        _print(console, "Options (* required):")
        for option in sorted(options, key=lambda p: not p.required):
            flag = next((opt for opt in option.opts if opt.startswith("--")), option.opts[0])
            suffix = " *" if option.required else ""
            _print(console, f"  {flag}{suffix}: {getattr(option, 'help', None) or 'No description provided.'}")
    _print(console, "Example (replace placeholders and sample paths):")
    _print(console, f"  {example_for(tokens, command)}")
    if tokens in MORE_EXAMPLES:
        _print(console, "Saved HTML example (replace source details):")
        for example in MORE_EXAMPLES[tokens]:
            _print(console, f"  {example}")
    if tokens in NOTES:
        _print(console, f"How to use it: {NOTES[tokens]}")
    _print(console, f"Built-in option help: prometheus {' '.join(tokens)} --help")
    return True
