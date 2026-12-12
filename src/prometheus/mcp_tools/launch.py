# SPDX-License-Identifier: AGPL-3.0-only
"""Platform-aware launcher resolution for explicitly reviewed MCP servers."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

from prometheus.platform_runtime import application_root, discover_executable, os_family

if TYPE_CHECKING:
    from prometheus.mcp_tools.gateway import MCPServerConfig


def resolve_mcp_launch(server: MCPServerConfig) -> tuple[str, list[str]]:
    """Resolve an installed adapter; this does not grant tool execution rights.

    Only an explicitly configured, operator-installed command is used: the
    ``command_env`` override when set (authoritative, never silently falls
    back), otherwise ``command`` resolved from the host ``PATH`` or as an
    explicit operator path. There is no fallback to repository-managed or
    vendored binaries. When nothing resolves, the error names what to install
    or configure instead of substituting another executable.
    """
    from prometheus.mcp_tools.gateway import MCPGatewayError

    family = os_family()
    if family not in server.supported_platforms:
        raise MCPGatewayError(f"{server.name} is not configured for {family}")
    root = application_root()
    override = os.environ.get(server.command_env) if server.command_env else None
    if override is not None and not override.strip():
        raise MCPGatewayError(
            f"{server.name} command override {server.command_env} is empty; "
            "set an operator-installed executable or unset the override to use the configured command"
        )
    candidates = (override,) if override is not None else tuple(filter(None, (server.command,)))
    requirement = server.installation_requirements or "Install the optional reviewed server from its configured source."
    configuration = f"set the {server.command_env} command override" if server.command_env else "configure command"
    if not candidates:
        raise MCPGatewayError(
            f"{server.name} has no executable configured for {family}. {requirement} "
            f"To configure it, {configuration} to an operator-installed executable."
        )
    resolved = next(
        (found for command in candidates if (found := discover_executable(command, root=root))),
        None,
    )
    if resolved is None:
        raise MCPGatewayError(
            f"{server.name} executable unavailable on {family}: "
            f"{', '.join(candidates)}. Install it so it resolves on PATH or {configuration} "
            f"to an operator-installed executable. {requirement}"
        )
    arguments = []
    for argument in server.arguments:
        # Only explicitly repository-relative script paths are resolved. Other
        # arguments (including URLs, flags and operator values) pass unchanged.
        if argument.startswith(("tools/", "tools\\")):
            arguments.append(str((root / Path(argument)).resolve()))
        else:
            arguments.append(argument)
    return resolved, arguments
