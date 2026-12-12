# SPDX-License-Identifier: AGPL-3.0-only
"""Pydantic configuration and result contracts for the MCP Gateway."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

from prometheus.config import load_yaml
from prometheus.policy import ActivityClass


class MCPGatewayError(RuntimeError):
    """Raised when an MCP connection or configured capability is unavailable."""

    def __init__(self, message: str, *, execution_id: str | None = None):
        super().__init__(message)
        self.execution_id = execution_id


class MCPDispatchDenied(MCPGatewayError):
    """Raised when schema or policy checks deny an MCP tool call."""


class MCPConfigModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class MCPToolPolicy(MCPConfigModel):
    enabled: StrictBool = False
    capability_group: str = Field(default="general", pattern=r"^[a-z][a-z0-9_]{0,62}$")
    activity_class: ActivityClass = "passive_collection"
    require_read_only_annotation: StrictBool = False
    target_method_extractor: Literal["arguments", "caido_raw_http_request"] = "arguments"
    expected_schema_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    target_argument: str | None = Field(default=None, min_length=1, max_length=200)
    method_argument: str | None = Field(default=None, min_length=1, max_length=200)
    request_budget_cost: int = Field(default=1, strict=True, ge=1, le=100_000)

    @model_validator(mode="after")
    def enabled_schema_is_pinned(self) -> MCPToolPolicy:
        if self.enabled and self.expected_schema_hash is None:
            raise ValueError("enabled MCP tools must pin the discovered schema hash")
        if self.activity_class == "active_validation" and (
            self.target_argument is None and self.target_method_extractor == "arguments"
        ):
            raise ValueError("active MCP tools must identify the exact target argument")
        if self.target_method_extractor == "caido_raw_http_request" and self.target_argument != "raw":
            raise ValueError("Caido raw-request extraction requires target_argument='raw'")
        return self


class MCPServerConfig(MCPConfigModel):
    name: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,62}$")
    enabled: StrictBool = False
    source_url: str | None = None
    pinned_version: str | None = Field(default=None, min_length=1, max_length=100)
    reviewed_source: StrictBool = False
    transport: Literal["stdio", "streamable_http"] = "stdio"
    command: str | None = Field(default=None, min_length=1, max_length=1024)
    arguments: tuple[str, ...] = Field(default=(), max_length=64)
    supported_platforms: tuple[Literal["windows", "linux", "macos"], ...] = ("windows", "linux", "macos")
    command_env: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{0,127}$")
    installation_requirements: str | None = None
    endpoint_url: str | None = None
    credential_env_vars: tuple[str, ...] = Field(default=(), max_length=32)
    loopback_url_env_vars: tuple[str, ...] = Field(default=(), max_length=16)
    credential_headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=30, strict=True, gt=0, le=300)
    maximum_result_bytes: int = Field(default=1_000_000, strict=True, ge=1024, le=10_000_000)
    enabled_capability_groups: tuple[str, ...] = ("general",)
    tools: dict[str, MCPToolPolicy] = Field(default_factory=dict)

    @field_validator("enabled_capability_groups")
    @classmethod
    def validate_capability_groups(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) != len(set(values)) or any(not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", value) for value in values):
            raise ValueError("enabled MCP capability groups must be unique identifiers")
        return values

    @field_validator("source_url")
    @classmethod
    def validate_source_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("third-party MCP source URLs must be HTTPS without credentials")
        return value

    @field_validator("endpoint_url")
    @classmethod
    def validate_endpoint_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("MCP endpoint must be an HTTP(S) URL without credentials or query")
        if parsed.scheme == "http":
            try:
                loopback = (
                    parsed.hostname.casefold() == "localhost"
                    or __import__("ipaddress").ip_address(parsed.hostname).is_loopback
                )
            except ValueError:
                loopback = False
            if not loopback:
                raise ValueError("unencrypted MCP endpoints are limited to loopback")
        return value

    @field_validator("credential_env_vars")
    @classmethod
    def validate_env_names(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", item) for item in values):
            raise ValueError("MCP credentials must be referenced by environment-variable name")
        if len(values) != len(set(values)):
            raise ValueError("MCP environment-variable names must be unique")
        return values

    @field_validator("loopback_url_env_vars")
    @classmethod
    def validate_loopback_env_names(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", item) for item in values):
            raise ValueError("loopback URL settings must use environment-variable names")
        if len(values) != len(set(values)):
            raise ValueError("loopback URL environment-variable names must be unique")
        return values

    @field_validator("credential_headers")
    @classmethod
    def validate_header_env_mapping(cls, values: dict[str, str]) -> dict[str, str]:
        normalized: dict[str, str] = {}
        for header, env_name in values.items():
            if not re.fullmatch(r"[A-Za-z0-9-]{1,80}", header):
                raise ValueError("MCP credential header name is invalid")
            if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", env_name):
                raise ValueError("MCP header values must be referenced by environment-variable name")
            normalized[header] = env_name
        return normalized

    @model_validator(mode="after")
    def enabled_server_is_reviewed_and_configured(self) -> MCPServerConfig:
        replay = self.tools.get("caido_send_request") if self.name == "caido_mcp" else None
        if (
            replay
            and replay.enabled
            and (
                replay.activity_class != "active_validation"
                or replay.target_method_extractor != "caido_raw_http_request"
                or replay.target_argument != "raw"
                or replay.require_read_only_annotation
            )
        ):
            raise ValueError("enabled Replay must use the reviewed Caido activity and scope checks")
        if not set(self.loopback_url_env_vars).issubset(self.credential_env_vars):
            raise ValueError("loopback URL variables must also be explicitly forwarded")
        if self.enabled:
            if not self.source_url or not self.pinned_version or not self.reviewed_source:
                raise ValueError("enabled MCP servers require a reviewed source URL and pinned version")
            if self.transport == "stdio" and not (self.command or self.command_env):
                raise ValueError("enabled stdio MCP servers require an executable command")
            if self.transport == "streamable_http" and not self.endpoint_url:
                raise ValueError("enabled Streamable HTTP servers require an endpoint URL")
            if not any(policy.enabled for policy in self.tools.values()):
                raise ValueError("enabled MCP servers require at least one explicitly pinned tool")
        if any(not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,127}", name) for name in self.tools):
            raise ValueError("MCP tool names must be exact server-advertised identifiers")
        return self


class MCPConfig(MCPConfigModel):
    servers: tuple[MCPServerConfig, ...] = ()

    @model_validator(mode="after")
    def server_names_are_unique(self) -> MCPConfig:
        names = tuple(server.name for server in self.servers)
        if len(names) != len(set(names)):
            raise ValueError("MCP server names must be unique")
        return self

    @property
    def content_hash(self) -> str:
        payload = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_mcp_config(path: str | Path = "config/mcp.yaml") -> MCPConfig:
    return MCPConfig.model_validate(load_yaml(path))


@dataclass(frozen=True, slots=True)
class DiscoveredTool:
    server_name: str
    server_version: str | None
    name: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None
    annotations: dict[str, Any]
    schema_hash: str

    @property
    def qualified_name(self) -> str:
        return f"{self.server_name}/{self.name}"


@dataclass(frozen=True, slots=True)
class MCPHealth:
    server_name: str
    connected: bool
    server_version: str | None = None
    discovered_tools: int = 0
    enabled_tools: int = 0
    error: str | None = None


@dataclass(frozen=True, slots=True)
class MCPDispatchResult:
    execution_id: str
    decision_id: str
    server_name: str
    tool_name: str
    result: object
    output_hash: str
    evidence_id: str
    artifact_id: str
    completed_at: datetime
    stop_reason: str | None = None


@dataclass(frozen=True, slots=True)
class OllamaMCPResult:
    final_response: object
    dispatches: tuple[MCPDispatchResult, ...]
    tool_rounds: int
