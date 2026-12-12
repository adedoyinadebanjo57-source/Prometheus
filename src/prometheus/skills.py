# SPDX-License-Identifier: AGPL-3.0-only
"""Versioned Markdown skillfile loading and deterministic skill selection."""

from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from prometheus.indicators import INDICATOR_RULE_IDS
from prometheus.skill_ops.schema import SkillIntelligenceMetadata

_SKILL_ID = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
MAX_SKILL_FILE_BYTES = 50_000


class SkillLoaderError(ValueError):
    """Raised when a skillfile is malformed or violates the local contract."""


class _UniqueSkillYamlLoader(yaml.SafeLoader):
    pass


def _construct_unique_mapping(loader: _UniqueSkillYamlLoader, node, deep: bool = False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a skill metadata mapping",
                node.start_mark,
                f"duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueSkillYamlLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


class SkillSelectionRules(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    require_all: tuple[str, ...] = ()
    require_any: tuple[str, ...] = ()
    manual_only: bool = False

    @field_validator("require_all", "require_any")
    @classmethod
    def known_rules_only(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(values)) != len(values):
            raise ValueError("skill selection rules must be unique")
        unknown = set(values) - INDICATOR_RULE_IDS
        if unknown:
            raise ValueError(f"unknown deterministic indicator rule(s): {', '.join(sorted(unknown))}")
        return values

    @model_validator(mode="after")
    def require_a_selection_rule(self) -> SkillSelectionRules:
        if self.manual_only:
            if self.require_all or self.require_any:
                raise ValueError("manual-only skills cannot declare automatic selection rules")
            return self
        if not self.require_all and not self.require_any:
            raise ValueError("skill selection must name at least one deterministic indicator rule")
        return self

    def matches(self, rule_ids: set[str] | frozenset[str]) -> bool:
        if self.manual_only:
            return False
        if not set(self.require_all).issubset(rule_ids):
            return False
        return not self.require_any or bool(set(self.require_any).intersection(rule_ids))


class SkillMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    skill_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,39}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
    vulnerability_name: str = Field(min_length=1, max_length=160)
    vulnerability_type: str = Field(min_length=1, max_length=80)
    applicable_technologies: tuple[str, ...] = Field(min_length=1, max_length=30)
    references: tuple[str, ...] = Field(min_length=1, max_length=30)
    selection: SkillSelectionRules
    intelligence: SkillIntelligenceMetadata | None = None

    @model_validator(mode="after")
    def capability_matches_category(self):
        if self.intelligence and self.intelligence.compatible_capabilities:
            from prometheus.verification.contracts import CONTRACTS

            contract = CONTRACTS.get(self.skill_id)
            if contract is None or set(self.intelligence.compatible_capabilities) != {contract.validator_id}:
                raise ValueError("Advisory capability reference is incompatible with this skill category")
        return self

    @field_validator("applicable_technologies", "references")
    @classmethod
    def unique_nonempty_values(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.strip() for value in values)
        if any(not value for value in normalized) or len(set(normalized)) != len(normalized):
            raise ValueError("skill metadata values must be non-empty and unique")
        return normalized

    @field_validator("references")
    @classmethod
    def references_are_https(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(
            urlsplit(value).scheme != "https"
            or not urlsplit(value).hostname
            or urlsplit(value).username is not None
            or urlsplit(value).password is not None
            for value in values
        ):
            raise ValueError("skill references must use HTTPS")
        return values


class SkillFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    metadata: SkillMetadata
    instructions: str = Field(min_length=1, max_length=MAX_SKILL_FILE_BYTES)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    file_bytes: bytes

    @property
    def skill_id(self) -> str:
        return self.metadata.skill_id

    @property
    def version(self) -> str:
        return self.metadata.version

    @property
    def vulnerability_name(self) -> str:
        return self.metadata.vulnerability_name

    @property
    def vulnerability_type(self) -> str:
        return self.metadata.vulnerability_type

    @property
    def applicable_technologies(self) -> tuple[str, ...]:
        return self.metadata.applicable_technologies

    @property
    def references(self) -> tuple[str, ...]:
        return self.metadata.references

    @property
    def selection(self) -> SkillSelectionRules:
        return self.metadata.selection


class SkillLoader:
    """Load only local Markdown skillfiles; references are metadata, never fetched."""

    def __init__(self, directory: str | Path = "skills") -> None:
        self.directory = Path(directory).resolve()

    def load_all(self) -> tuple[SkillFile, ...]:
        if not self.directory.is_dir():
            raise SkillLoaderError(f"skill directory does not exist: {self.directory}")
        files = sorted(self.directory.glob("*.md"))
        skills = tuple(self._load_path(path) for path in files)
        if not skills:
            raise SkillLoaderError("skill directory contains no Markdown skillfiles")
        ids = [skill.skill_id for skill in skills]
        if len(ids) != len(set(ids)):
            raise SkillLoaderError("skill IDs must be unique")
        return skills

    def load(self, skill_id: str) -> SkillFile:
        if not _SKILL_ID.fullmatch(skill_id):
            raise SkillLoaderError("skill ID contains unsupported path characters")
        path = (self.directory / f"{skill_id}.md").resolve()
        if self.directory not in path.parents:
            raise SkillLoaderError("skill path escapes the configured skill directory")
        if not path.is_file():
            raise SkillLoaderError(f"unknown skill ID: {skill_id}")
        skill = self._load_path(path)
        if skill.skill_id != skill_id:
            raise SkillLoaderError("skill metadata ID must match its filename")
        return skill

    def select_for_signals(
        self,
        rule_ids: set[str] | frozenset[str],
        *,
        explicit_skill_id: str | None = None,
    ) -> tuple[SkillFile, ...]:
        if explicit_skill_id is not None:
            return (self.load(explicit_skill_id),)
        return tuple(skill for skill in self.load_all() if skill.selection.matches(rule_ids))

    def _load_path(self, path: Path) -> SkillFile:
        try:
            resolved = path.resolve(strict=True)
            if self.directory not in resolved.parents:
                raise SkillLoaderError("skill file resolves outside the configured directory")
            with resolved.open("rb") as handle:
                raw = handle.read(MAX_SKILL_FILE_BYTES + 1)
            if len(raw) > MAX_SKILL_FILE_BYTES:
                raise SkillLoaderError(f"skill file exceeds {MAX_SKILL_FILE_BYTES} bytes")
            return _parse_skill_bytes(resolved.stem, raw)
        except SkillLoaderError:
            raise
        except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as exc:
            raise SkillLoaderError(f"invalid skillfile {path.name}: {exc}") from exc


@lru_cache(maxsize=128)
def _parse_skill_bytes(stem: str, raw: bytes) -> SkillFile:
    """Cache immutable parsed content, never stat/mtime-based trust decisions.

    The loader rechecks paths and bytes before every lookup. Equal timestamps
    or file sizes cannot conceal changed content; the bounded cache also works
    across short-lived loader instances used by existing analysis code.
    """
    metadata, instructions = _split_front_matter(raw.decode("utf-8", errors="strict"))
    validated = SkillMetadata.model_validate(yaml.load(metadata, Loader=_UniqueSkillYamlLoader))
    if validated.skill_id != stem:
        raise SkillLoaderError("skill metadata ID must match its filename")
    if not instructions.strip():
        raise SkillLoaderError("skill Markdown body cannot be empty")
    return SkillFile(
        metadata=validated, instructions=instructions.strip(), sha256=hashlib.sha256(raw).hexdigest(), file_bytes=raw
    )


def _split_front_matter(text: str) -> tuple[str, str]:
    normalized = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.startswith("---\n"):
        raise SkillLoaderError("skillfile must begin with YAML front matter")
    closing = normalized.find("\n---\n", 4)
    if closing < 0:
        raise SkillLoaderError("skillfile YAML front matter has no closing delimiter")
    metadata = normalized[4:closing]
    instructions = normalized[closing + 5 :]
    return metadata, instructions
