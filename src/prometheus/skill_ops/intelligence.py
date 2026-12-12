# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic, evidence-linked analysis recommendations; no executable actions.

Feature extraction reads typed inventory fields rather than treating page text,
tool prose or skill instructions as commands. Scores rank review work, never
severity. Registered capability names are reference information only.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from fnmatch import fnmatchcase
from threading import RLock
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, ConfigDict, Field

from prometheus.engagement_ops.state import EngagementView, digest, safe_text
from prometheus.scope import RunScopeSnapshot
from prometheus.skills import SkillFile


class SkillRecommendation(BaseModel):
    """Advisory hypothesis; intentionally lacks executable arguments or severity."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    recommendation_id: str
    skill_id: str
    skill_version: str
    skill_hash: str
    content_version: str
    endpoint_id: str
    supporting_features: tuple[str, ...]
    supporting_observation_ids: tuple[str, ...]
    contradicting_observation_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...]
    missing_preconditions: tuple[str, ...]
    capability_references: tuple[str, ...]
    priority_score: int = Field(ge=0, le=100)
    disposition: Literal[
        "analysis_only", "manual_review_required", "previous_negative", "inconclusive", "execution_failed"
    ]
    confidence: Literal["insufficient_for_verification"] = "insufficient_for_verification"
    execution_authorized: Literal[False] = False
    question: str
    rationale: str
    analysis_guidance: tuple[str, ...] = Field(default=(), max_length=4)


class SelectionCache:
    """Bounded process-local analysis cache; it never stores authority or prompts.

    Evidence ownership is checked before lookup. Keys include assessment, scope,
    policy, endpoint facts, source observations, skill bytes and manual selection.
    An empty match is reusable; changed facts or content require fresh analysis.
    """

    def __init__(self, maximum_entries: int = 128) -> None:
        if type(maximum_entries) is not int or not 1 <= maximum_entries <= 256:
            raise ValueError("Selection cache size must be between 1 and 256")
        self.maximum_entries = maximum_entries
        self._entries: OrderedDict[str, tuple[SkillRecommendation, ...]] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self._lock = RLock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def get(self, key: str) -> tuple[SkillRecommendation, ...] | None:
        with self._lock:
            value = self._entries.get(key)
            if value is None:
                self.misses += 1
                return None
            self.hits += 1
            self._entries.move_to_end(key)
            return value

    def put(self, key: str, value: tuple[SkillRecommendation, ...]) -> None:
        with self._lock:
            self._entries[key] = value
            self._entries.move_to_end(key)
            while len(self._entries) > self.maximum_entries:
                self._entries.popitem(last=False)


_SELECTION_CACHE = SelectionCache()


def extract_features(endpoint: dict, observations: tuple[dict, ...]) -> frozenset[str]:
    """Extract bounded recorded facts without interpreting arbitrary source text."""
    parts = urlsplit(endpoint["url"])
    path = parts.path.lower()
    if path.endswith((".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".woff2", ".map")):
        return frozenset({"static_resource"})
    features = set()
    raw = endpoint.get("parameters", ())
    names = (
        {x.lower() for x in raw[:20] if isinstance(x, str) and len(x) <= 80}
        if isinstance(raw, (list, tuple))
        else set()
    )
    names.update(k.lower() for k, _ in parse_qsl(parts.query, max_num_fields=30))
    if names:
        features.add("input_parameter")
    segments = path.strip("/").split("/")
    if any(s in {"api", "graphql", "v1", "v2", "v3"} for s in segments):
        features.add("api_endpoint")
    if any(s.isdigit() or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{27}", s) for s in segments):
        features.add("object_path")
    if names & {"url", "uri", "callback", "destination", "image_url", "feed", "return_url", "next", "redirect"}:
        features.add("url_parameter")
    if names & {"file", "path", "filename", "template", "document"}:
        features.add("filesystem_parameter")
    if endpoint.get("method") in {"POST", "PUT", "PATCH", "DELETE"}:
        features.add("state_changing_method")
    if any(s in {"login", "logout", "session", "signin", "signout"} for s in segments):
        features.add("session_observation")
    for observation in observations:
        content_type = observation.get("content_type")
        if isinstance(content_type, str) and content_type.split(";")[0].strip().lower() == "text/html":
            features.add("html_response")
        status = observation.get("status_code")
        if type(status) is int and status in {401, 403}:
            features.add("auth_required")
        if type(status) is int and 300 <= status < 400 and observation.get("redirect_location"):
            features.add("redirect_observation")
        if observation.get("technologies") or observation.get("technology_observations"):
            features.add("technology_observation")
        if observation.get("observed_database_error") is True:
            features.add("sql_context")
        if observation.get("disclosure_kind") in {"stack_trace", "debug_trace", "internal_path"}:
            features.add("sensitive_content_observation")
        if isinstance(observation.get("security_headers"), dict) and observation["security_headers"]:
            features.add("security_headers_observation")
    return frozenset(features)


def recommend_skills(
    view: EngagementView,
    skills: tuple[SkillFile, ...],
    *,
    snapshot: RunScopeSnapshot,
    valid_evidence_ids: set[str],
    include_manual: bool = False,
    maximum: int = 8,
    cache: SelectionCache | None = None,
) -> tuple[SkillRecommendation, ...]:
    """Rank review questions using existing scoped observations and explicit metadata.

    Manual-only skills are excluded unless the operator requests manual guidance.
    No result becomes a finding, changes a policy or enters an execution planner.
    """
    if type(maximum) is not int or not 1 <= maximum <= 20:
        raise ValueError("Recommendation count must be between 1 and 20")
    if view.policy_hash != snapshot.policy_hash:
        raise ValueError("Skill review does not match the frozen assessment policy")
    if len(view.endpoints) > 2000 or len(view.observations) > 2000:
        raise ValueError("Skill review exceeds the bounded engagement inventory")
    cache = cache if cache is not None else _SELECTION_CACHE
    catalog_hash = digest(tuple((skill.skill_id, skill.sha256) for skill in skills))
    rows = []
    for endpoint in view.endpoints:
        try:
            snapshot.check_url(endpoint["url"])
        except ValueError:
            continue
        observed = tuple(
            o
            for o in view.observations
            if o.get("endpoint_id") == endpoint["id"]
            and not str(o.get("source", "")).startswith("skill-review:")
            and o.get("scope_classification") != "excluded"
        )
        evidence = set()
        for observation in observed:
            refs = observation.get("evidence_ids", ())
            if not isinstance(refs, (tuple, list)) or any(not isinstance(x, str) for x in refs):
                raise ValueError("Malformed evidence references in skill review")
            if not set(refs) <= valid_evidence_ids:
                raise ValueError("Skill review references foreign or missing evidence")
            evidence.update(refs)
        observed = tuple(o for o in observed if o.get("evidence_ids"))
        if not observed or not evidence:
            continue
        features = extract_features(endpoint, observed)
        cache_key = digest(
            (
                "advisory-selection-v2",
                view.run_id,
                snapshot.scope_hash,
                snapshot.policy_hash,
                catalog_hash,
                include_manual,
                endpoint,
                observed,
            )
        )
        cached = cache.get(cache_key)
        if cached is not None:
            rows.extend(cached)
            continue
        offset = len(rows)
        for skill in skills:
            metadata = skill.metadata.intelligence
            if metadata is None or metadata.review_status != "author_reviewed":
                continue
            if skill.selection.manual_only and not include_manual:
                continue
            if not set(metadata.relevant_observations) <= features:
                continue
            parts = urlsplit(endpoint["url"])
            if metadata.endpoint_patterns and not any(fnmatchcase(parts.path, p) for p in metadata.endpoint_patterns):
                continue
            if metadata.http_methods and endpoint.get("method") not in metadata.http_methods:
                continue
            recorded_types = {
                o["content_type"].split(";")[0].strip().lower()
                for o in observed
                if isinstance(o.get("content_type"), str)
            }
            if metadata.content_types and not recorded_types.intersection(metadata.content_types):
                continue
            authentication = endpoint.get("authentication_context", "unknown")
            authentication = authentication if authentication in {"authenticated", "unauthenticated"} else "unknown"
            if metadata.authentication_context and authentication not in metadata.authentication_context:
                continue
            parameters = endpoint.get("parameters", ())
            if metadata.parameter_patterns and not any(
                fnmatchcase(str(n).lower(), p) for n in parameters for p in metadata.parameter_patterns
            ):
                continue
            outcomes = tuple(
                o
                for o in observed
                if o.get("skill_id") == skill.skill_id
                and o.get("validation_outcome") in {"negative", "inconclusive", "failed"}
            )
            # Conflicting or failed evidence stays uncertain; never infer a
            # negative vulnerability verdict from a failed tool operation.
            outcome_set = {o["validation_outcome"] for o in outcomes}
            disposition = "manual_review_required" if skill.selection.manual_only else "analysis_only"
            if "failed" in outcome_set:
                disposition = "execution_failed"
            elif "inconclusive" in outcome_set:
                disposition = "inconclusive"
            elif "negative" in outcome_set:
                disposition = "previous_negative"
            score = min(85, len(metadata.relevant_observations) * 20 + min(10, len(evidence) * 2))
            if outcomes:
                score = max(0, score - 30)
            refs = tuple(sorted(evidence))[:20]
            support = tuple(sorted(o["id"] for o in observed))[:20]
            contrary = tuple(sorted(o["id"] for o in outcomes if o["validation_outcome"] == "negative"))[:10]
            identity = digest(
                (
                    view.run_id,
                    snapshot.scope_hash,
                    endpoint["id"],
                    skill.skill_id,
                    skill.sha256,
                    sorted(features),
                    refs,
                    [(o["id"], o["validation_outcome"]) for o in outcomes],
                )
            )
            rows.append(
                SkillRecommendation(
                    recommendation_id=identity,
                    skill_id=skill.skill_id,
                    skill_version=skill.version,
                    skill_hash=skill.sha256,
                    content_version=metadata.content_version,
                    endpoint_id=endpoint["id"],
                    supporting_features=tuple(sorted(features & set(metadata.relevant_observations))),
                    supporting_observation_ids=support,
                    contradicting_observation_ids=contrary,
                    evidence_ids=refs,
                    missing_preconditions=tuple(safe_text(value, 500) for value in metadata.required_preconditions),
                    capability_references=metadata.compatible_capabilities,
                    priority_score=score,
                    disposition=disposition,
                    question=safe_text(
                        f"Does the recorded context justify further {skill.vulnerability_name} review?", 250
                    ),
                    analysis_guidance=tuple(
                        safe_text(label + values[0], 220)
                        for label, values in (
                            ("Support: ", metadata.supporting_evidence),
                            ("Contradiction: ", metadata.contradicting_evidence),
                            ("Uncertainty: ", metadata.uncertainty_conditions),
                            ("Mitigation: ", metadata.mitigation_guidance),
                        )
                        if values
                    ),
                    rationale=f"{len(metadata.relevant_observations)} recorded applicability features; "
                    f"{len(refs)} evidence references. Prerequisites require operator review; no vulnerability is verified.",
                )
            )
        cache.put(cache_key, tuple(rows[offset:]))
    # One row per endpoint/skill/version/facts even when inventory supplies a
    # duplicate observation. Preserve deterministic ordering for restart/export.
    unique = {(r.endpoint_id, r.skill_id): r for r in rows}
    return tuple(sorted(unique.values(), key=lambda r: (-r.priority_score, r.skill_id, r.endpoint_id))[:maximum])
