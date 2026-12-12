# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic saved-evidence relationships, never executable plans or verdicts."""

from __future__ import annotations

import re
import time
from collections import defaultdict
from urllib.parse import urlsplit

from prometheus.intelligence.records import (
    AuthenticationCell,
    IntelligenceLimits,
    IntelligenceRelationship,
    WorkflowObservation,
    stable_id,
)
from prometheus.intelligence.sources import EvidenceCollection


def _resource(url: str) -> str:
    parts = [p for p in urlsplit(url).path.split("/") if p and p != "api" and not re.fullmatch(r"v\d+|\d+", p)]
    return parts[-1].rstrip("s").casefold() if parts else ""


def _namespace(url: str) -> tuple[str, ...]:
    parts = urlsplit(url).path.split("/")
    for i, part in enumerate(parts[:-1]):
        if part in {"tenants", "organizations", "orgs"}:
            return tuple(parts[: i + 2])
    return ()


def _origin(url: str) -> tuple[str, str]:
    p = urlsplit(url)
    return p.scheme, p.netloc


def correlate(collection: EvidenceCollection, limits: IntelligenceLimits):
    """Return bounded relationships/matrix/workflows without modifying a ledger."""
    observations = collection.observations
    relationships: dict[str, IntelligenceRelationship] = {}
    comparisons = 0
    deadline = time.monotonic() + limits.processing_seconds

    def expired():
        if time.monotonic() > deadline:
            collection.gap(
                "time_budget", "Correlation stopped at its time budget; remaining relationships are unknown."
            )
            return True
        return False

    def add(kind, left, right, *, state="inferred", confidence="low", method, reason, name=None, missing=()):
        rid = stable_id(
            "relationship",
            collection.run_id,
            collection.snapshot.scope_hash,
            kind,
            left.endpoint_id,
            right.endpoint_id,
            name,
            method,
        )
        previous = relationships.get(rid)
        if len(relationships) >= limits.relationships and previous is None:
            collection.gap("relationship_budget", "Relationship window is full; more correlations may exist.")
            return None
        refs = tuple(
            dict.fromkeys((*(previous.observation_ids if previous else ()), left.observation_id, right.observation_id))
        )
        if len(refs) > 20:
            collection.gap(
                "relationship_evidence_budget",
                "Additional supporting observations remain in the dossier but outside this relationship window.",
            )
            refs = refs[:20]
        relationships[rid] = IntelligenceRelationship(
            relationship_id=rid,
            kind=kind,
            from_endpoint=left.endpoint_id,
            to_endpoint=right.endpoint_id,
            observation_ids=refs,
            epistemic_state=state,
            confidence=confidence,
            correlation_method=method,
            reason=reason,
            identifier_name=name,
            missing_prerequisites=missing,
        )
        return rid

    consumers = defaultdict(list)
    for obs in observations:
        if obs.scope_classification != "in_scope" or obs.kind not in {
            "http",
            "endpoint_reference",
            "html",
            "javascript",
        }:
            continue
        names = set(obs.parameters)
        # A numeric path segment is a possible resource identifier, not a
        # demonstrated parameter contract. Preserve that inference explicitly.
        parts = urlsplit(obs.url).path.split("/")
        for i, part in enumerate(parts[1:], 1):
            if re.fullmatch(r"\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}", part) and i > 0:
                resource = parts[i - 1].rstrip("s")
                if re.fullmatch(r"[A-Za-z][A-Za-z_]{1,40}", resource):
                    names.add(resource + "_id")
        for name in sorted(names):
            if re.fullmatch(r"id|[A-Za-z][A-Za-z0-9_]*(?:_id|Id|_uuid|Uuid|_slug)", name):
                consumers[name.casefold()].append((obs, name))
    stop = False
    for producer in observations:
        if expired():
            break
        if producer.kind != "json_structure" and not (producer.source.kind == "caido" and producer.response_keys):
            continue
        if producer.scope_classification != "in_scope":
            continue
        produced = collection.identifiers.get(producer.observation_id, {})
        for key, values in sorted(produced.items()):
            for consumer, name in consumers.get(key.casefold(), []):
                comparisons += 1
                if comparisons > limits.identifier_comparisons:
                    collection.gap(
                        "comparison_budget", "Identifier comparison limit reached; relationships are incomplete."
                    )
                    stop = True
                    break
                if (
                    producer.url == consumer.url
                    or _origin(producer.url) != _origin(consumer.url)
                    or _namespace(producer.url) != _namespace(consumer.url)
                ):
                    continue
                if key.casefold() == "id" and _resource(producer.url) != _resource(consumer.url):
                    continue
                if (
                    producer.identity_label
                    and consumer.identity_label
                    and producer.identity_label != consumer.identity_label
                ):
                    continue
                if key.casefold() == "id" and not producer.source.request_id:
                    continue
                consumed = collection.identifiers.get(consumer.observation_id, {}).get(name, set())
                exact = bool(values & consumed)
                add(
                    "identifier_flow",
                    producer,
                    consumer,
                    confidence="medium" if exact else "low",
                    method="specific_name_and_value" if exact else "specific_name_only",
                    reason="Recorded identifier names and values correlate; resource identity and ownership remain unverified."
                    if exact
                    else "A specific identifier name occurs in both sources; equal resource identity has not been established.",
                    name=name,
                    missing=("Resource ownership and semantic equivalence require separate evidence.",),
                )
                if len(relationships) >= limits.relationships:
                    collection.gap(
                        "relationship_budget",
                        "Relationship limit reached; additional correlations may remain unprocessed.",
                    )
                    stop = True
                    break
            if stop:
                break
        if stop:
            break

    by_url = defaultdict(list)
    by_endpoint = defaultdict(list)
    by_request = {}
    sequences = defaultdict(list)
    for obs in observations:
        by_url[obs.url].append(obs)
        by_endpoint[obs.endpoint_id].append(obs)
        if obs.source.request_id and obs.kind == "http":
            by_request[obs.source.request_id] = obs
        if obs.sequence_group is not None:
            sequences[obs.sequence_group].append(obs)
    for obs in observations:
        if expired():
            break
        if obs.kind == "javascript":
            # Escape every literal before replacing named placeholders. Source
            # expressions are not executed and cannot become arbitrary regexes.
            tokens = re.split(r"(\{[A-Za-z_$][A-Za-z0-9_$]{0,79}\})", obs.url)
            pattern = "".join("[^/?#]+" if t.startswith("{") and t.endswith("}") else re.escape(t) for t in tokens)
            for url, group in list(by_url.items())[: limits.rows_per_source]:
                if re.fullmatch(pattern, url):
                    actual = next(
                        (o for o in group if o.kind == "http" and o.outcome == "observed" and o.method == obs.method),
                        None,
                    )
                    if actual:
                        add(
                            "javascript_endpoint",
                            obs,
                            actual,
                            confidence="medium",
                            method="literal_route_template",
                            reason="A saved client route reference matches a recorded HTTP endpoint; intended application semantics remain inferred.",
                        )
        if obs.related_request_id:
            previous = by_request.get(obs.related_request_id)
            if previous and _origin(previous.url) == _origin(obs.url):
                add(
                    "navigation",
                    previous,
                    obs,
                    state="observed",
                    confidence="medium",
                    method="operator_recorded_request_link",
                    reason="Operator-supplied browser metadata explicitly links two saved requests; no business-state transition is asserted.",
                    missing=("Application state before and after the interaction is not recorded.",),
                )
    for oid, url, kind, method in collection.declarations[: limits.relationships * 2]:
        left = next((o for o in observations if o.observation_id == oid), None)
        candidates = by_url.get(url, [])
        right = next((o for o in candidates if o.method == method), None)
        if left and right:
            # For source-page link/form/referer declarations the observed target
            # observation was emitted first; direction follows the source page.
            a, b = (right, left) if kind in {"navigation", "form_action"} else (left, right)
            add(
                kind,
                a,
                b,
                state="observed",
                confidence="medium",
                method="saved_declaration",
                reason="Saved source records this reference; traversal and successful state changes are not established.",
            )
        elif left:
            collection.gap(
                "unobserved_destination",
                "A declared destination has no saved endpoint observation; no request was initiated.",
                *left.source.references,
            )

    matrix = []
    known_labels = sorted({o.identity_label for o in observations if o.identity_label})[:16]
    for endpoint, group in sorted(by_endpoint.items()):
        annotated = {o.source.request_id for o in group if o.identity_label and o.source.request_id}
        http = [o for o in group if o.kind == "http" and (o.identity_label or o.source.request_id not in annotated)]
        if not http:
            continue
        labels = sorted(set(known_labels) | {"unknown"})
        for label in labels:
            selected = [o for o in http if (o.identity_label or "unknown") == label]
            matrix.append(
                AuthenticationCell(
                    endpoint_id=endpoint,
                    identity_label=label,
                    role_label=next((o.role_label for o in selected if o.role_label), None),
                    observation_ids=tuple(o.observation_id for o in selected[:60]),
                    statuses=tuple(sorted({o.status_code for o in selected if o.status_code is not None})),
                    outcomes=tuple(sorted({o.outcome for o in selected})),
                    response_structures=tuple(sorted({o.response_keys for o in selected if o.response_shape_observed}))[
                        :8
                    ],
                    interpretation="observed_responses" if selected else "not_observed",
                )
            )
            if len(selected) > 1:
                first = selected[0]
                different = next(
                    (
                        o
                        for o in selected[1:]
                        if (o.status_code, o.content_type, o.response_keys)
                        != (first.status_code, first.content_type, first.response_keys)
                    ),
                    None,
                )
                if different:
                    add(
                        "response_variation",
                        first,
                        different,
                        state="unresolved",
                        method="recorded_response_difference",
                        reason="Response observations differ; missing request/session/state details prevent an authorization conclusion.",
                        missing=("Comparable request inputs, identities and application state are required.",),
                    )
            if len(matrix) >= limits.observations:
                collection.gap("matrix_budget", "Authentication matrix is incomplete due to its row budget.")
                break
        if len(matrix) >= limits.observations:
            break
    workflows = []
    for sequence, steps in sorted(sequences.items()):
        ordered = sorted(steps, key=lambda o: (o.ordinal or 0, o.observation_id))[:60]
        links = []
        for left, right in zip(ordered, ordered[1:], strict=False):
            if _origin(left.url) != _origin(right.url):
                continue
            rid = add(
                "recorded_sequence",
                left,
                right,
                state="unresolved",
                method="import_order_only",
                reason="The requests appear in this recorded order; temporal proximity does not establish a business workflow.",
                missing=("An explicit navigation/resource dependency or state observation is required.",),
            )
            if rid:
                links.append(rid)
        workflows.append(
            WorkflowObservation(
                workflow_id=stable_id("workflow", collection.run_id, sequence),
                observation_ids=tuple(o.observation_id for o in ordered),
                relationship_ids=tuple(links),
            )
        )
        if len(workflows) >= 30:
            collection.gap("workflow_budget", "Additional recorded sequences remain outside the workflow window.")
            break
    return tuple(relationships.values()), tuple(matrix), tuple(workflows), comparisons
