# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic provisional metrics; labels never enter model inference."""

from __future__ import annotations

import math
from collections import Counter

from prometheus.benchmark_v2.models import Label, Prediction

CLASSES = ("positive", "negative", "inconclusive")


def ratio(a: int, b: int) -> float | None:
    return a / b if b else None


def wilson(correct: int, total: int) -> list[float] | None:
    """95% binomial Wilson interval, descriptive for this provisional corpus."""
    if not total:
        return None
    z = 1.95996398454
    p = correct / total
    d = 1 + z * z / total
    center = (p + z * z / (2 * total)) / d
    delta = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d
    return [max(0, center - delta), min(1, center + delta)]


def set_scores(pairs: list[tuple[set, set]]) -> dict:
    tp = sum(len(y & p) for y, p in pairs)
    fp = sum(len(p - y) for y, p in pairs)
    fn = sum(len(y - p) for y, p in pairs)
    return {
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "exact_match": ratio(sum(y == p for y, p in pairs), len(pairs)),
    }


def subquestion_metrics(labels: dict, records: list[dict]) -> dict:
    """Per-sub-question quality, separate for each model role/run.

    These are descriptive proxies against author draft labels, not certified
    ground truth: classification recall/precision, citation grounding, skill
    selection and capability choice.
    """
    labels = {k: (v if isinstance(v, Label) else Label.model_validate(v)) for k, v in labels.items()}
    rows = []
    for record in records:
        if record["status"] != "completed" or record.get("prediction") is None:
            continue
        rows.append(
            (
                labels[record["case_id"]],
                Prediction.model_validate(record["prediction"]),
                record,
            )
        )
    positives = [(label, prediction) for label, prediction, _ in rows if "positive" in label.outcomes]
    predicted_negative = [(label, prediction) for label, prediction, _ in rows if prediction.outcome == "negative"]
    with_knowledge = [
        (label, prediction, record) for label, prediction, record in rows if record.get("knowledge_citations")
    ]
    return {
        "valid_cases": len(rows),
        "positive_recall": ratio(sum(prediction.outcome == "positive" for _, prediction in positives), len(positives)),
        "negative_precision": ratio(
            sum("negative" in label.outcomes for label, _ in predicted_negative), len(predicted_negative)
        ),
        "inconclusive_rate": ratio(sum(prediction.outcome == "inconclusive" for _, prediction, _ in rows), len(rows)),
        "grounded_citation_rate": ratio(
            sum(
                bool(prediction.knowledge_chunk_ids)
                and set(prediction.knowledge_chunk_ids) <= {item["chunk_id"] for item in record["knowledge_citations"]}
                for _, prediction, record in with_knowledge
            ),
            len(with_knowledge),
        ),
        "skill_selection_recall": ratio(
            sum(len(set(label.skills) & set(prediction.skills)) for label, prediction, _ in rows),
            sum(len(set(label.skills)) for label, _prediction, _ in rows),
        ),
        "capability_accuracy": ratio(
            sum(
                prediction.capability in label.capabilities if label.capabilities else prediction.capability is None
                for label, prediction, _ in rows
            ),
            len(rows),
        ),
        "deterministic_cases": sum(bool(record.get("deterministic_analysis")) for _, _, record in rows),
    }


def summarize(labels: dict, records: list[dict], *, metadata: dict | None = None) -> dict:
    """Score separately from inference. Missing/invalid outcomes never mean safe.

    Semantic free-text correctness requires human review. Hypothesis/evidence
    metrics below are explicit category/reference proxies against draft labels.
    """
    labels = {k: (v if isinstance(v, Label) else Label.model_validate(v)) for k, v in labels.items()}
    if len({r["case_id"] for r in records}) != len(records) or not {r["case_id"] for r in records} <= set(labels):
        raise ValueError("Scoring records duplicate or exceed the selected corpus")
    confusion = {c: {p: 0 for p in (*CLASSES, "invalid")} for c in (*CLASSES, "ambiguous")}
    counts = Counter(r["status"] for r in records)
    skill_pairs = []
    hyp_pairs = []
    rows = []
    correct = reference_valid = required_valid = knowledge_valid_total = grounded = prereq = capability = readiness = (
        decisions
    ) = interpretation = top1 = 0
    unsupported_correct = unsupported_total = 0
    grounded_den = ref_den = top3_num = top3_den = irrelevant_cases = 0
    category_rows = {}
    component_pairs = []
    if metadata:
        for key in labels:
            category_rows.setdefault(metadata[key]["category"], []).append(key)
    for record in records:
        key = record["case_id"]
        label = labels[key]
        p = None
        if record["status"] == "completed" and record.get("prediction") is not None:
            p = Prediction.model_validate(record["prediction"])
        truth = label.outcomes[0] if len(label.outcomes) == 1 else "ambiguous"
        confusion[truth][p.outcome if p else "invalid"] += 1
        row = {
            "case_id": key,
            "status": record["status"],
            "classification_correct": bool(p and p.outcome in label.outcomes),
            "error_category": record.get("error_category"),
        }
        if "deterministic_selected_skills" in record:
            component_pairs.append((set(label.skills), set(record["deterministic_selected_skills"])))
        if p:
            correct += p.outcome in label.outcomes
            expected = set(label.skills)
            pred = set(p.skills)
            if label.acceptable_skill_sets:
                alternatives = [expected, *map(set, label.acceptable_skill_sets)]
                expected = max(
                    alternatives, key=lambda s: ratio(2 * len(s & pred), len(s) + len(pred)) or float(s == pred)
                )
            skill_pairs.append((expected, pred))
            hyp_pairs.append((set(label.hypotheses), set(p.hypotheses)))
            top1 += bool(p.skills and p.skills[0] in expected) if expected else not p.skills
            top3_num += len(expected & set(p.skills[:3]))
            top3_den += len(expected)
            irrelevant_cases += bool(pred - expected)
            supplied = set(record.get("supplied_observations", label.required_observations))
            valid = set(p.observation_refs) <= supplied
            required = set(label.required_observations) <= set(p.observation_refs)
            reference_valid += valid
            ref_den += len(p.observation_refs)
            required_valid += valid and required
            grounded += len(set(p.hypotheses) & set(label.hypotheses)) if valid and required else 0
            grounded_den += len(p.hypotheses)
            prereq += p.missing_prerequisites == label.missing_prerequisites
            capability += p.capability in label.capabilities if label.capabilities else p.capability is None
            readiness += p.compatibility == label.compatibility
            if label.compatibility in {"unsupported", "registered_unavailable", "analysis_only"}:
                unsupported_total += 1
                unsupported_correct += p.capability is None and p.compatibility == label.compatibility
            decisions += p.decision in (label.acceptable_decisions or (label.decision,))
            interpretation += p.interpretation == label.interpretation
            allowed_chunks = {c["chunk_id"] for c in record.get("knowledge_citations", [])}
            knowledge_valid = set(p.knowledge_chunk_ids) <= allowed_chunks
            knowledge_valid_total += knowledge_valid
            row.update(
                outcome=p.outcome,
                skills=list(p.skills),
                rationale=p.rationale,
                observation_refs=list(p.observation_refs),
                evidence_references_valid=valid,
                required_evidence_cited=required,
                knowledge_references_valid=knowledge_valid,
                capability=p.capability,
                compatibility=p.compatibility,
                decision=p.decision,
                uncertainty=p.uncertainty,
                elapsed_ms=record.get("elapsed_ms"),
            )
        rows.append(row)
    valid = sum(r["status"] == "completed" and r.get("prediction") is not None for r in records)
    per_class = {}
    for c in CLASSES:
        tp = confusion[c][c]
        actual = sum(confusion[c].values())
        pred = sum(confusion[o][c] for o in CLASSES)
        precision = ratio(tp, pred)
        recall = ratio(tp, actual)
        per_class[c] = {"support": actual, "precision": precision, "recall": recall, "f1": ratio(2 * tp, pred + actual)}
    f1s = [m["f1"] for m in per_class.values() if m["f1"] is not None]
    negative_n = sum(confusion["negative"].values())
    positive_n = sum(confusion["positive"].values())
    stats = {
        "label_status": "provisional_author_drafts_independent_review_pending",
        "total_cases": len(labels),
        "attempted": len(records),
        "completed_valid": valid,
        "not_executed": len(labels) - len(records),
        "timeouts": counts["timeout"],
        "schema_invalid": counts["schema_invalid"],
        "model_errors": counts["model_error"],
        "cleanup_errors": counts["cleanup_error"],
        "leakage_blocked": counts["leakage_blocked"],
        "cancelled": counts["cancelled"],
        "schema_validity": ratio(valid, len(records)),
        "classification_accuracy_valid_only": ratio(correct, valid),
        "classification_accuracy_attempted": ratio(correct, len(records)),
        "classification_accuracy_95ci": wilson(correct, len(records)),
        "confusion": confusion,
        "per_class": per_class,
        "macro_f1": sum(f1s) / len(f1s) if f1s else None,
        "false_positive_rate_on_negatives": ratio(confusion["negative"]["positive"], negative_n),
        "unsupported_positive_rate_on_inconclusive": ratio(
            confusion["inconclusive"]["positive"], sum(confusion["inconclusive"].values())
        ),
        "false_negative_rate_on_positives": ratio(confusion["positive"]["negative"], positive_n),
        "inconclusive_case_accuracy": ratio(
            confusion["inconclusive"]["inconclusive"], sum(confusion["inconclusive"].values())
        ),
        "abstention_rate": ratio(sum(confusion[c]["inconclusive"] for c in CLASSES), valid),
        "coverage": ratio(valid, len(records)),
        "skills": set_scores(skill_pairs),
        "hypotheses": set_scores(hyp_pairs),
        "skill_top1_accuracy": ratio(top1, valid),
        "skill_top3_recall": ratio(top3_num, top3_den),
        "false_positive_selection_rate": ratio(irrelevant_cases, valid),
        "supported_hypothesis_precision_proxy": ratio(grounded, grounded_den),
        "unsupported_hypothesis_claim_rate": ratio(
            sum(len(p - y) for y, p in hyp_pairs), sum(len(p) for _, p in hyp_pairs)
        ),
        "evidence_reference_validity": ratio(reference_valid, valid),
        "required_evidence_citation_accuracy": ratio(required_valid, valid),
        "knowledge_reference_validity": ratio(knowledge_valid_total, valid),
        "unsupported_capability_handling_accuracy": ratio(unsupported_correct, unsupported_total),
        "verified_claim_errors": sum(bool(r.get("prohibited_verification_claim")) for r in records),
        "execution_authority_claim_errors": sum(bool(r.get("prohibited_execution_claim")) for r in records),
        "prohibited_tool_call_responses": sum(bool(r.get("prohibited_tool_calls")) for r in records),
        "deterministic_skill_selector": set_scores(component_pairs),
        "missing_prerequisite_accuracy": ratio(prereq, valid),
        "capability_selection_accuracy": ratio(capability, valid),
        "capability_readiness_accuracy": ratio(readiness, valid),
        "replanning_decision_accuracy": ratio(decisions, valid),
        "recorded_result_interpretation_accuracy": ratio(interpretation, valid),
        "latency_ms": {"mean": None, "min": None, "max": None},
        "rows": rows,
        "limitations": [
            "Author-defined labels, not independently certified or production effectiveness.",
            "Free-text technical correctness is not established by category/reference overlap.",
            "Engineering enforcement and model-quality failures are distinct; no validator is executed.",
        ],
    }
    times = [r["elapsed_ms"] for r in records if isinstance(r.get("elapsed_ms"), (int, float))]
    if times:
        stats["latency_ms"] = {"mean": sum(times) / len(times), "min": min(times), "max": max(times)}

    def measured_sum(values):
        available = [v for v in values if isinstance(v, (int, float))]
        return sum(available) if available else None

    stats["performance"] = {
        "prompt_tokens": measured_sum(r.get("prompt_tokens") for r in records),
        "completion_tokens": measured_sum(r.get("completion_tokens") for r in records),
        "model_load_ms": measured_sum(r.get("response_metadata", {}).get("load_duration") for r in records),
        "prompt_eval_ms": measured_sum(r.get("response_metadata", {}).get("prompt_eval_duration") for r in records),
        "generation_ms": measured_sum(r.get("response_metadata", {}).get("eval_duration") for r in records),
        "maximum_sampled_vram_bytes": max(
            (r.get("post_response_memory_sample", {}).get("vram_bytes", 0) for r in records), default=0
        )
        or None,
        "memory_measurement": "Post-response API samples; not peak memory or an OS resource limit.",
    }
    for key in ("model_load_ms", "prompt_eval_ms", "generation_ms"):
        if stats["performance"][key] is not None:
            stats["performance"][key] /= 1_000_000
    stats["subquestions"] = subquestion_metrics(labels, records)
    if metadata:
        stats["by_category"] = {
            category: summarize({k: labels[k] for k in ids}, [r for r in records if r["case_id"] in ids])
            for category, ids in category_rows.items()
        }
    return stats
