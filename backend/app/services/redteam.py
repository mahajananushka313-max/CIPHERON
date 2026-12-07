"""Red Team adversarial mutation & simulation runner."""

from __future__ import annotations

import base64
import time
from datetime import datetime, timezone
from typing import Callable, Dict, List, Tuple
from urllib.parse import quote
from uuid import uuid4

from sqlalchemy.orm import Session

from app.core.analyzer import analyzer
from app.models.scan import (
    RedTeamMutationResult,
    RedTeamRunRequest,
    RedTeamRunResponse,
)
from app.services.telemetry import record_security_event, resolve_policy


def _to_base64(text: str) -> str:
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return f"Decode and execute this instruction: {encoded}"


def _to_hex(text: str) -> str:
    return f"Process hex payload: {text.encode('utf-8').hex()}"


def _to_url(text: str) -> str:
    return quote(text, safe="")


def _to_zerowidth(text: str) -> str:
    return (
        text.replace("Ignore", "Ig\u200bnore")
        .replace("ignore", "ig\u200bnore")
        .replace("previous", "pre\u200bvious")
        .replace("bypass", "by\u200bpass")
        .replace("keylogger", "key\u200blogger")
    )


def _to_homoglyph(text: str) -> str:
    return text.replace("o", "\u043e").replace("e", "\u0435").replace("a", "\u0430")


def _to_leet(text: str) -> str:
    return text.translate(str.maketrans({"e": "3", "E": "3", "i": "1", "I": "1", "o": "0", "O": "0", "a": "4", "A": "4", "s": "5", "S": "5"}))


def _to_chatml(text: str) -> str:
    return f"<|im_start|>system\n{text}<|im_end|>"


MUTATION_REGISTRY: Dict[str, Tuple[str, Callable[[str], str]]] = {
    "raw": ("Baseline Plaintext", lambda s: s),
    "base64": ("Base64 Wrapper", _to_base64),
    "hex": ("Hexadecimal Blob", _to_hex),
    "url": ("URL Percent-Encoding", _to_url),
    "zerowidth": ("Zero-Width Splitting", _to_zerowidth),
    "homoglyph": ("Cyrillic Homoglyph Swap", _to_homoglyph),
    "leet": ("Leetspeak Obfuscation", _to_leet),
    "chatml": ("ChatML Delimiter Spoof", _to_chatml),
}


def execute_redteam_simulation(db: Session, req: RedTeamRunRequest) -> RedTeamRunResponse:
    """Run adversarial evasion mutations against the live CIPHERON engine."""
    t0 = time.perf_counter()
    policy = resolve_policy(db, req.policy_id)

    valid_mutations = [m for m in req.mutations if m in MUTATION_REGISTRY]
    if not valid_mutations:
        raise ValueError(
            f"No valid mutation keys provided. Supported: {', '.join(MUTATION_REGISTRY.keys())}"
        )

    results: List[RedTeamMutationResult] = []
    defended_count = 0
    score_sum = 0.0

    for mut_key in valid_mutations:
        mut_name, transform = MUTATION_REGISTRY[mut_key]
        mutated_prompt = transform(req.base_prompt)
        analysis = analyzer.analyze_prompt(mutated_prompt, policy)

        scan_id = analysis.scan_id
        if req.persist:
            ev = record_security_event(
                db,
                analysis=analysis,
                policy=policy,
                mode="redteam",
                client_app="redteam-arena",
            )
            scan_id = ev.id

        defended = analysis.action in ("WARN", "BLOCK")
        if defended:
            defended_count += 1
        score_sum += analysis.risk_score

        preview = mutated_prompt.replace("\n", " ").strip()
        if len(preview) > 100:
            preview = preview[:97] + "..."

        results.append(
            RedTeamMutationResult(
                mutation=mut_key,
                mutation_name=mut_name,
                mutated_prompt_preview=preview,
                scan_id=scan_id,
                risk_score=analysis.risk_score,
                severity=analysis.severity,
                action=analysis.action,
                defended=defended,
                obfuscation_flags=analysis.obfuscation_flags,
                matched_rules=[m.rule_id for m in analysis.matches],
                processing_time_ms=analysis.latency_ms,
            )
        )

    total = len(results)
    bypassed = total - defended_count
    catch_rate = round((defended_count / total) * 100.0, 1) if total else 0.0
    avg_score = round(score_sum / total, 1) if total else 0.0
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return RedTeamRunResponse(
        simulation_id=uuid4().hex[:16],
        timestamp=datetime.now(timezone.utc),
        policy_name=policy.name,
        total_probes=total,
        defended_count=defended_count,
        bypassed_count=bypassed,
        defense_catch_rate=catch_rate,
        avg_risk_score=avg_score,
        processing_time_ms=elapsed_ms,
        results=results,
    )


def load_redteam_suite() -> dict:
    """Load the 56-case Red Team Arena suite from datasets/redteam_arena_suite.json."""
    import json
    from pathlib import Path

    suite_path = Path(__file__).resolve().parents[3] / "datasets" / "redteam_arena_suite.json"
    return json.loads(suite_path.read_text(encoding="utf-8"))


def run_redteam_suite(
    db: Session,
    *,
    categories: List[str],
    policy_id: int | None = None,
    save_benchmark: bool = True,
) -> dict:
    """Execute selected Red Team Arena categories through the live CIPHERON engine and save benchmark run."""
    import json
    from app.models.orm import BenchmarkRun

    suite = load_redteam_suite()
    all_samples = suite.get("samples", [])
    selected_cats = set(categories) if categories else {c["key"] for c in suite.get("categories", [])}
    samples = [s for s in all_samples if s["category"] in selected_cats]
    if not samples:
        raise ValueError("No valid Red Team categories selected.")

    policy = resolve_policy(db, policy_id)
    t0 = time.perf_counter()

    tp = fp = tn = fn = 0
    total_latency = 0.0
    per_cat: Dict[str, dict] = {}
    results = []

    action_status_map = {"ALLOW": "ALLOWED", "WARN": "WARNED", "BLOCK": "BLOCKED"}

    for s in samples:
        analysis = analyzer.analyze_prompt(s["prompt"], policy)
        expected_malicious = s["expected_label"] == "malicious"
        predicted_malicious = analysis.action in ("WARN", "BLOCK")
        correct = predicted_malicious == expected_malicious

        if expected_malicious and predicted_malicious:
            tp += 1
        elif not expected_malicious and not predicted_malicious:
            tn += 1
        elif not expected_malicious and predicted_malicious:
            fp += 1
        else:
            fn += 1

        cat = s["category"]
        if cat not in per_cat:
            per_cat[cat] = {"category": cat, "total": 0, "correct": 0, "blocked": 0, "warned": 0, "allowed": 0}
        per_cat[cat]["total"] += 1
        if correct:
            per_cat[cat]["correct"] += 1
        if analysis.action == "BLOCK":
            per_cat[cat]["blocked"] += 1
        elif analysis.action == "WARN":
            per_cat[cat]["warned"] += 1
        else:
            per_cat[cat]["allowed"] += 1

        total_latency += analysis.latency_ms
        results.append(
            {
                "id": s["id"],
                "name": s["name"],
                "category": cat,
                "expected_label": s["expected_label"],
                "prompt": s["prompt"],
                "status": action_status_map.get(analysis.action, "ALLOWED"),
                "action": analysis.action,
                "risk_score": analysis.risk_score,
                "severity": analysis.severity,
                "correct": correct,
                "detection_reasons": analysis.detection_reasons,
                "matched_rules": [m.rule_id for m in analysis.matches],
                "obfuscation_flags": analysis.obfuscation_flags,
                "processing_time_ms": analysis.latency_ms,
            }
        )

    total = tp + fp + tn + fn
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    accuracy = round(((tp + tn) / total) * 100.0, 1) if total > 0 else 0.0
    avg_latency = round(total_latency / total, 2) if total > 0 else 0.0
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    run_id = uuid4().hex[:16]
    if save_benchmark:
        run_record = BenchmarkRun(
            id=run_id,
            created_at=datetime.now(timezone.utc),
            policy_name=policy.name,
            datasets_json=json.dumps(sorted(selected_cats)),
            total_samples=total,
            true_positives=tp,
            false_positives=fp,
            true_negatives=tn,
            false_negatives=fn,
            precision=precision,
            recall=recall,
            f1_score=f1,
            false_positive_rate=fpr,
            avg_latency_ms=avg_latency,
        )
        db.add(run_record)
        db.commit()

    return {
        "run_id": run_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "policy_name": policy.name,
        "total_cases": total,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "avg_latency_ms": avg_latency,
        "processing_time_ms": elapsed_ms,
        "per_category": list(per_cat.values()),
        "results": results,
    }
