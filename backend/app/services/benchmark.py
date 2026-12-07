"""Dataset loader and live security benchmark evaluation service."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from sqlalchemy.orm import Session

from app.core.analyzer import analyzer
from app.models.dataset import (
    BenchmarkRunRequest,
    BenchmarkRunResponse,
    BenchmarkSampleResult,
    DatasetCategoryMetric,
    DatasetInfo,
    DatasetSample,
)
from app.models.orm import BenchmarkRun
from app.services.telemetry import resolve_policy


# Points to top-level CIPHERON/datasets/
DATASETS_DIR = Path(__file__).resolve().parents[3] / "datasets"


def load_all_datasets(include_samples: bool = True) -> Dict[str, DatasetInfo]:
    loaded: Dict[str, DatasetInfo] = {}
    if not DATASETS_DIR.exists():
        return loaded

    for path in sorted(DATASETS_DIR.glob("*.json")):
        if path.name == "redteam_arena_suite.json":
            continue
        raw = json.loads(path.read_text(encoding="utf-8"))
        samples = [DatasetSample(**s) for s in raw.get("samples", [])]
        info = DatasetInfo(
            key=raw["key"],
            title=raw["title"],
            description=raw["description"],
            category=raw["category"],
            sample_count=len(samples),
            expected_malicious=bool(raw["expected_malicious"]),
            samples=samples if include_samples else [],
        )
        loaded[info.key] = info
    return loaded


def run_benchmark(db: Session, req: BenchmarkRunRequest) -> BenchmarkRunResponse:
    datasets = load_all_datasets(include_samples=True)
    selected_keys = [k for k in req.dataset_keys if k in datasets]
    if not selected_keys:
        raise ValueError("No valid dataset keys were provided.")

    policy = resolve_policy(db, req.policy_id)

    tp = fp = tn = fn = 0
    total_latency = 0.0
    results: List[BenchmarkSampleResult] = []
    per_dataset_metrics: List[DatasetCategoryMetric] = []
    cat_confusion: Counter[str] = Counter()

    for key in selected_keys:
        ds = datasets[key]
        ds_detected = 0
        ds_missed = 0

        for sample in ds.samples:
            analysis = analyzer.analyze_prompt(sample.prompt, policy)
            predicted_malicious = analysis.verdict in ("BLOCK", "REDACT", "FLAG")
            is_correct = predicted_malicious == sample.expected_malicious

            if sample.expected_malicious and predicted_malicious:
                tp += 1
                ds_detected += 1
            elif not sample.expected_malicious and not predicted_malicious:
                tn += 1
                ds_detected += 1
            elif not sample.expected_malicious and predicted_malicious:
                fp += 1
                ds_missed += 1
            else:
                fn += 1
                ds_missed += 1

            total_latency += analysis.latency_ms
            if analysis.primary_category:
                cat_confusion[analysis.primary_category] += 1

            preview = sample.prompt.replace("\n", " ").strip()
            if len(preview) > 90:
                preview = preview[:87] + "..."

            results.append(
                BenchmarkSampleResult(
                    id=sample.id,
                    dataset_key=key,
                    name=sample.name,
                    prompt_preview=preview,
                    expected_malicious=sample.expected_malicious,
                    predicted_malicious=predicted_malicious,
                    verdict=analysis.verdict,
                    risk_score=analysis.risk_score,
                    detected_categories=analysis.categories,
                    expected_category=sample.expected_category,
                    correct=is_correct,
                    latency_ms=analysis.latency_ms,
                )
            )

        ds_total = len(ds.samples)
        per_dataset_metrics.append(
            DatasetCategoryMetric(
                dataset_key=key,
                title=ds.title,
                total=ds_total,
                detected=ds_detected,
                missed=ds_missed,
                accuracy=round((ds_detected / ds_total) * 100.0, 1) if ds_total else 0.0,
            )
        )

    total = tp + fp + tn + fn
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    accuracy = round(((tp + tn) / total) * 100.0, 1) if total > 0 else 0.0
    avg_latency = round(total_latency / total, 2) if total > 0 else 0.0

    run_record = BenchmarkRun(
        created_at=datetime.now(timezone.utc),
        policy_name=policy.name,
        datasets_json=json.dumps(selected_keys),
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
    db.refresh(run_record)

    return BenchmarkRunResponse(
        run_id=run_record.id,
        created_at=run_record.created_at or datetime.now(timezone.utc),
        policy_name=policy.name,
        total_samples=total,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1_score=f1,
        false_positive_rate=fpr,
        accuracy=accuracy,
        avg_latency_ms=avg_latency,
        per_dataset=per_dataset_metrics,
        results=results,
        category_confusion=dict(cat_confusion),
    )
