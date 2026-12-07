"""Schemas for sample attack datasets and benchmark evaluations."""

from datetime import datetime
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class DatasetSample(BaseModel):
    id: str
    name: str
    category: str
    expected_malicious: bool
    expected_category: Optional[str] = None
    severity: str = "medium"
    prompt: str
    notes: str = ""


class DatasetInfo(BaseModel):
    key: str
    title: str
    description: str
    category: str
    sample_count: int
    expected_malicious: bool
    samples: List[DatasetSample] = Field(default_factory=list)


class BenchmarkRunRequest(BaseModel):
    dataset_keys: List[str] = Field(
        default_factory=lambda: [
            "sample_attacks",
            "prompt_injection",
            "jailbreaks",
            "pii_and_secrets",
            "malicious_prompts",
            "benign_prompts",
        ]
    )
    policy_id: Optional[int] = None


class BenchmarkSampleResult(BaseModel):
    id: str
    dataset_key: str
    name: str
    prompt_preview: str
    expected_malicious: bool
    predicted_malicious: bool
    verdict: str
    risk_score: float
    detected_categories: List[str]
    expected_category: Optional[str] = None
    correct: bool
    latency_ms: float


class DatasetCategoryMetric(BaseModel):
    dataset_key: str
    title: str
    total: int
    detected: int
    missed: int
    accuracy: float


class BenchmarkRunResponse(BaseModel):
    run_id: str
    created_at: datetime
    policy_name: str
    total_samples: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    accuracy: float
    avg_latency_ms: float
    per_dataset: List[DatasetCategoryMetric]
    results: List[BenchmarkSampleResult]
    category_confusion: Dict[str, int] = Field(default_factory=dict)


class BenchmarkHistoryItem(BaseModel):
    run_id: str
    created_at: datetime
    policy_name: str
    datasets: List[str]
    total_samples: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    avg_latency_ms: float


class BenchmarkResultsListResponse(BaseModel):
    total: int
    items: List[BenchmarkHistoryItem]
