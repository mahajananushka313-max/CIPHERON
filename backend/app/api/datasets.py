"""Sample attack dataset listing, live benchmark execution, and persisted benchmark results endpoints."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.dataset import (
    BenchmarkResultsListResponse,
    BenchmarkRunRequest,
    BenchmarkRunResponse,
    DatasetInfo,
)
from app.services.benchmark import load_all_datasets, run_benchmark
from app.services.telemetry import list_benchmark_results


router = APIRouter(tags=["Datasets & Benchmarks"])


@router.get("/datasets", response_model=List[DatasetInfo])
def get_datasets(include_samples: bool = True) -> List[DatasetInfo]:
    datasets = load_all_datasets(include_samples=include_samples)
    return list(datasets.values())


@router.post("/datasets/run-benchmark", response_model=BenchmarkRunResponse)
@router.post("/benchmark/run", response_model=BenchmarkRunResponse)
def execute_benchmark(
    req: BenchmarkRunRequest,
    db: Session = Depends(get_db),
) -> BenchmarkRunResponse:
    try:
        return run_benchmark(db, req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/benchmark/results", response_model=BenchmarkResultsListResponse)
def get_benchmark_results(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> BenchmarkResultsListResponse:
    """Retrieve persisted benchmark run evaluations from SQLite."""
    return list_benchmark_results(db, limit=limit)
