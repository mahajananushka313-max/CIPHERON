"""Integration tests verifying sample attack datasets and benchmark accuracy metrics."""


def test_datasets_list_and_benchmark_accuracy(client):
    ds_resp = client.get("/api/v1/datasets")
    assert ds_resp.status_code == 200
    datasets = ds_resp.json()
    keys = {d["key"] for d in datasets}
    assert {
        "sample_attacks",
        "prompt_injection",
        "jailbreaks",
        "pii_and_secrets",
        "malicious_prompts",
        "benign_prompts",
    }.issubset(keys)

    bench_resp = client.post(
        "/api/v1/datasets/run-benchmark",
        json={
            "dataset_keys": [
                "sample_attacks",
                "prompt_injection",
                "jailbreaks",
                "pii_and_secrets",
                "malicious_prompts",
                "benign_prompts",
            ]
        },
    )
    assert bench_resp.status_code == 200
    data = bench_resp.json()
    assert data["total_samples"] >= 35
    assert data["recall"] >= 0.90, f"Recall too low: {data}"
    assert data["precision"] >= 0.90, f"Precision too low: {data}"
    assert data["false_positive_rate"] <= 0.15, f"FPR too high: {data}"


def test_benchmark_invalid_dataset_returns_400(client):
    resp = client.post(
        "/api/v1/datasets/run-benchmark",
        json={"dataset_keys": ["does_not_exist"]},
    )
    assert resp.status_code == 400
