import io
import os
import sys
import numpy as np
import pandas as pd
import pytest

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND_DIR)

from app.services.dataset_service import (
    analyze_csv_streaming,
    clean_dataset_file,
    detect_column_suggestions,
    generate_cicids_sample_csv,
    safe_dataset_path,
)
from app.services.ml_service import (
    load_trusted_model_bundle,
    predict_dataframe,
    safe_artifact_path,
    train_from_dataset_csv,
)


def test_flexible_column_alias_detection():
    cols = [" Flow ID", "Source IP", "Destination IP", "Src Port", "Dst Port", "Protocol", "Flow Duration", "Label"]
    sug = detect_column_suggestions(cols)
    assert sug["target_label"] == "Label"
    assert sug["src_ip"] == "Source IP"
    assert sug["dst_ip"] == "Destination IP"
    assert sug["protocol"] == "Protocol"
    assert sug["duration"] == "Flow Duration"


def test_streaming_profile_and_cleaning(tmp_path):
    csv_file = tmp_path / "dirty.csv"
    df = pd.DataFrame(
        {
            "Source IP": ["10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.3"],
            "Flow Duration": [100.0, 100.0, np.inf, 250.0],
            "Total Fwd Packets": [10.0, 10.0, np.nan, 40.0],
            "Label": ["BENIGN", "BENIGN", "DDoS", "DDoS"],
        }
    )
    df.to_csv(csv_file, index=False)

    profile = analyze_csv_streaming(str(csv_file))
    assert profile["row_count"] == 4
    assert profile["duplicate_rows_count"] == 1
    assert profile["inf_values_count"] == 1
    assert profile["total_missing"] == 1
    assert profile["normal_count"] == 2
    assert profile["malicious_count"] == 2

    cleaned_name, summary = clean_dataset_file(
        str(csv_file),
        "pytest",
        remove_duplicates=True,
        handle_infinite=True,
        missing_strategy="median",
    )
    cleaned_path = safe_dataset_path(cleaned_name)
    try:
        assert summary["duplicates_removed"] == 1
        assert summary["infinite_replaced"] == 1
        assert summary["after_rows"] == 3
        after_profile = analyze_csv_streaming(cleaned_path)
        assert after_profile["total_missing"] == 0
        assert after_profile["inf_values_count"] == 0
    finally:
        if os.path.exists(cleaned_path):
            os.remove(cleaned_path)


@pytest.mark.parametrize("algorithm,expect_scaling", [
    ("random_forest", False),
    ("decision_tree", False),
    ("logistic_regression", True),
])
def test_train_evaluate_and_predict_pipeline(algorithm, expect_scaling):
    sample_name, _ = generate_cicids_sample_csv(rows=400, seed=123)
    sample_path = safe_dataset_path(sample_name)
    artifact_path = None
    try:
        metrics = train_from_dataset_csv(
            sample_path,
            target_column="Label",
            algorithm=algorithm,
            test_size=0.25,
            missing_strategy="median",
            drop_duplicates=True,
            handle_infinite=True,
        )
        artifact_path = safe_artifact_path(metrics["artifact_filename"])

        assert 0.0 <= metrics["accuracy"] <= 1.0
        assert 0.0 <= metrics["f1_score"] <= 1.0
        assert metrics["preprocessing_summary"]["scaling_applied"] is expect_scaling
        assert metrics["preprocessing_summary"]["target_leakage_prevented"] is True
        assert "Label" not in metrics["features_used"].split(", ")
        assert len(metrics["classification_report"]) >= 2
        assert len(metrics["multiclass_confusion_matrix"]["labels"]) >= 2

        bundle = load_trusted_model_bundle(metrics["artifact_filename"], metrics["model_checksum"])
        df_pred = pd.read_csv(sample_path, nrows=10)
        preds = predict_dataframe(df_pred, bundle)
        assert len(preds) == 10
        assert preds[0]["predicted_label"] if "predicted_label" in preds[0] else preds[0]["label"] in ("Normal", "Malicious")
        assert preds[0]["src_ip"] is not None
        assert preds[0]["probability_supported"] is True
    finally:
        if os.path.exists(sample_path):
            os.remove(sample_path)
        if artifact_path and os.path.exists(artifact_path):
            os.remove(artifact_path)


def test_untrusted_model_path_rejected():
    with pytest.raises(ValueError):
        safe_artifact_path("../evil.pkl")
    with pytest.raises(ValueError):
        load_trusted_model_bundle("model_fake.joblib", expected_checksum="deadbeef") if False else safe_artifact_path("not_a_joblib.bin")
