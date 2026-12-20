import json
import os
import uuid
from datetime import datetime, timezone
import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from app.config import settings
from app.services.dataset_service import (
    detect_column_suggestions,
    file_sha256,
    is_benign_label,
    is_identifier_column,
    normalize_col_name,
    read_csv_sample,
    suggest_attack_category,
)

PROTOCOL_MAP = {"TCP": 1, "UDP": 2, "ICMP": 3, "HTTP": 4, "DNS": 5, "TLS": 6}
CATEGORIES = [
    "Benign",
    "DDoS Flood",
    "Port Scan",
    "Brute Force",
    "Botnet C2",
    "SQL Injection",
]
FEATURE_COLUMNS = [
    "packet_count",
    "byte_count",
    "duration_sec",
    "avg_packet_size",
    "flow_rate_pps",
    "flag_syn_count",
    "dst_port",
    "protocol_code",
]

DEFAULT_MODEL_FILENAME = "active_model.joblib"
MODEL_PATH = os.path.join(settings.MODEL_DIR, DEFAULT_MODEL_FILENAME)


def safe_artifact_path(artifact_filename: str) -> str:
    """Strictly confine model loading to files generated inside MODEL_DIR."""
    os.makedirs(settings.MODEL_DIR, exist_ok=True)
    clean_name = os.path.basename(artifact_filename)
    if not clean_name.endswith(".joblib"):
        raise ValueError("Untrusted model artifact extension.")
    full = os.path.realpath(os.path.join(settings.MODEL_DIR, clean_name))
    root = os.path.realpath(settings.MODEL_DIR)
    if os.path.commonpath([full, root]) != root:
        raise ValueError("Untrusted model artifact path.")
    return full


def generate_synthetic_sdn_dataset(sample_size: int = 1200, seed: int = 42) -> pd.DataFrame:
    """Create a balanced synthetic SDN flow dataset for demo baseline training."""
    rng = np.random.default_rng(seed)
    n_benign = int(sample_size * 0.56)
    n_attack_total = sample_size - n_benign
    attack_types = CATEGORIES[1:]
    per_attack = max(10, n_attack_total // len(attack_types))

    rows: list[dict] = []
    for _ in range(n_benign):
        proto = rng.choice(["TCP", "HTTPS_TLS", "UDP", "HTTP", "DNS"], p=[0.28, 0.30, 0.14, 0.16, 0.12])
        proto_key = "TLS" if proto == "HTTPS_TLS" else proto
        duration = float(rng.uniform(0.4, 24.0))
        packets = int(rng.integers(6, 180))
        avg_pkt = float(rng.uniform(110, 960))
        bytes_cnt = int(max(packets * 40, packets * avg_pkt))
        dst_port = int(rng.choice([80, 443, 53, 8080, 123, 5432, 3000]))
        syn_cnt = int(rng.integers(0, 3))
        rows.append(
            {
                "packet_count": packets,
                "byte_count": bytes_cnt,
                "duration_sec": round(duration, 3),
                "avg_packet_size": round(bytes_cnt / packets, 2),
                "flow_rate_pps": round(packets / max(duration, 0.05), 2),
                "flag_syn_count": syn_cnt,
                "dst_port": dst_port,
                "protocol_code": PROTOCOL_MAP[proto_key],
                "attack_category": "Benign",
                "is_malicious": 0,
            }
        )

    for attack in attack_types:
        for _ in range(per_attack):
            if attack == "DDoS Flood":
                proto_key = rng.choice(["UDP", "TCP", "ICMP"], p=[0.45, 0.40, 0.15])
                duration = float(rng.uniform(0.2, 5.0))
                packets = int(rng.integers(900, 18000))
                avg_pkt = float(rng.uniform(42, 180))
                bytes_cnt = int(packets * avg_pkt)
                dst_port = int(rng.choice([80, 443, 53, 8080]))
                syn_cnt = int(rng.integers(300, 6000)) if proto_key == "TCP" else int(rng.integers(0, 8))
            elif attack == "Port Scan":
                proto_key = rng.choice(["TCP", "UDP"], p=[0.85, 0.15])
                duration = float(rng.uniform(0.05, 1.8))
                packets = int(rng.integers(20, 420))
                avg_pkt = float(rng.uniform(40, 78))
                bytes_cnt = int(packets * avg_pkt)
                dst_port = int(rng.integers(1000, 65000))
                syn_cnt = int(rng.integers(16, max(17, packets)))
            elif attack == "Brute Force":
                proto_key = "TCP"
                duration = float(rng.uniform(3.0, 22.0))
                packets = int(rng.integers(120, 950))
                avg_pkt = float(rng.uniform(95, 220))
                bytes_cnt = int(packets * avg_pkt)
                dst_port = int(rng.choice([22, 21, 3389, 23]))
                syn_cnt = int(rng.integers(28, 220))
            elif attack == "Botnet C2":
                proto_key = rng.choice(["TCP", "DNS", "HTTP"], p=[0.4, 0.35, 0.25])
                duration = float(rng.uniform(18.0, 140.0))
                packets = int(rng.integers(45, 290))
                avg_pkt = float(rng.uniform(65, 165))
                bytes_cnt = int(packets * avg_pkt)
                dst_port = int(rng.choice([6667, 4444, 8443, 53, 9001]))
                syn_cnt = int(rng.integers(4, 24))
            else:  # SQL Injection
                proto_key = rng.choice(["HTTP", "TCP"], p=[0.75, 0.25])
                duration = float(rng.uniform(0.5, 6.0))
                packets = int(rng.integers(32, 260))
                avg_pkt = float(rng.uniform(520, 1420))
                bytes_cnt = int(packets * avg_pkt)
                dst_port = int(rng.choice([80, 443, 8080, 3306]))
                syn_cnt = int(rng.integers(2, 12))

            rows.append(
                {
                    "packet_count": packets,
                    "byte_count": bytes_cnt,
                    "duration_sec": round(duration, 3),
                    "avg_packet_size": round(bytes_cnt / packets, 2),
                    "flow_rate_pps": round(packets / max(duration, 0.05), 2),
                    "flag_syn_count": syn_cnt,
                    "dst_port": dst_port,
                    "protocol_code": PROTOCOL_MAP[proto_key],
                    "attack_category": attack,
                    "is_malicious": 1,
                }
            )

    return pd.DataFrame(rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)


def _build_estimator(algorithm: str, seed: int = 42):
    if algorithm == "extra_trees":
        return ExtraTreesClassifier(n_estimators=120, random_state=seed, class_weight="balanced")
    if algorithm == "decision_tree":
        return DecisionTreeClassifier(max_depth=14, random_state=seed, class_weight="balanced")
    if algorithm == "logistic_regression":
        return LogisticRegression(max_iter=1200, random_state=seed, class_weight="balanced")
    return RandomForestClassifier(n_estimators=120, random_state=seed, class_weight="balanced")


def build_preprocessing_pipeline(
    numeric_cols: list[str],
    categorical_cols: list[str],
    algorithm: str,
    missing_strategy: str = "median",
    use_scaling: bool | None = None,
) -> tuple[ColumnTransformer, bool]:
    """Construct a Scikit-learn ColumnTransformer with leak-free imputation, encoding & optional scaling."""
    should_scale = (algorithm == "logistic_regression") if use_scaling is None else bool(use_scaling)
    num_imputer_strategy = "median" if missing_strategy == "drop" else missing_strategy
    if num_imputer_strategy not in ("median", "mean", "most_frequent"):
        num_imputer_strategy = "median"

    num_steps = [("imputer", SimpleImputer(strategy=num_imputer_strategy))]
    if should_scale:
        num_steps.append(("scaler", StandardScaler()))

    transformers = []
    if numeric_cols:
        transformers.append(("num", Pipeline(num_steps), numeric_cols))
    if categorical_cols:
        cat_pipe = Pipeline(
            [
                ("imputer", SimpleImputer(strategy="most_frequent")),
                ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
            ]
        )
        transformers.append(("cat", cat_pipe, categorical_cols))

    if not transformers:
        raise ValueError("No valid numeric or categorical feature columns available for training.")

    return ColumnTransformer(transformers=transformers, remainder="drop"), should_scale


def _extract_feature_names(preprocessor: ColumnTransformer) -> list[str]:
    try:
        names = list(preprocessor.get_feature_names_out())
        return [n.replace("num__", "").replace("cat__", "") for n in names]
    except Exception:
        return []


def _extract_pipeline_feature_importance(pipeline: Pipeline, feature_names: list[str]) -> list[dict]:
    clf = pipeline.named_steps.get("classifier")
    if clf is None:
        return []

    if hasattr(clf, "feature_importances_"):
        importances = np.asarray(clf.feature_importances_, dtype=float)
    elif hasattr(clf, "coef_"):
        coef = np.asarray(clf.coef_, dtype=float)
        importances = np.mean(np.abs(coef), axis=0) if coef.ndim > 1 else np.abs(coef)
    else:
        return []

    if len(feature_names) != len(importances):
        feature_names = [f"feature_{i}" for i in range(len(importances))]

    total = float(np.sum(importances)) or 1.0
    items = [
        {"feature": name, "importance": round(float(val) / total, 4)}
        for name, val in zip(feature_names, importances)
    ]
    return sorted(items, key=lambda x: x["importance"], reverse=True)[:15]


def _fit_and_evaluate_pipeline(
    df: pd.DataFrame,
    *,
    target_column: str,
    selected_features: list[str],
    algorithm: str,
    test_size: float = 0.25,
    missing_strategy: str = "median",
    drop_duplicates: bool = True,
    handle_infinite: bool = True,
    use_scaling: bool | None = None,
    label_mapping: dict[str, str] | None = None,
    binary_only: bool = False,
    data_source: str = "synthetic_sample",
) -> dict:
    """Core leak-free training + evaluation routine shared by sample & uploaded datasets."""
    work = df.copy()
    work.columns = [normalize_col_name(c) for c in work.columns]
    target_column = normalize_col_name(target_column)
    if target_column not in work.columns:
        raise ValueError(f"Target column '{target_column}' was not found in dataset.")

    # Drop rows missing the target label
    work = work.dropna(subset=[target_column])
    before_rows = len(work)

    if drop_duplicates:
        work = work.drop_duplicates()
    duplicates_removed = before_rows - len(work)

    # Guarantee target leakage prevention: never include target column in features
    clean_features = [
        normalize_col_name(c)
        for c in selected_features
        if normalize_col_name(c) in work.columns and normalize_col_name(c) != target_column
    ]
    if not clean_features:
        raise ValueError("Select at least one valid feature column (excluding the target label).")

    X = work[clean_features].copy()

    # Coerce numeric-looking object columns safely where appropriate
    for col in list(X.columns):
        if X[col].dtype == object:
            converted = pd.to_numeric(X[col], errors="coerce")
            if converted.notna().mean() >= 0.85:
                X[col] = converted

    num_cols = X.select_dtypes(include=[np.number]).columns.tolist()
    cat_cols = [c for c in X.columns if c not in num_cols]

    # Guard high-cardinality string columns from exploding OneHotEncoder
    dropped_high_card = []
    for col in list(cat_cols):
        if X[col].nunique(dropna=True) > 40:
            dropped_high_card.append(col)
            cat_cols.remove(col)
            X = X.drop(columns=[col])

    inf_replaced = 0
    if handle_infinite and num_cols:
        inf_arr = np.isinf(X[num_cols].to_numpy(dtype=float, na_value=np.nan))
        inf_replaced = int(inf_arr.sum())
        X[num_cols] = X[num_cols].replace([np.inf, -np.inf], np.nan)

    # Map labels
    raw_targets = work[target_column].astype(str).str.strip()
    if label_mapping:
        mapped_targets = raw_targets.map(lambda v: label_mapping.get(v, suggest_attack_category(v)))
    else:
        mapped_targets = raw_targets.map(suggest_attack_category)

    if binary_only:
        mapped_targets = mapped_targets.map(lambda v: "Benign" if is_benign_label(v) else "Malicious")

    # Drop ultra-rare classes with < 2 samples so stratified train/test split succeeds cleanly
    vc = mapped_targets.value_counts()
    valid_classes = vc[vc >= 2].index
    keep_mask = mapped_targets.isin(valid_classes)
    if missing_strategy == "drop":
        keep_mask &= ~X.isna().any(axis=1)

    X = X.loc[keep_mask].reset_index(drop=True)
    y_text = mapped_targets.loc[keep_mask].reset_index(drop=True)

    if len(y_text) < 40 or y_text.nunique() < 2:
        raise ValueError(
            "Dataset needs at least 40 valid rows and 2 distinct target classes (each with ≥2 samples) after preprocessing."
        )

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_text)
    class_labels = [str(c) for c in label_encoder.classes_]

    seed = 42
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=seed, stratify=y
    )

    preprocessor, used_scaling = build_preprocessing_pipeline(
        num_cols, cat_cols, algorithm, missing_strategy=missing_strategy, use_scaling=use_scaling
    )
    estimator = _build_estimator(algorithm, seed=seed)
    pipeline = Pipeline(
        [
            ("preprocessor", preprocessor),
            ("classifier", estimator),
        ]
    )

    # Fit strictly on X_train / y_train (NO data leakage!)
    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)

    y_test_labels = label_encoder.inverse_transform(y_test)
    y_pred_labels = label_encoder.inverse_transform(y_pred)

    acc = float(accuracy_score(y_test_labels, y_pred_labels))

    # Binary metrics (Benign vs Malicious)
    y_test_bin = np.array([0 if is_benign_label(c) else 1 for c in y_test_labels])
    y_pred_bin = np.array([0 if is_benign_label(c) else 1 for c in y_pred_labels])
    if len(np.unique(y_test_bin)) == 2:
        prec = float(precision_score(y_test_bin, y_pred_bin, zero_division=0))
        rec = float(recall_score(y_test_bin, y_pred_bin, zero_division=0))
        f1 = float(f1_score(y_test_bin, y_pred_bin, zero_division=0))
        bin_cm = confusion_matrix(y_test_bin, y_pred_bin, labels=[0, 1])
        tn, fp, fn, tp = [int(v) for v in bin_cm.ravel()]
        fpr = float(fp / max(fp + tn, 1))
    else:
        prec = float(precision_score(y_test_labels, y_pred_labels, average="weighted", zero_division=0))
        rec = float(recall_score(y_test_labels, y_pred_labels, average="weighted", zero_division=0))
        f1 = float(f1_score(y_test_labels, y_pred_labels, average="weighted", zero_division=0))
        tn = fp = fn = tp = 0
        fpr = 0.0

    multi_cm = confusion_matrix(y_test_labels, y_pred_labels, labels=class_labels).tolist()
    report_dict = classification_report(
        y_test_labels, y_pred_labels, labels=class_labels, output_dict=True, zero_division=0
    )
    per_class_report = []
    for cls in class_labels:
        entry = report_dict.get(cls, {})
        per_class_report.append(
            {
                "class_name": cls,
                "precision": round(float(entry.get("precision", 0.0)), 4),
                "recall": round(float(entry.get("recall", 0.0)), 4),
                "f1_score": round(float(entry.get("f1-score", 0.0)), 4),
                "support": int(entry.get("support", 0)),
            }
        )

    transformed_names = _extract_feature_names(pipeline.named_steps["preprocessor"])
    feature_importance = _extract_pipeline_feature_importance(pipeline, transformed_names)

    # Save entire preprocessing + model Pipeline atomically with checksum
    os.makedirs(settings.MODEL_DIR, exist_ok=True)
    artifact_filename = f"model_{algorithm}_{uuid.uuid4().hex[:10]}.joblib"
    artifact_path = safe_artifact_path(artifact_filename)

    bundle = {
        "pipeline": pipeline,
        "label_encoder": label_encoder,
        "algorithm": algorithm,
        "feature_columns": list(X.columns),
        "numeric_columns": num_cols,
        "categorical_columns": cat_cols,
        "class_labels": class_labels,
        "supports_probability": hasattr(pipeline, "predict_proba"),
        "data_source": data_source,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, artifact_path)
    # Also refresh legacy default path for seamless Prompt 1 compatibility
    joblib.dump(bundle, MODEL_PATH)
    checksum = file_sha256(artifact_path)

    return {
        "algorithm": algorithm,
        "accuracy": round(acc, 4),
        "precision_score": round(prec, 4),
        "recall_score": round(rec, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "training_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "features_used": ", ".join(list(X.columns)),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "multiclass_confusion_matrix": {"labels": class_labels, "matrix": multi_cm},
        "classification_report": per_class_report,
        "class_labels": class_labels,
        "feature_importance": feature_importance,
        "supports_probability": hasattr(pipeline, "predict_proba"),
        "artifact_filename": artifact_filename,
        "model_checksum": checksum,
        "preprocessing_summary": {
            "duplicates_removed": duplicates_removed,
            "infinite_replaced": inf_replaced,
            "missing_strategy": missing_strategy,
            "scaling_applied": used_scaling,
            "numeric_features": len(num_cols),
            "categorical_features": len(cat_cols),
            "dropped_high_cardinality": dropped_high_card,
            "test_size": test_size,
            "target_leakage_prevented": True,
        },
        "data_source": data_source,
    }


def train_and_evaluate(algorithm: str = "random_forest", sample_size: int = 1200) -> dict:
    """Train on the synthetic SDN demo dataset using the full Scikit-learn Pipeline."""
    seed = int(datetime.now(timezone.utc).timestamp()) % 10000
    df = generate_synthetic_sdn_dataset(sample_size=sample_size, seed=seed)
    return _fit_and_evaluate_pipeline(
        df,
        target_column="attack_category",
        selected_features=FEATURE_COLUMNS,
        algorithm=algorithm,
        test_size=0.25,
        missing_strategy="median",
        drop_duplicates=False,
        handle_infinite=True,
        data_source="synthetic_sample",
    )


def train_from_dataset_csv(
    csv_path: str,
    *,
    target_column: str,
    algorithm: str = "random_forest",
    selected_features: list[str] | None = None,
    label_mapping: dict[str, str] | None = None,
    test_size: float = 0.25,
    missing_strategy: str = "median",
    drop_duplicates: bool = True,
    handle_infinite: bool = True,
    use_scaling: bool | None = None,
    max_rows: int = 25000,
    binary_only: bool = False,
) -> dict:
    """Train a real Scikit-learn Pipeline from an uploaded CSV dataset."""
    df = read_csv_sample(csv_path, nrows=max_rows)
    target_norm = normalize_col_name(target_column)
    if selected_features:
        features = selected_features
    else:
        features = [
            c for c in df.columns if c != target_norm and not is_identifier_column(c)
        ]

    return _fit_and_evaluate_pipeline(
        df,
        target_column=target_norm,
        selected_features=features,
        algorithm=algorithm,
        test_size=test_size,
        missing_strategy=missing_strategy,
        drop_duplicates=drop_duplicates,
        handle_infinite=handle_infinite,
        use_scaling=use_scaling,
        label_mapping=label_mapping,
        binary_only=binary_only,
        data_source="uploaded_dataset",
    )


def load_trusted_model_bundle(artifact_filename: str | None = None, expected_checksum: str | None = None) -> dict:
    """Safely load a model artifact created by this application inside MODEL_DIR."""
    if artifact_filename:
        path = safe_artifact_path(artifact_filename)
        if not os.path.exists(path):
            raise FileNotFoundError(f"Model artifact '{artifact_filename}' was not found on disk.")
        if expected_checksum:
            actual = file_sha256(path)
            if actual != expected_checksum:
                raise ValueError("Model artifact integrity check failed (checksum mismatch).")
        bundle = joblib.load(path)
        if "pipeline" not in bundle or "label_encoder" not in bundle:
            raise ValueError("Artifact format invalid or legacy model.")
        return bundle

    if not os.path.exists(MODEL_PATH):
        train_and_evaluate(algorithm="random_forest", sample_size=1200)
    bundle = joblib.load(MODEL_PATH)
    # Upgrade legacy bundle automatically if created prior to Prompt 2
    if "pipeline" not in bundle:
        train_and_evaluate(algorithm=bundle.get("algorithm", "random_forest"), sample_size=1200)
        bundle = joblib.load(MODEL_PATH)
    return bundle


def ensure_model_loaded() -> dict:
    return load_trusted_model_bundle()


def _extract_row_network_meta(row: pd.Series, suggestions: dict[str, str | None]) -> dict:
    def _val(key):
        col = suggestions.get(key)
        if col and col in row.index and pd.notna(row[col]):
            return row[col]
        return None

    def _port(key):
        v = _val(key)
        if v is None:
            return None
        try:
            p = int(float(v))
            return p if 0 <= p <= 65535 else None
        except (ValueError, TypeError):
            return None

    return {
        "src_ip": str(_val("src_ip"))[:45] if _val("src_ip") is not None else None,
        "dst_ip": str(_val("dst_ip"))[:45] if _val("dst_ip") is not None else None,
        "src_port": _port("src_port"),
        "dst_port": _port("dst_port"),
        "protocol": str(_val("protocol"))[:20] if _val("protocol") is not None else None,
    }


def predict_dataframe(df: pd.DataFrame, bundle: dict) -> list[dict]:
    """Run batch inference on a DataFrame using the saved preprocessing + estimator Pipeline."""
    pipeline: Pipeline = bundle["pipeline"]
    label_encoder: LabelEncoder = bundle["label_encoder"]
    expected_features: list[str] = bundle["feature_columns"]
    num_cols: set[str] = set(bundle.get("numeric_columns", []))
    supports_prob = bool(bundle.get("supports_probability", hasattr(pipeline, "predict_proba")))

    work = df.copy()
    work.columns = [normalize_col_name(c) for c in work.columns]
    suggestions = detect_column_suggestions(list(work.columns))

    # Align input frame cleanly to exact training feature columns (missing filled with NaN for SimpleImputer!)
    X_in = pd.DataFrame(index=work.index)
    for col in expected_features:
        if col in work.columns:
            series = work[col]
        else:
            series = pd.Series([np.nan] * len(work), index=work.index)
        if col in num_cols:
            series = pd.to_numeric(series, errors="coerce").replace([np.inf, -np.inf], np.nan)
        X_in[col] = series

    preds_idx = pipeline.predict(X_in)
    pred_categories = label_encoder.inverse_transform(preds_idx)

    probs_matrix = None
    class_labels = [str(c) for c in label_encoder.classes_]
    if supports_prob and hasattr(pipeline, "predict_proba"):
        try:
            probs_matrix = pipeline.predict_proba(X_in)
        except Exception:
            probs_matrix = None
            supports_prob = False

    results = []
    for i in range(len(work)):
        cat = str(pred_categories[i])
        is_mal = not is_benign_label(cat)
        meta = _extract_row_network_meta(work.iloc[i], suggestions)

        prob_map = None
        confidence = None
        if probs_matrix is not None:
            row_probs = probs_matrix[i]
            prob_map = {cls: round(float(p), 4) for cls, p in zip(class_labels, row_probs)}
            confidence = prob_map.get(cat, round(float(np.max(row_probs)), 4))

        results.append(
            {
                "label": "Malicious" if is_mal else "Normal",
                "attack_category": cat,
                "is_malicious": is_mal,
                "confidence": confidence,
                "probability_supported": probs_matrix is not None,
                "class_probabilities": prob_map,
                **meta,
            }
        )

    return results


def predict_flow(
    *,
    protocol: str,
    packet_count: int,
    byte_count: int,
    duration_sec: float,
    flag_syn_count: int,
    dst_port: int,
    artifact_filename: str | None = None,
    expected_checksum: str | None = None,
) -> dict:
    """Run live intrusion classification on a single SDN flow record."""
    bundle = load_trusted_model_bundle(artifact_filename, expected_checksum)
    avg_packet_size = round(byte_count / max(packet_count, 1), 2)
    flow_rate_pps = round(packet_count / max(duration_sec, 0.01), 2)
    protocol_code = PROTOCOL_MAP.get(protocol.upper(), 1)

    sample = pd.DataFrame(
        [
            {
                "packet_count": packet_count,
                "byte_count": byte_count,
                "duration_sec": duration_sec,
                "avg_packet_size": avg_packet_size,
                "flow_rate_pps": flow_rate_pps,
                "flag_syn_count": flag_syn_count,
                "dst_port": dst_port,
                "protocol_code": protocol_code,
                # Also provide common CIC-IDS2017 aliases in case active model was trained on uploaded CSV
                "Flow Duration": duration_sec * 1e6,
                "Total Fwd Packets": packet_count,
                "Total Length of Fwd Packets": byte_count,
                "Average Packet Size": avg_packet_size,
                "Flow Packets/s": flow_rate_pps,
                "Flow Bytes/s": round(byte_count / max(duration_sec, 0.01), 2),
                "SYN Flag Count": flag_syn_count,
                "Destination Port": dst_port,
                "Protocol": protocol.upper(),
            }
        ]
    )

    pred = predict_dataframe(sample, bundle)[0]
    is_malicious = pred["is_malicious"]
    cat = pred["attack_category"]
    confidence = pred["confidence"]

    if not is_malicious:
        severity = "low"
        recommended_action = "Allow traffic — continue passive monitoring"
    elif cat in ("DDoS Flood", "DoS Attack", "SQL Injection", "Web Attack") and (confidence is None or confidence >= 0.70):
        severity = "critical"
        recommended_action = "Deploy OpenFlow DROP rule & rate-limit ingress switch"
    elif cat in ("Brute Force", "Botnet C2"):
        severity = "high"
        recommended_action = "Quarantine source host & block egress flow"
    else:
        severity = "medium"
        recommended_action = "Apply temporary rate limit & inspect packet headers"

    return {
        "label": pred["label"],
        "attack_category": cat,
        "is_malicious": is_malicious,
        "confidence": confidence,
        "probability_supported": pred["probability_supported"],
        "severity": severity,
        "recommended_action": recommended_action,
        "avg_packet_size": avg_packet_size,
        "flow_rate_pps": flow_rate_pps,
        "model_algorithm": bundle.get("algorithm", "random_forest"),
        "data_source": bundle.get("data_source", "synthetic_sample"),
        "class_probabilities": pred["class_probabilities"],
    }
