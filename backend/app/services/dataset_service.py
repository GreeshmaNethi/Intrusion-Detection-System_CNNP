import hashlib
import json
import os
import re
import uuid
from collections import Counter
import numpy as np
import pandas as pd

from app.config import settings

# Common CIC-IDS2017 / NSL-KDD / UNSW-NB15 / generic flow column aliases
CANONICAL_ALIASES: dict[str, list[str]] = {
    "target_label": ["label", "attack_cat", "attack_category", "class", "target", "category", "is_malicious"],
    "src_ip": ["source ip", "src ip", "src_ip", "source_ip", "srcip", "ipv4_src_addr"],
    "dst_ip": ["destination ip", "dst ip", "dst_ip", "destination_ip", "dstip", "ipv4_dst_addr"],
    "src_port": ["source port", "src port", "src_port", "source_port", "sport", "l4_src_port"],
    "dst_port": ["destination port", "dst port", "dst_port", "destination_port", "dport", "l4_dst_port"],
    "protocol": ["protocol", "proto", "protocol_name"],
    "duration": ["flow duration", "duration", "duration_sec", "dur"],
    "packet_count": ["total fwd packets", "packet_count", "packets", "tot_fwd_pkts", "spkts"],
    "byte_count": ["total length of fwd packets", "byte_count", "bytes", "totlen_fwd_pkts", "sbytes"],
    "timestamp": ["timestamp", "time", "flow_start", "date"],
}

IDENTIFIER_HINTS = {
    "flow id",
    "source ip",
    "src ip",
    "src_ip",
    "source_ip",
    "srcip",
    "destination ip",
    "dst ip",
    "dst_ip",
    "destination_ip",
    "dstip",
    "timestamp",
    "unnamed: 0",
    "id",
    "flow_id",
}

BENIGN_TOKENS = {"benign", "normal", "normal traffic", "0", "false", "legitimate", "clean", "safe"}


def ensure_dataset_dir() -> None:
    os.makedirs(settings.DATASET_DIR, exist_ok=True)


def safe_dataset_path(stored_filename: str) -> str:
    """Resolve stored dataset filename strictly inside DATASET_DIR to prevent path traversal."""
    ensure_dataset_dir()
    base = os.path.basename(stored_filename)
    full = os.path.realpath(os.path.join(settings.DATASET_DIR, base))
    allowed_root = os.path.realpath(settings.DATASET_DIR)
    if os.path.commonpath([full, allowed_root]) != allowed_root:
        raise ValueError("Invalid dataset file path.")
    return full


def normalize_col_name(col: str) -> str:
    return re.sub(r"\s+", " ", str(col).strip().lstrip("\ufeff"))


def is_benign_label(label: str) -> bool:
    return str(label).strip().lower() in BENIGN_TOKENS


def suggest_attack_category(raw_label: str) -> str:
    text = str(raw_label).strip()
    low = text.lower()
    if low in BENIGN_TOKENS:
        return "Normal Traffic"
    if "ddos" in low or "flood" in low:
        return "DDoS"
    if "dos" in low or "hulk" in low or "goldeneye" in low or "slowloris" in low or "slowhttptest" in low:
        return "DoS"
    if "portscan" in low or "port scan" in low or "scan" in low or "recon" in low:
        return "Port Scanning"
    if "patator" in low or "brute" in low or "ssh" in low or "ftp" in low:
        return "Brute Force"
    if "bot" in low or "c2" in low:
        return "Botnet"
    if "infiltration" in low:
        return "Infiltration"
    if "sql" in low or "xss" in low or "web attack" in low or "injection" in low or "heartbleed" in low:
        return "Web Attacks"
    return "Other malicious traffic" if text else "Other malicious traffic"


def detect_column_suggestions(columns: list[str]) -> dict[str, str | None]:
    lower_map = {normalize_col_name(c).lower(): c for c in columns}
    suggestions: dict[str, str | None] = {}
    for canonical, aliases in CANONICAL_ALIASES.items():
        matched = None
        for alias in aliases:
            if alias in lower_map:
                matched = lower_map[alias]
                break
        if matched is None:
            for norm_col, orig_col in lower_map.items():
                if any(alias in norm_col for alias in aliases):
                    matched = orig_col
                    break
        suggestions[canonical] = matched
    return suggestions


def is_identifier_column(col_name: str) -> bool:
    norm = normalize_col_name(col_name).lower()
    return norm in IDENTIFIER_HINTS or norm.startswith("unnamed:")


def _read_csv_chunks(path: str, chunksize: int = 10000):
    try:
        return pd.read_csv(path, chunksize=chunksize, low_memory=False, encoding="utf-8-sig")
    except UnicodeDecodeError:
        return pd.read_csv(path, chunksize=chunksize, low_memory=False, encoding="latin-1")


def read_csv_sample(path: str, nrows: int = 20000) -> pd.DataFrame:
    try:
        df = pd.read_csv(path, nrows=nrows, low_memory=False, encoding="utf-8-sig")
    except UnicodeDecodeError:
        df = pd.read_csv(path, nrows=nrows, low_memory=False, encoding="latin-1")
    df.columns = [normalize_col_name(c) for c in df.columns]
    return df


def analyze_csv_streaming(path: str, target_column: str | None = None, preview_rows: int = 20) -> dict:
    """Safely profile a CSV file using chunked reading so large datasets stay memory-bounded."""
    row_count = 0
    columns: list[str] = []
    missing_counts: dict[str, int] = {}
    inf_count = 0
    dtypes_map: dict[str, str] = {}
    seen_hashes: set[int] = set()
    dup_count = 0
    preview: list[dict] = []
    label_counter: Counter = Counter()

    for chunk_idx, chunk in enumerate(_read_csv_chunks(path, chunksize=10000)):
        chunk.columns = [normalize_col_name(c) for c in chunk.columns]
        if chunk_idx == 0:
            columns = list(chunk.columns)
            missing_counts = {c: 0 for c in columns}
            dtypes_map = {c: str(chunk[c].dtype) for c in columns}
            if target_column is None:
                target_column = detect_column_suggestions(columns).get("target_label")
            preview_df = chunk.head(preview_rows).replace([np.inf, -np.inf], "Inf").fillna("")
            preview = preview_df.astype(str).to_dict(orient="records")

        row_count += len(chunk)

        # Missing values
        na_sums = chunk.isna().sum()
        for c in columns:
            missing_counts[c] = missing_counts.get(c, 0) + int(na_sums.get(c, 0))

        # Infinite values in numeric columns
        num_cols = chunk.select_dtypes(include=[np.number]).columns
        if len(num_cols) > 0:
            inf_count += int(np.isinf(chunk[num_cols].to_numpy(dtype=float, na_value=np.nan)).sum())

        # Duplicate detection via row hashes (capped memory safety check for massive files)
        if row_count <= 250000:
            hashes = pd.util.hash_pandas_object(chunk.fillna("__NA__"), index=False).tolist()
            for h in hashes:
                if h in seen_hashes:
                    dup_count += 1
                else:
                    seen_hashes.add(h)

        # Target label distribution
        if target_column and target_column in chunk.columns:
            vals = chunk[target_column].dropna().astype(str).str.strip()
            label_counter.update(vals.tolist())

    suggestions = detect_column_suggestions(columns)
    suggested_label_map = {lbl: suggest_attack_category(lbl) for lbl in label_counter.keys()}

    normal_count = sum(cnt for lbl, cnt in label_counter.items() if is_benign_label(lbl))
    malicious_count = sum(cnt for lbl, cnt in label_counter.items() if not is_benign_label(lbl))

    # Default feature recommendations exclude target & identifiers to prevent leakage
    recommended_features = [
        c for c in columns if c != target_column and not is_identifier_column(c)
    ]

    return {
        "row_count": row_count,
        "column_count": len(columns),
        "columns": columns,
        "dtypes": dtypes_map,
        "missing_values": missing_counts,
        "total_missing": sum(missing_counts.values()),
        "inf_values_count": inf_count,
        "duplicate_rows_count": dup_count,
        "suggested_mapping": suggestions,
        "target_column": target_column,
        "recommended_features": recommended_features,
        "label_distribution": [
            {"label": lbl, "count": cnt, "suggested_category": suggested_label_map[lbl]}
            for lbl, cnt in label_counter.most_common(30)
        ],
        "suggested_label_mapping": suggested_label_map,
        "normal_count": normal_count,
        "malicious_count": malicious_count,
        "preview_rows": preview,
    }


def clean_dataset_file(
    source_path: str,
    target_filename_prefix: str,
    *,
    remove_duplicates: bool = True,
    handle_infinite: bool = True,
    missing_strategy: str = "median",
) -> tuple[str, dict]:
    """Clean CSV safely and write a new cleaned CSV inside DATASET_DIR."""
    ensure_dataset_dir()
    df = read_csv_sample(source_path, nrows=settings.MAX_TRAINING_ROWS)
    before_rows = len(df)
    removed_dups = 0
    replaced_inf = 0
    filled_missing = 0

    if remove_duplicates:
        df = df.drop_duplicates()
        removed_dups = before_rows - len(df)

    num_cols = df.select_dtypes(include=[np.number]).columns.tolist()
    if handle_infinite and num_cols:
        inf_mask = np.isinf(df[num_cols].to_numpy(dtype=float, na_value=np.nan))
        replaced_inf = int(inf_mask.sum())
        df[num_cols] = df[num_cols].replace([np.inf, -np.inf], np.nan)

    missing_before = int(df.isna().sum().sum())
    if missing_strategy == "drop":
        df = df.dropna()
        filled_missing = missing_before
    else:
        for col in df.columns:
            if df[col].isna().any():
                if col in num_cols:
                    if missing_strategy == "mean":
                        val = df[col].mean()
                    elif missing_strategy == "zero":
                        val = 0.0
                    else:
                        val = df[col].median()
                    df[col] = df[col].fillna(0.0 if pd.isna(val) else val)
                else:
                    mode_vals = df[col].mode()
                    df[col] = df[col].fillna(mode_vals.iloc[0] if not mode_vals.empty else "unknown")
        filled_missing = missing_before - int(df.isna().sum().sum())

    cleaned_name = f"{target_filename_prefix}_cleaned_{uuid.uuid4().hex[:8]}.csv"
    cleaned_path = safe_dataset_path(cleaned_name)
    df.to_csv(cleaned_path, index=False)

    return cleaned_name, {
        "before_rows": before_rows,
        "after_rows": len(df),
        "duplicates_removed": removed_dups,
        "infinite_replaced": replaced_inf,
        "missing_handled": filled_missing,
        "file_size_bytes": os.path.getsize(cleaned_path),
    }


def save_uploaded_csv_stream(file_obj, original_filename: str) -> tuple[str, int]:
    """Stream uploaded CSV to disk enforcing MAX_UPLOAD_MB without loading entire file into memory."""
    ensure_dataset_dir()
    ext = os.path.splitext(original_filename)[1].lower()
    if ext != ".csv":
        raise ValueError("Only .csv dataset files are supported.")

    stored_name = f"ds_{uuid.uuid4().hex}.csv"
    dest_path = safe_dataset_path(stored_name)
    max_bytes = settings.MAX_UPLOAD_MB * 1024 * 1024
    total_bytes = 0

    with open(dest_path, "wb") as out:
        while True:
            chunk = file_obj.read(1024 * 1024)  # 1 MB chunks
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > max_bytes:
                out.close()
                os.remove(dest_path)
                raise ValueError(f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_MB} MB.")
            out.write(chunk)

    if total_bytes == 0:
        os.remove(dest_path)
        raise ValueError("Uploaded CSV file is empty.")

    return stored_name, total_bytes


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_cicids_sample_csv(rows: int = 1600, seed: int = 2026) -> tuple[str, int]:
    """Create a realistic CIC-IDS2017-style sample CSV for immediate dataset testing."""
    ensure_dataset_dir()
    rng = np.random.default_rng(seed)
    labels = ["BENIGN", "DDoS", "PortScan", "SSH-Patator", "Bot", "Web Attack - Sql Injection"]
    weights = [0.52, 0.16, 0.12, 0.08, 0.06, 0.06]
    chosen = rng.choice(labels, size=rows, p=weights)

    records = []
    for lbl in chosen:
        if lbl == "BENIGN":
            proto = rng.choice(["TCP", "TLS", "UDP", "DNS", "HTTP"])
            dur = float(rng.uniform(4000, 1200000))
            fwd_pkts = int(rng.integers(4, 120))
            bwd_pkts = int(rng.integers(3, 110))
            fwd_len = int(fwd_pkts * rng.uniform(90, 680))
            dst_port = int(rng.choice([80, 443, 53, 8080, 5432]))
            syn_cnt = int(rng.integers(0, 2))
            src_ip = f"10.0.{int(rng.integers(10,30))}.{int(rng.integers(10,200))}"
            dst_ip = f"104.21.{int(rng.integers(1,80))}.{int(rng.integers(1,200))}"
        elif lbl == "DDoS":
            proto = rng.choice(["TCP", "UDP"])
            dur = float(rng.uniform(1000, 250000))
            fwd_pkts = int(rng.integers(600, 9500))
            bwd_pkts = int(rng.integers(0, 80))
            fwd_len = int(fwd_pkts * rng.uniform(40, 120))
            dst_port = int(rng.choice([80, 443]))
            syn_cnt = int(rng.integers(180, 2500))
            src_ip = f"185.220.101.{int(rng.integers(10,90))}"
            dst_ip = "10.0.30.10"
        elif lbl == "PortScan":
            proto = "TCP"
            dur = float(rng.uniform(80, 40000))
            fwd_pkts = int(rng.integers(15, 220))
            bwd_pkts = int(rng.integers(0, 25))
            fwd_len = int(fwd_pkts * rng.uniform(40, 64))
            dst_port = int(rng.integers(1000, 65000))
            syn_cnt = int(rng.integers(12, max(13, fwd_pkts)))
            src_ip = "203.0.113.52"
            dst_ip = "10.0.30.20"
        elif lbl == "SSH-Patator":
            proto = "TCP"
            dur = float(rng.uniform(100000, 2400000))
            fwd_pkts = int(rng.integers(80, 520))
            bwd_pkts = int(rng.integers(40, 320))
            fwd_len = int(fwd_pkts * rng.uniform(100, 210))
            dst_port = 22
            syn_cnt = int(rng.integers(20, 140))
            src_ip = "91.134.209.18"
            dst_ip = "10.0.30.20"
        elif lbl == "Bot":
            proto = rng.choice(["TCP", "DNS", "HTTP"])
            dur = float(rng.uniform(1200000, 8000000))
            fwd_pkts = int(rng.integers(30, 180))
            bwd_pkts = int(rng.integers(15, 110))
            fwd_len = int(fwd_pkts * rng.uniform(60, 150))
            dst_port = int(rng.choice([8080, 4444, 6667, 53]))
            syn_cnt = int(rng.integers(3, 16))
            src_ip = "10.0.20.102"
            dst_ip = "198.51.100.74"
        else:  # SQL Injection
            proto = "HTTP"
            dur = float(rng.uniform(15000, 450000))
            fwd_pkts = int(rng.integers(24, 140))
            bwd_pkts = int(rng.integers(16, 120))
            fwd_len = int(fwd_pkts * rng.uniform(520, 1240))
            dst_port = int(rng.choice([80, 443, 8080]))
            syn_cnt = int(rng.integers(1, 7))
            src_ip = "45.155.205.233"
            dst_ip = "10.0.30.10"

        flow_bytes_s = round(fwd_len / max(dur / 1e6, 0.001), 2)
        flow_pkts_s = round((fwd_pkts + bwd_pkts) / max(dur / 1e6, 0.001), 2)
        records.append(
            {
                "Source IP": src_ip,
                "Destination IP": dst_ip,
                "Source Port": int(rng.integers(1025, 64500)),
                "Destination Port": dst_port,
                "Protocol": proto,
                "Flow Duration": round(dur, 1),
                "Total Fwd Packets": fwd_pkts,
                "Total Backward Packets": bwd_pkts,
                "Total Length of Fwd Packets": fwd_len,
                "Flow Bytes/s": flow_bytes_s,
                "Flow Packets/s": flow_pkts_s,
                "SYN Flag Count": syn_cnt,
                "Average Packet Size": round(fwd_len / max(fwd_pkts, 1), 2),
                "Label": lbl,
            }
        )

    df = pd.DataFrame(records)
    # Intentionally inject a tiny handful of missing values & duplicates so students can test cleaning!
    if len(df) > 40:
        df.loc[5, "Flow Bytes/s"] = np.nan
        df.loc[12, "Average Packet Size"] = np.nan
        df = pd.concat([df, df.iloc[[2, 8, 15]]], ignore_index=True)

    stored_name = f"sample_cicids2017_{uuid.uuid4().hex[:8]}.csv"
    path = safe_dataset_path(stored_name)
    df.to_csv(path, index=False)
    return stored_name, os.path.getsize(path)
