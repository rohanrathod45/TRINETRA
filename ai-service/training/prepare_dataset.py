"""
Dataset preparation & cleaning utilities for TRINETRA Network Anomaly Detection.

Supports:
1. Generating a compact, research-benchmark-modeled sample CSV (modeled after CICIDS2017 / UNSW-NB15
   flow feature distributions) for offline prototype training and testing.
2. Cleaning and mapping external CICIDS2017 / UNSW-NB15 CSV files into TRINETRA's 9 unified flow features.
"""

import argparse
from pathlib import Path
from typing import List

import numpy as np
import pandas as pd

SUPPORTED_PROTOCOLS = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "OTHER"]

NUMERIC_FEATURES = [
    "connection_count",
    "bytes_sent",
    "bytes_received",
    "unique_destinations",
    "failed_connections",
    "dst_port",
    "connection_duration",
    "request_frequency",
]

FEATURE_COLUMNS = NUMERIC_FEATURES + [f"proto_{p}" for p in SUPPORTED_PROTOCOLS]

DEFAULT_SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "network_flows_sample.csv"


def generate_benchmark_sample_csv(output_path: Path = DEFAULT_SAMPLE_PATH, seed: int = 42) -> Path:
    """Generates a balanced ~1,200-row research-benchmark sample CSV (900 benign, 300 anomalous)."""
    rng = np.random.default_rng(seed)
    rows = []

    # 900 Normal baseline flows (HTTPS, HTTP, DNS, typical internal TCP)
    for _ in range(900):
        proto = rng.choice(["HTTPS", "HTTP", "DNS", "TCP"], p=[0.45, 0.25, 0.20, 0.10])
        if proto == "DNS":
            dst_port = 53
            bytes_sent = int(rng.integers(60, 280))
            bytes_recv = int(rng.integers(90, 600))
            duration = float(np.round(rng.uniform(0.01, 0.35), 3))
            conn_count = int(rng.integers(1, 8))
            req_freq = float(np.round(rng.uniform(0.5, 6.0), 2))
        elif proto in ("HTTPS", "HTTP"):
            dst_port = 443 if proto == "HTTPS" else 80
            bytes_sent = int(rng.integers(300, 6500))
            bytes_recv = int(rng.integers(1200, 38000))
            duration = float(np.round(rng.uniform(0.1, 4.5), 3))
            conn_count = int(rng.integers(1, 18))
            req_freq = float(np.round(rng.uniform(0.4, 12.0), 2))
        else:
            dst_port = int(rng.choice([22, 443, 8080, 3306]))
            bytes_sent = int(rng.integers(400, 9000))
            bytes_recv = int(rng.integers(500, 15000))
            duration = float(np.round(rng.uniform(0.2, 8.0), 3))
            conn_count = int(rng.integers(1, 12))
            req_freq = float(np.round(rng.uniform(0.2, 8.0), 2))

        rows.append(
            {
                "connection_count": conn_count,
                "bytes_sent": bytes_sent,
                "bytes_received": bytes_recv,
                "unique_destinations": int(rng.integers(1, 4)),
                "failed_connections": int(rng.choice([0, 0, 0, 1, 2], p=[0.75, 0.10, 0.05, 0.07, 0.03])),
                "dst_port": dst_port,
                "protocol": proto,
                "connection_duration": duration,
                "request_frequency": req_freq,
                "attack_category": "Benign",
                "is_anomaly": 0,
            }
        )

    # 300 Anomalous flows across 4 realistic attack archetypes
    # 1) Port Scanning (75 rows)
    for _ in range(75):
        rows.append(
            {
                "connection_count": int(rng.integers(80, 350)),
                "bytes_sent": int(rng.integers(1200, 9000)),
                "bytes_received": int(rng.integers(0, 600)),
                "unique_destinations": int(rng.integers(20, 120)),
                "failed_connections": int(rng.integers(45, 280)),
                "dst_port": int(rng.integers(1, 10000)),
                "protocol": str(rng.choice(["TCP", "UDP"])),
                "connection_duration": float(np.round(rng.uniform(0.01, 0.8), 3)),
                "request_frequency": float(np.round(rng.uniform(35.0, 180.0), 2)),
                "attack_category": "Scanning",
                "is_anomaly": 1,
            }
        )

    # 2) Credential Brute Force (75 rows)
    for _ in range(75):
        rows.append(
            {
                "connection_count": int(rng.integers(45, 220)),
                "bytes_sent": int(rng.integers(3000, 18000)),
                "bytes_received": int(rng.integers(2000, 12000)),
                "unique_destinations": int(rng.integers(1, 3)),
                "failed_connections": int(rng.integers(30, 190)),
                "dst_port": int(rng.choice([22, 3389, 21, 443])),
                "protocol": str(rng.choice(["TCP", "HTTPS"])),
                "connection_duration": float(np.round(rng.uniform(0.5, 5.0), 3)),
                "request_frequency": float(np.round(rng.uniform(20.0, 95.0), 2)),
                "attack_category": "CredentialAttack",
                "is_anomaly": 1,
            }
        )

    # 3) Flooding / DDoS Burst (75 rows)
    for _ in range(75):
        rows.append(
            {
                "connection_count": int(rng.integers(200, 950)),
                "bytes_sent": int(rng.integers(40000, 250000)),
                "bytes_received": int(rng.integers(0, 2500)),
                "unique_destinations": int(rng.integers(1, 5)),
                "failed_connections": int(rng.integers(25, 300)),
                "dst_port": int(rng.choice([80, 443, 53])),
                "protocol": str(rng.choice(["UDP", "ICMP", "HTTP"])),
                "connection_duration": float(np.round(rng.uniform(0.05, 2.0), 3)),
                "request_frequency": float(np.round(rng.uniform(80.0, 450.0), 2)),
                "attack_category": "Flooding",
                "is_anomaly": 1,
            }
        )

    # 4) Potential Data Exfiltration / C2 (75 rows)
    for _ in range(75):
        rows.append(
            {
                "connection_count": int(rng.integers(10, 45)),
                "bytes_sent": int(rng.integers(180000, 1500000)),
                "bytes_received": int(rng.integers(200, 4000)),
                "unique_destinations": int(rng.integers(1, 4)),
                "failed_connections": int(rng.integers(0, 4)),
                "dst_port": int(rng.choice([443, 8443, 4444, 53])),
                "protocol": str(rng.choice(["TCP", "HTTPS", "DNS"])),
                "connection_duration": float(np.round(rng.uniform(18.0, 120.0), 3)),
                "request_frequency": float(np.round(rng.uniform(2.0, 25.0), 2)),
                "attack_category": "DataExfiltration",
                "is_anomaly": 1,
            }
        )

    df = pd.DataFrame(rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    return output_path


def clean_and_encode_flows(df: pd.DataFrame) -> pd.DataFrame:
    """Normalizes missing/invalid values and produces exact FEATURE_COLUMNS order."""
    cleaned = pd.DataFrame(index=df.index)

    for col in NUMERIC_FEATURES:
        series = pd.to_numeric(df[col] if col in df.columns else 0, errors="coerce")
        series = series.replace([np.inf, -np.inf], np.nan).fillna(0.0).clip(lower=0.0)
        cleaned[col] = series.astype(float)

    # Clip destination port to valid TCP/UDP range
    cleaned["dst_port"] = cleaned["dst_port"].clip(upper=65535.0)

    proto_series = (
        df["protocol"].astype(str).str.strip().str.upper()
        if "protocol" in df.columns
        else pd.Series(["TCP"] * len(df), index=df.index)
    )
    proto_series = proto_series.where(proto_series.isin(SUPPORTED_PROTOCOLS), "OTHER")

    for proto in SUPPORTED_PROTOCOLS:
        cleaned[f"proto_{proto}"] = (proto_series == proto).astype(float)

    return cleaned[FEATURE_COLUMNS]


def canonicalize_attack_category(raw_label: object) -> str:
    """Maps raw CICIDS2017 / UNSW-NB15 or benchmark flow labels to canonical threat categories."""
    text = str(raw_label or "").strip().lower()
    if not text or text in ("benign", "normal", "0", "nan"):
        return "Benign"
    if any(k in text for k in ("scan", "recon", "analysis", "probe")):
        return "Scanning"
    if any(k in text for k in ("credential", "patator", "brute", "ssh", "ftp", "auth")):
        return "CredentialAttack"
    if any(k in text for k in ("flood", "ddos", "dos", "hulk", "goldeneye", "slowloris")):
        return "Flooding"
    if any(k in text for k in ("exfil", "bot", "infiltration", "backdoor", "c2")):
        return "DataExfiltration"
    return "OtherAttack"


def load_external_research_csv(csv_path: Path) -> pd.DataFrame:
    """Maps common CICIDS2017 / UNSW-NB15 column aliases into TRINETRA schema."""
    raw = pd.read_csv(csv_path, low_memory=False)
    raw.columns = [c.strip() for c in raw.columns]

    col_map = {
        "Destination Port": "dst_port",
        "dport": "dst_port",
        "Total Length of Fwd Packets": "bytes_sent",
        "sbytes": "bytes_sent",
        "Total Length of Bwd Packets": "bytes_received",
        "dbytes": "bytes_received",
        "Flow Duration": "connection_duration",
        "dur": "connection_duration",
        "Total Fwd Packets": "connection_count",
        "spkts": "connection_count",
        "Protocol": "protocol",
        "proto": "protocol",
        "Label": "attack_category",
        "attack_cat": "attack_category",
        "label": "is_anomaly",
    }
    renamed = raw.rename(columns={k: v for k, v in col_map.items() if k in raw.columns})

    for col in NUMERIC_FEATURES:
        if col not in renamed.columns:
            renamed[col] = 1.0 if col in ("connection_count", "unique_destinations") else 0.0

    if "attack_category" in renamed.columns:
        renamed["attack_category"] = renamed["attack_category"].apply(canonicalize_attack_category)

    if "is_anomaly" not in renamed.columns and "attack_category" in renamed.columns:
        renamed["is_anomaly"] = (renamed["attack_category"] != "Benign").astype(int)
    elif "attack_category" not in renamed.columns and "is_anomaly" in renamed.columns:
        renamed["attack_category"] = np.where(renamed["is_anomaly"].astype(int) == 1, "OtherAttack", "Benign")

    if "protocol" not in renamed.columns:
        renamed["protocol"] = "TCP"

    return renamed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Prepare TRINETRA network dataset CSV")
    parser.add_argument("--input", type=str, default=None, help="Optional external CICIDS2017/UNSW-NB15 CSV")
    parser.add_argument("--output", type=str, default=str(DEFAULT_SAMPLE_PATH), help="Output CSV path")
    args = parser.parse_args()

    out = Path(args.output)
    if args.input:
        df = load_external_research_csv(Path(args.input))
        out.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(out, index=False)
        print(f"Prepared external dataset ({len(df)} rows) -> {out}")
    else:
        path = generate_benchmark_sample_csv(out)
        print(f"Generated research-benchmark sample CSV -> {path}")
