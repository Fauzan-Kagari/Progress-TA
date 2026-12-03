#!/usr/bin/env python3
"""
Milestone M5 Step 1: Re-train & Re-export Model Final M3 v2 di Environment Server Native
Tujuan: Memastikan file .joblib diekspor menggunakan versi scikit-learn yang sama persis
dengan environment inferensi (misal scikit-learn 1.7.2 di Ubuntu ta2026) tanpa warning versi,
serta memverifikasi kesamaan prediksi pada 4 vektor uji deterministik.
"""
import argparse
import json
import os
import platform
import warnings
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier

FEATURES_GROUP_1 = [
    "mean_num_params",
    "max_payload_len",
    "mean_payload_len",
    "sensitive_path_ratio",
]
FEATURES_GROUP_2 = [
    "unique_endpoints",
    "error_404_ratio",
    "error_total_ratio",
    "request_rate_per_sec",
    "mean_interval",
    "std_interval",
]
FEATURES_GROUP_3 = [
    "scanner_rule_913_hits",
    "mean_crs_rule_count",
    "max_anomaly_score",
    "ua_scanner_ratio",
]

FEATURES_ALL_14 = FEATURES_GROUP_1 + FEATURES_GROUP_2 + FEATURES_GROUP_3
FEATURES_BEHAVIOR_10 = FEATURES_GROUP_1 + FEATURES_GROUP_2

RF_HYPERPARAMS = {
    "n_estimators": 200,
    "max_depth": 12,
    "min_samples_leaf": 2,
    "random_state": 42,
    "n_jobs": -1,
}

# 4 Vektor Referensi Deterministik untuk Verifikasi Parity Lintas Environment
REFERENCE_VECTORS = {
    "normal_guest": {
        "mean_num_params": 0.2,
        "max_payload_len": 18.0,
        "mean_payload_len": 3.5,
        "sensitive_path_ratio": 0.0,
        "unique_endpoints": 9.0,
        "error_404_ratio": 0.0,
        "error_total_ratio": 0.0,
        "request_rate_per_sec": 0.65,
        "mean_interval": 1.85,
        "std_interval": 2.10,
        "scanner_rule_913_hits": 0.0,
        "mean_crs_rule_count": 0.0,
        "max_anomaly_score": 0.0,
        "ua_scanner_ratio": 0.0,
    },
    "borderline_link_checker": {
        "mean_num_params": 0.35,
        "max_payload_len": 24.0,
        "mean_payload_len": 4.8,
        "sensitive_path_ratio": 0.0,
        "unique_endpoints": 11.0,
        "error_404_ratio": 0.2667,
        "error_total_ratio": 0.2667,
        "request_rate_per_sec": 4.977,
        "mean_interval": 0.215,
        "std_interval": 0.045,
        "scanner_rule_913_hits": 0.0,
        "mean_crs_rule_count": 0.0,
        "max_anomaly_score": 0.0,
        "ua_scanner_ratio": 0.0,
    },
    "default_scanner_sqlmap": {
        "mean_num_params": 3.0,
        "max_payload_len": 65.0,
        "mean_payload_len": 42.0,
        "sensitive_path_ratio": 0.0,
        "unique_endpoints": 1.0,
        "error_404_ratio": 0.0,
        "error_total_ratio": 0.0,
        "request_rate_per_sec": 24.0,
        "mean_interval": 0.06,
        "std_interval": 0.025,
        "scanner_rule_913_hits": 15.0,
        "mean_crs_rule_count": 2.1,
        "max_anomaly_score": 28.0,
        "ua_scanner_ratio": 1.0,
    },
    "stealth_scanner_crs0": {
        "mean_num_params": 2.2,
        "max_payload_len": 38.0,
        "mean_payload_len": 24.5,
        "sensitive_path_ratio": 0.13,
        "unique_endpoints": 13.0,
        "error_404_ratio": 0.53,
        "error_total_ratio": 0.60,
        "request_rate_per_sec": 2.1,
        "mean_interval": 0.51,
        "std_interval": 0.09,
        "scanner_rule_913_hits": 0.0,
        "mean_crs_rule_count": 0.0,
        "max_anomaly_score": 0.0,
        "ua_scanner_ratio": 0.0,
    },
}


def compute_run_balanced_weights(df):
    run_counts = df["run_id"].value_counts()
    w = df["run_id"].map(lambda r: 1.0 / run_counts[r]).values.astype(float)
    y = df["label"].values
    present_classes = [cls for cls in (0, 1) if (y == cls).sum() > 0]
    for cls in present_classes:
        mask = y == cls
        w[mask] = w[mask] / w[mask].sum()
    return w * len(df) / max(len(present_classes), 1)


def main():
    parser = argparse.ArgumentParser(description="Re-export M3 v2 RF Models on Target Server Environment")
    parser.add_argument("--input", default="/opt/ta-m4/data/window_features_w15.csv", help="Path ke window_features_w15.csv")
    parser.add_argument("--outdir", default="/opt/ta-m4/models", help="Direktori output model .joblib")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        raise FileNotFoundError(f"Dataset tidak ditemukan di: {args.input}")

    os.makedirs(args.outdir, exist_ok=True)
    df = pd.read_csv(args.input)
    y = df["label"].values
    weights = compute_run_balanced_weights(df)

    print("=" * 72)
    print("RE-EXPORT MODEL M3 v2 DI ENVIRONMENT NATIVE")
    print("=" * 72)
    print(f"[+] Input Dataset : {args.input} ({len(df):,} windows, {df['run_id'].nunique()} runs)")
    print(f"[+] Environment   : Python {platform.python_version()} | scikit-learn {sklearn.__version__} | joblib {joblib.__version__}")

    clf_14 = RandomForestClassifier(**RF_HYPERPARAMS).fit(df[FEATURES_ALL_14].values, y, sample_weight=weights)
    clf_10 = RandomForestClassifier(**RF_HYPERPARAMS).fit(df[FEATURES_BEHAVIOR_10].values, y, sample_weight=weights)

    lib_versions = {
        "python": platform.python_version(),
        "scikit_learn": sklearn.__version__,
        "pandas": pd.__version__,
        "numpy": np.__version__,
        "joblib": joblib.__version__,
    }
    trained_at = datetime.now(timezone.utc).isoformat()

    p14 = os.path.join(args.outdir, "rf_hybrid_waf_w15_full14_v2_server.joblib")
    p10 = os.path.join(args.outdir, "rf_hybrid_waf_w15_behavior10_v2_server.joblib")

    joblib.dump({
        "model": clf_14,
        "features": FEATURES_ALL_14,
        "window_size": 15,
        "selected_threshold": 0.65,
        "hyperparameters": RF_HYPERPARAMS,
        "library_versions": lib_versions,
        "trained_at_utc": trained_at,
    }, p14)

    joblib.dump({
        "model": clf_10,
        "features": FEATURES_BEHAVIOR_10,
        "window_size": 15,
        "selected_threshold": 0.70,
        "hyperparameters": RF_HYPERPARAMS,
        "library_versions": lib_versions,
        "trained_at_utc": trained_at,
    }, p10)

    # Reload dengan catch_warnings(UserWarning) untuk memastikan 0 InconsistentVersionWarning
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", UserWarning)
        b14 = joblib.load(p14)
        b10 = joblib.load(p10)

    print(f"[+] Saved & Reloaded Models -> Compatibility Warnings count: {len(caught)}")
    if caught:
        seen_msgs = set()
        for w in caught[:5]:
            msg = f"{w.category.__name__}: {w.message}"
            if msg not in seen_msgs:
                seen_msgs.add(msg)
                print("    WARNING:", msg)

    parity_results = {}
    print("\n--- VERIFIKASI PARITY PREDIKSI (4 VEKTOR REFERENSI) ---")
    for name, vec_dict in REFERENCE_VECTORS.items():
        x14 = np.array([[vec_dict[f] for f in b14["features"]]], dtype=float)
        x10 = np.array([[vec_dict[f] for f in b10["features"]]], dtype=float)
        prob14 = float(b14["model"].predict_proba(x14)[0, 1])
        prob10 = float(b10["model"].predict_proba(x10)[0, 1])
        parity_results[name] = {
            "rf14_prob": round(prob14, 6),
            "rf14_pred_t065": int(prob14 >= 0.65),
            "rf10_prob": round(prob10, 6),
            "rf10_pred_t070": int(prob10 >= 0.70),
        }
        print(
            f"  {name:<24} -> RF14 prob={prob14:.6f} (T>=0.65: {int(prob14 >= 0.65)}) | "
            f"RF10 prob={prob10:.6f} (T>=0.70: {int(prob10 >= 0.70)})"
        )

    meta_out = {
        "model_version": "M3_v2_server_native",
        "trained_at_utc": trained_at,
        "source_dataset": args.input,
        "model_14_path": p14,
        "model_10_path": p10,
        "selected_threshold_14_hybrid": 0.65,
        "selected_threshold_10_behavior": 0.70,
        "window_size": 15,
        "hyperparameters": RF_HYPERPARAMS,
        "library_versions": lib_versions,
        "reload_warnings_count": len(caught),
        "reference_vector_parity": parity_results,
    }
    meta_path = os.path.join(args.outdir, "model_metadata_v2_server.json")
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta_out, f, indent=2)

    print(f"\n[+] Metadata disimpan di: {meta_path}")
    print("=" * 72)


if __name__ == "__main__":
    main()
