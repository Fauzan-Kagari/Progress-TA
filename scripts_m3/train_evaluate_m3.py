#!/usr/bin/env python3
"""
Milestone M3: Offline Training & Evaluation Pipeline
Hybrid WAF (ModSecurity CRS + Random Forest) - Platform Rolepath
"""
import os
import json
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET_DIR = os.path.join(BASE_DIR, "dataset_m2")
RESULTS_DIR = os.path.join(BASE_DIR, "results_m3")
os.makedirs(RESULTS_DIR, exist_ok=True)

PARSED_REQUESTS_CSV = os.path.join(DATASET_DIR, "parsed_requests.csv")
WINDOWS_W15_CSV = os.path.join(DATASET_DIR, "window_features_w15.csv")

# Definisi Kelompok Fitur sesuai BAB III Proposal TA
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


def build_windows_for_size(df_reqs, window_size=15, step=5):
    """Bangun fitur sliding window untuk ukuran W tertentu dari parsed_requests.csv."""
    windows = []
    for _, df_run in df_reqs.groupby("run_id", sort=False):
        n = len(df_run)
        if n < window_size:
            continue
        sort_cols = ["timestamp", "seq_idx"] if "seq_idx" in df_run.columns else ["timestamp"]
        df_run = df_run.sort_values(sort_cols, kind="mergesort").reset_index(drop=True)
        for start in range(0, n - window_size + 1, step):
            w = df_run.iloc[start : start + window_size]
            diffs = w["timestamp"].diff().dropna()
            duration = max(w["timestamp"].iloc[-1] - w["timestamp"].iloc[0], 0.001)
            windows.append({
                "run_id": w["run_id"].iloc[0],
                "label": int(w["label"].iloc[0]),
                "label_name": w["label_name"].iloc[0],
                "tool": w["tool"].iloc[0],
                "variation": w["variation"].iloc[0],
                "window_start_idx": start,
                "mean_num_params": w["num_params"].mean(),
                "max_payload_len": w["payload_len"].max(),
                "mean_payload_len": w["payload_len"].mean(),
                "sensitive_path_ratio": w["is_sensitive_path"].mean(),
                "unique_endpoints": w["path"].nunique(),
                "error_404_ratio": w["is_404"].mean(),
                "error_total_ratio": w["is_error"].mean(),
                "request_rate_per_sec": len(w) / duration,
                "mean_interval": diffs.mean() if len(diffs) > 0 else 0.0,
                "std_interval": diffs.std() if len(diffs) > 1 else 0.0,
                "scanner_rule_913_hits": w["scanner_rule_913"].sum(),
                "mean_crs_rule_count": w["crs_rule_count"].mean(),
                "max_anomaly_score": w["anomaly_score"].max(),
                "ua_scanner_ratio": w["ua_is_known_scanner"].mean(),
            })
    return pd.DataFrame(windows)


def compute_run_balanced_weights(df):
    """
    Hitung sample_weight agar:
    1. Setiap run_id memiliki total bobot yang setara (mencegah Nikto ~5500 window mendominasi run lain).
    2. Total bobot kelas Normal (0) dan Scanning (1) seimbang 50:50.
    """
    run_counts = df["run_id"].value_counts()
    w = df["run_id"].map(lambda r: 1.0 / run_counts[r]).values.astype(float)
    y = df["label"].values
    for cls in (0, 1):
        mask = y == cls
        if mask.sum() > 0:
            w[mask] = w[mask] / w[mask].sum()
    return w * len(df) / 2.0


def compute_metrics(y_true, y_pred, y_prob=None, sample_weight=None):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    res = {
        "Accuracy": accuracy_score(y_true, y_pred, sample_weight=sample_weight),
        "Precision": precision_score(y_true, y_pred, zero_division=0, sample_weight=sample_weight),
        "Recall": recall_score(y_true, y_pred, zero_division=0, sample_weight=sample_weight),
        "F1_Score": f1_score(y_true, y_pred, zero_division=0, sample_weight=sample_weight),
        "ROC_AUC": roc_auc_score(y_true, y_prob, sample_weight=sample_weight) if y_prob is not None else np.nan,
        "FPR": fpr,
        "TP": int(tp),
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
    }
    return res


def run_group_kfold_cv(df, feature_cols, n_splits=5, random_state=42):
    """Evaluasi 5-Fold GroupKFold berdasarkan run_id (tanpa data leakage antar window)."""
    gkf = GroupKFold(n_splits=n_splits)
    oof_pred = np.zeros(len(df), dtype=int)
    oof_prob = np.zeros(len(df), dtype=float)

    X = df[feature_cols].values
    y = df["label"].values
    groups = df["run_id"].values
    all_weights = compute_run_balanced_weights(df)

    for train_idx, test_idx in gkf.split(X, y, groups=groups):
        df_train = df.iloc[train_idx]
        w_train = compute_run_balanced_weights(df_train)
        clf = RandomForestClassifier(
            n_estimators=200,
            max_depth=12,
            min_samples_leaf=2,
            random_state=random_state,
            n_jobs=-1,
        )
        clf.fit(X[train_idx], y[train_idx], sample_weight=w_train)
        oof_prob[test_idx] = clf.predict_proba(X[test_idx])[:, 1]
        oof_pred[test_idx] = (oof_prob[test_idx] >= 0.5).astype(int)

    raw_metrics = compute_metrics(y, oof_pred, oof_prob, sample_weight=None)
    bal_metrics = compute_metrics(y, oof_pred, oof_prob, sample_weight=all_weights)
    return oof_pred, oof_prob, raw_metrics, bal_metrics


def run_leave_one_tool_out(df, feature_cols, random_state=42):
    """Evaluasi Leave-One-Tool-Out (LOTO): uji kemampuan deteksi pada tool scanner yang belum pernah dilihat."""
    tools = ["nikto", "sqlmap", "zap"]
    loto_rows = []
    gkf_norm = GroupKFold(n_splits=5)

    df_norm = df[df["label"] == 0].reset_index(drop=True)
    norm_groups = df_norm["run_id"].values

    # Bagi run normal ke 5 fold agar evaluasi FPR juga out-of-sample
    norm_splits = list(gkf_norm.split(df_norm, df_norm["label"], groups=norm_groups))

    for idx_t, heldout_tool in enumerate(tools):
        _, norm_test_idx = norm_splits[idx_t % len(norm_splits)]
        norm_test_runs = set(df_norm.iloc[norm_test_idx]["run_id"].unique())

        train_mask = ((df["label"] == 0) & (~df["run_id"].isin(norm_test_runs))) | (
            (df["label"] == 1) & (df["tool"] != heldout_tool)
        )
        test_mask = ((df["label"] == 0) & (df["run_id"].isin(norm_test_runs))) | (
            (df["label"] == 1) & (df["tool"] == heldout_tool)
        )

        df_train = df[train_mask].copy()
        df_test = df[test_mask].copy()

        w_train = compute_run_balanced_weights(df_train)
        clf = RandomForestClassifier(
            n_estimators=200,
            max_depth=12,
            min_samples_leaf=2,
            random_state=random_state,
            n_jobs=-1,
        )
        clf.fit(df_train[feature_cols].values, df_train["label"].values, sample_weight=w_train)

        y_prob = clf.predict_proba(df_test[feature_cols].values)[:, 1]
        y_pred = (y_prob >= 0.5).astype(int)
        y_true = df_test["label"].values

        m_raw = compute_metrics(y_true, y_pred, y_prob)
        # Hitung recall per variasi pada tool yang di-holdout
        df_test_eval = df_test.copy()
        df_test_eval["pred"] = y_pred
        var_recalls = (
            df_test_eval[df_test_eval["label"] == 1]
            .groupby("variation")["pred"]
            .mean()
            .to_dict()
        )
        loto_rows.append({
            "Heldout_Tool": heldout_tool,
            "Train_Tools": "+".join([t for t in tools if t != heldout_tool]),
            "Test_Windows": len(df_test),
            "Recall_Overall": m_raw["Recall"],
            "Recall_default": var_recalls.get("default", 0.0),
            "Recall_ua": var_recalls.get("ua", 0.0),
            "Recall_slow": var_recalls.get("slow", 0.0),
            "Recall_ua_slow": var_recalls.get("ua_slow", 0.0),
            "FPR_Normal": m_raw["FPR"],
            "F1_Score": m_raw["F1_Score"],
            "ROC_AUC": m_raw["ROC_AUC"],
        })
    return pd.DataFrame(loto_rows)


def main():
    print("=" * 72)
    print("MILESTONE M3: EVALUASI MODEL OFFLINE RANDOM FOREST HYBRID WAF")
    print("=" * 72)

    df_w15 = pd.read_csv(WINDOWS_W15_CSV)
    df_reqs = pd.read_csv(PARSED_REQUESTS_CSV)
    print(f"Loaded W=15 dataset: {len(df_w15):,} windows ({df_w15['run_id'].nunique()} runs)")

    # 1. Evaluasi Baseline CRS vs Random Forest (GroupKFold 5-Fold)
    y_true = df_w15["label"].values
    all_weights = compute_run_balanced_weights(df_w15)

    pred_crs_913 = (df_w15["scanner_rule_913_hits"].values > 0).astype(int)
    pred_crs_anom5 = (df_w15["max_anomaly_score"].values >= 5).astype(int)

    pred_rf14, prob_rf14, raw_rf14, bal_rf14 = run_group_kfold_cv(df_w15, FEATURES_ALL_14)
    pred_rf10, prob_rf10, raw_rf10, bal_rf10 = run_group_kfold_cv(df_w15, FEATURES_BEHAVIOR_10)

    raw_crs913 = compute_metrics(y_true, pred_crs_913)
    bal_crs913 = compute_metrics(y_true, pred_crs_913, sample_weight=all_weights)
    raw_crs5 = compute_metrics(y_true, pred_crs_anom5)
    bal_crs5 = compute_metrics(y_true, pred_crs_anom5, sample_weight=all_weights)

    summary_rows = [
        {"Model": "Baseline 1: CRS Rule 913 (Scanner Detection)", "Eval_Mode": "Run-Balanced", **bal_crs913},
        {"Model": "Baseline 2: CRS Full Anomaly Score (>=5)", "Eval_Mode": "Run-Balanced", **bal_crs5},
        {"Model": "Random Forest (14 Fitur Lengkap - GroupKFold)", "Eval_Mode": "Run-Balanced", **bal_rf14},
        {"Model": "Random Forest (10 Fitur Perilaku Murni - Ablation)", "Eval_Mode": "Run-Balanced", **bal_rf10},
        {"Model": "Baseline 1: CRS Rule 913 (Scanner Detection)", "Eval_Mode": "Raw-Windows", **raw_crs913},
        {"Model": "Baseline 2: CRS Full Anomaly Score (>=5)", "Eval_Mode": "Raw-Windows", **raw_crs5},
        {"Model": "Random Forest (14 Fitur Lengkap - GroupKFold)", "Eval_Mode": "Raw-Windows", **raw_rf14},
        {"Model": "Random Forest (10 Fitur Perilaku Murni - Ablation)", "Eval_Mode": "Raw-Windows", **raw_rf10},
    ]
    df_summary = pd.DataFrame(summary_rows)
    df_summary.to_csv(os.path.join(RESULTS_DIR, "m3_model_comparison.csv"), index=False)

    print("\n--- 1. PERBANDINGAN METRIK UTAMA (RUN-BALANCED & RAW WINDOWS) ---")
    cols_show = ["Model", "Eval_Mode", "Accuracy", "Precision", "Recall", "F1_Score", "ROC_AUC", "FPR"]
    print(df_summary[cols_show].to_string(index=False, float_format=lambda x: f"{x:.4f}"))

    # 2. Rincian Detection Rate / False Positive Rate per Variasi
    df_eval = df_w15[["run_id", "label", "label_name", "tool", "variation"]].copy()
    df_eval["CRS_Rule_913"] = pred_crs_913
    df_eval["CRS_Anomaly_Ge5"] = pred_crs_anom5
    df_eval["RF_14_Full"] = pred_rf14
    df_eval["RF_10_Behavior"] = pred_rf10

    df_per_var = (
        df_eval.groupby(["label_name", "tool", "variation"])[
            ["CRS_Rule_913", "CRS_Anomaly_Ge5", "RF_14_Full", "RF_10_Behavior"]
        ]
        .mean()
        .multiply(100)
        .round(2)
        .reset_index()
    )
    df_per_var["Window_Count"] = (
        df_eval.groupby(["label_name", "tool", "variation"]).size().values
    )
    df_per_var.to_csv(os.path.join(RESULTS_DIR, "m3_detection_per_variation.csv"), index=False)

    print("\n--- 2. TINGKAT DETEKSI (RECALL %) PADA SCANNING & FPR (%) PADA NORMAL ---")
    print(df_per_var.to_string(index=False))

    # 3. Leave-One-Tool-Out (LOTO) Evaluation
    df_loto_14 = run_leave_one_tool_out(df_w15, FEATURES_ALL_14)
    df_loto_14["Feature_Set"] = "14_Fitur_Lengkap"
    df_loto_10 = run_leave_one_tool_out(df_w15, FEATURES_BEHAVIOR_10)
    df_loto_10["Feature_Set"] = "10_Fitur_Perilaku"
    df_loto = pd.concat([df_loto_14, df_loto_10], ignore_index=True)
    df_loto.to_csv(os.path.join(RESULTS_DIR, "m3_leave_one_tool_out.csv"), index=False)

    print("\n--- 3. HASIL LEAVE-ONE-TOOL-OUT (LOTO) CROSS-VALIDATION ---")
    loto_cols = [
        "Feature_Set", "Heldout_Tool", "Recall_Overall",
        "Recall_default", "Recall_ua", "Recall_slow", "Recall_ua_slow",
        "FPR_Normal", "F1_Score", "ROC_AUC"
    ]
    print(df_loto[loto_cols].to_string(index=False, float_format=lambda x: f"{x:.4f}"))

    # 4. Eksperimen Variasi Ukuran Sliding Window (W = 5, 10, 15, 20, 30)
    window_sizes = [5, 10, 15, 20, 30]
    win_rows = []
    for w_size in window_sizes:
        df_w = df_w15 if w_size == 15 else build_windows_for_size(df_reqs, window_size=w_size, step=5)
        _, _, raw_14, bal_14 = run_group_kfold_cv(df_w, FEATURES_ALL_14)
        _, _, raw_10, bal_10 = run_group_kfold_cv(df_w, FEATURES_BEHAVIOR_10)
        win_rows.append({
            "Window_Size_W": w_size,
            "Total_Windows": len(df_w),
            "Runs_Covered": df_w["run_id"].nunique(),
            "RF14_Bal_F1": bal_14["F1_Score"],
            "RF14_Bal_Recall": bal_14["Recall"],
            "RF14_FPR": raw_14["FPR"],
            "RF10_Bal_F1": bal_10["F1_Score"],
            "RF10_Bal_Recall": bal_10["Recall"],
            "RF10_FPR": raw_10["FPR"],
        })
    df_win_exp = pd.DataFrame(win_rows)
    df_win_exp.to_csv(os.path.join(RESULTS_DIR, "m3_window_size_sensitivity.csv"), index=False)

    print("\n--- 4. SENSITIVITAS UKURAN SLIDING WINDOW (W = 5, 10, 15, 20, 30) ---")
    print(df_win_exp.to_string(index=False, float_format=lambda x: f"{x:.4f}"))

    # 5. Latih Model Final (Full Dataset W=15) & Simpan Feature Importance + Artefak Model (.joblib)
    w_full = compute_run_balanced_weights(df_w15)
    clf_final_14 = RandomForestClassifier(
        n_estimators=200, max_depth=12, min_samples_leaf=2, random_state=42, n_jobs=-1
    )
    clf_final_14.fit(df_w15[FEATURES_ALL_14].values, y_true, sample_weight=w_full)

    clf_final_10 = RandomForestClassifier(
        n_estimators=200, max_depth=12, min_samples_leaf=2, random_state=42, n_jobs=-1
    )
    clf_final_10.fit(df_w15[FEATURES_BEHAVIOR_10].values, y_true, sample_weight=w_full)

    df_fi_14 = pd.DataFrame({
        "Feature": FEATURES_ALL_14,
        "Group": (
            ["G1_Request"] * len(FEATURES_GROUP_1)
            + ["G2_Temporal_Window"] * len(FEATURES_GROUP_2)
            + ["G3_CRS_Signature"] * len(FEATURES_GROUP_3)
        ),
        "Importance_14_Full": clf_final_14.feature_importances_,
    }).sort_values("Importance_14_Full", ascending=False)

    fi_10_map = dict(zip(FEATURES_BEHAVIOR_10, clf_final_10.feature_importances_))
    df_fi_14["Importance_10_Behavior"] = df_fi_14["Feature"].map(lambda f: fi_10_map.get(f, 0.0))
    df_fi_14.to_csv(os.path.join(RESULTS_DIR, "m3_feature_importance.csv"), index=False)

    print("\n--- 5. PERINGKAT FEATURE IMPORTANCE (MODEL 14 FITUR vs 10 FITUR PERILAKU) ---")
    print(df_fi_14.to_string(index=False, float_format=lambda x: f"{x:.4f}"))

    model_14_path = os.path.join(RESULTS_DIR, "rf_hybrid_waf_w15_full14.joblib")
    model_10_path = os.path.join(RESULTS_DIR, "rf_hybrid_waf_w15_behavior10.joblib")
    joblib.dump({"model": clf_final_14, "features": FEATURES_ALL_14, "window_size": 15}, model_14_path)
    joblib.dump({"model": clf_final_10, "features": FEATURES_BEHAVIOR_10, "window_size": 15}, model_10_path)

    print("\n" + "=" * 72)
    print(f"[DONE] Seluruh tabel CSV & model (.joblib) disimpan di: {RESULTS_DIR}")
    print("=" * 72)


if __name__ == "__main__":
    main()
