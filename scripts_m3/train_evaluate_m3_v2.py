#!/usr/bin/env python3
"""
Milestone M3 (v2 Audited): Reproducible Training, Audited Evaluation & Staging Artifact Export
Hybrid WAF (ModSecurity + Random Forest) - Platform Rolepath

Perbaikan utama dibanding v1 (train_evaluate_m3.py):
1. compute_metrics() konsisten meneruskan sample_weight ke confusion_matrix sehingga FPR Run-Balanced valid.
2. Evaluasi GroupKFold menampilkan metrik per-fold (Fold 1-5, Mean ± Std) serta metrik level-sesi (run_id).
3. Investigasi detail window & run False Positive pada traffic normal (termasuk link_checker).
4. Analisis & pemilihan threshold prediksi murni lewat nested inner GroupKFold (tanpa kebocoran test/held-out tool).
5. Evaluasi Leave-One-Tool-Out (LOTO) penuh atas seluruh 35 run normal out-of-sample & tiap variasi tool.
6. Ekspor artefak model v2 beserta metadata lengkap (.json) untuk integrasi staging yang reproducible.
"""
import json
import os
import platform
import sys
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupKFold

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET_DIR = os.path.join(BASE_DIR, "dataset_m2")
RESULTS_V1_DIR = os.path.join(BASE_DIR, "results_m3")
RESULTS_V2_DIR = os.path.join(BASE_DIR, "results_m3_v2")

PARSED_REQUESTS_CSV = os.path.join(DATASET_DIR, "parsed_requests.csv")
WINDOWS_W15_CSV = os.path.join(DATASET_DIR, "window_features_w15.csv")
V1_COMPARISON_CSV = os.path.join(RESULTS_V1_DIR, "m3_model_comparison.csv")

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

THRESHOLDS = [round(0.30 + 0.05 * k, 2) for k in range(13)]  # 0.30 .. 0.90


def verify_inputs():
    """Pastikan seluruh dataset input wajib tersedia sebelum evaluasi dimulai."""
    required = [WINDOWS_W15_CSV, PARSED_REQUESTS_CSV]
    missing = [p for p in required if not os.path.exists(p)]
    if missing:
        raise FileNotFoundError(
            "File dataset input wajib tidak ditemukan:\n - " + "\n - ".join(missing)
        )


def build_windows_for_size(df_reqs, window_size=15, step=5):
    """Bangun fitur sliding window untuk ukuran W tertentu menggunakan array NumPy agar cepat dan identik dengan pandas."""
    rows = []
    for _, df_run in df_reqs.groupby("run_id", sort=False):
        n = len(df_run)
        if n < window_size:
            continue
        sort_cols = ["timestamp", "seq_idx"] if "seq_idx" in df_run.columns else ["timestamp"]
        df_run = df_run.sort_values(sort_cols, kind="mergesort")

        run_id = df_run["run_id"].iloc[0]
        label = int(df_run["label"].iloc[0])
        label_name = df_run["label_name"].iloc[0]
        tool = df_run["tool"].iloc[0]
        variation = df_run["variation"].iloc[0]

        ts = df_run["timestamp"].to_numpy(dtype=float)
        num_params = df_run["num_params"].to_numpy(dtype=float)
        payload_len = df_run["payload_len"].to_numpy(dtype=float)
        sens_path = df_run["is_sensitive_path"].to_numpy(dtype=float)
        paths = df_run["path"].to_numpy()
        is_404 = df_run["is_404"].to_numpy(dtype=float)
        is_err = df_run["is_error"].to_numpy(dtype=float)
        r913 = df_run["scanner_rule_913"].to_numpy(dtype=float)
        crs_cnt = df_run["crs_rule_count"].to_numpy(dtype=float)
        ascore = df_run["anomaly_score"].to_numpy(dtype=float)
        ua_scan = df_run["ua_is_known_scanner"].to_numpy(dtype=float)
        all_diffs = np.diff(ts)

        for start in range(0, n - window_size + 1, step):
            end = start + window_size
            diffs = all_diffs[start : end - 1]
            duration = max(float(ts[end - 1] - ts[start]), 0.001)
            rows.append({
                "run_id": run_id,
                "label": label,
                "label_name": label_name,
                "tool": tool,
                "variation": variation,
                "window_start_idx": start,
                "mean_num_params": float(num_params[start:end].mean()),
                "max_payload_len": float(payload_len[start:end].max()),
                "mean_payload_len": float(payload_len[start:end].mean()),
                "sensitive_path_ratio": float(sens_path[start:end].mean()),
                "unique_endpoints": int(len(set(paths[start:end]))),
                "error_404_ratio": float(is_404[start:end].mean()),
                "error_total_ratio": float(is_err[start:end].mean()),
                "request_rate_per_sec": float(window_size / duration),
                "mean_interval": float(diffs.mean()) if len(diffs) > 0 else 0.0,
                "std_interval": float(diffs.std(ddof=1)) if len(diffs) > 1 else 0.0,
                "scanner_rule_913_hits": float(r913[start:end].sum()),
                "mean_crs_rule_count": float(crs_cnt[start:end].mean()),
                "max_anomaly_score": float(ascore[start:end].max()),
                "ua_scanner_ratio": float(ua_scan[start:end].mean()),
            })
    return pd.DataFrame(rows)


def compute_run_balanced_weights(df):
    """
    Hitung sample_weight agar setiap run_id bernilai setara dalam kelasnya,
    dan total bobot kelas Normal (0) vs Scanning (1) seimbang 50:50.
    """
    run_counts = df["run_id"].value_counts()
    w = df["run_id"].map(lambda r: 1.0 / run_counts[r]).values.astype(float)
    y = df["label"].values
    present_classes = [cls for cls in (0, 1) if (y == cls).sum() > 0]
    for cls in present_classes:
        mask = y == cls
        w[mask] = w[mask] / w[mask].sum()
    return w * len(df) / max(len(present_classes), 1)


def compute_metrics(y_true, y_pred, y_prob=None, sample_weight=None):
    """
    Hitung metrik klasifikasi secara konsisten:
    - Bila sample_weight diberikan, confusion_matrix juga menggunakan sample_weight
      sehingga FPR konsisten dengan Accuracy, Precision, Recall, dan F1-Score.
    - Juga menyimpan hitungan TN/FP/FN/TP mentah (unweighted) sebagai referensi audit.
    """
    cm_eval = confusion_matrix(y_true, y_pred, labels=[0, 1], sample_weight=sample_weight)
    tn_e, fp_e, fn_e, tp_e = cm_eval.ravel()

    cm_raw = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn_r, fp_r, fn_r, tp_r = cm_raw.ravel()

    denom_neg = fp_e + tn_e
    fpr = float(fp_e / denom_neg) if denom_neg > 0 else 0.0

    roc_auc = np.nan
    if y_prob is not None and len(np.unique(y_true)) == 2:
        try:
            roc_auc = float(roc_auc_score(y_true, y_prob, sample_weight=sample_weight))
        except Exception:
            roc_auc = np.nan

    return {
        "Accuracy": float(accuracy_score(y_true, y_pred, sample_weight=sample_weight)),
        "Precision": float(precision_score(y_true, y_pred, zero_division=0, sample_weight=sample_weight)),
        "Recall": float(recall_score(y_true, y_pred, zero_division=0, sample_weight=sample_weight)),
        "F1_Score": float(f1_score(y_true, y_pred, zero_division=0, sample_weight=sample_weight)),
        "ROC_AUC": roc_auc,
        "FPR": fpr,
        "TP_Raw": int(tp_r),
        "TN_Raw": int(tn_r),
        "FP_Raw": int(fp_r),
        "FN_Raw": int(fn_r),
    }


def make_rf():
    return RandomForestClassifier(**RF_HYPERPARAMS)


def select_threshold_on_validation(df_val, y_prob_val):
    """
    Pilih threshold terbaik murni pada data validasi (tanpa menyentuh test fold / held-out tool).
    Kriteria: maksimalkan F1 Run-Balanced dengan preferensi kuat pada FPR Run-Balanced <= 1% (0.01),
    tie-break FPR terendah lalu Recall tertinggi lalu jarak terdekat ke 0.50.
    """
    y_val = df_val["label"].values
    w_val = compute_run_balanced_weights(df_val)
    rows = []
    for thr in THRESHOLDS:
        pred_t = (y_prob_val >= thr).astype(int)
        m_bal = compute_metrics(y_val, pred_t, y_prob_val, sample_weight=w_val)
        m_raw = compute_metrics(y_val, pred_t, y_prob_val, sample_weight=None)

        df_tmp = df_val[["run_id", "label"]].copy()
        df_tmp["pred"] = pred_t
        run_flags = df_tmp.groupby(["run_id", "label"])["pred"].sum().reset_index()
        scan_runs = run_flags[run_flags["label"] == 1]
        norm_runs = run_flags[run_flags["label"] == 0]

        rows.append({
            "Threshold": thr,
            "Bal_Accuracy": m_bal["Accuracy"],
            "Bal_Precision": m_bal["Precision"],
            "Bal_Recall": m_bal["Recall"],
            "Bal_F1": m_bal["F1_Score"],
            "Bal_FPR": m_bal["FPR"],
            "Raw_Accuracy": m_raw["Accuracy"],
            "Raw_Recall": m_raw["Recall"],
            "Raw_FPR": m_raw["FPR"],
            "FP_Windows": m_raw["FP_Raw"],
            "FN_Windows": m_raw["FN_Raw"],
            "Scan_Runs_Detected": int((scan_runs["pred"] >= 1).sum()),
            "Scan_Runs_Total": int(len(scan_runs)),
            "Normal_Runs_FP": int((norm_runs["pred"] >= 1).sum()),
            "Normal_Runs_Total": int(len(norm_runs)),
        })
    df_sweep = pd.DataFrame(rows)
    low_fpr = df_sweep[df_sweep["Bal_FPR"] <= 0.01]
    pool = low_fpr if not low_fpr.empty else df_sweep
    pool = pool.sort_values(
        by=["Bal_F1", "Bal_FPR", "Bal_Recall"],
        ascending=[False, True, False],
    )
    best_thr = float(pool.iloc[0]["Threshold"])
    return best_thr, df_sweep


def get_inner_oof_probabilities(df_train, feature_cols, inner_splits=4):
    """Hasilkan probabilitas out-of-fold murni di dalam data latih untuk tuning threshold validasi."""
    n_groups = df_train["run_id"].nunique()
    splits = min(inner_splits, n_groups)
    gkf_in = GroupKFold(n_splits=splits)
    X_tr = df_train[feature_cols].values
    y_tr = df_train["label"].values
    groups_tr = df_train["run_id"].values
    inner_prob = np.zeros(len(df_train), dtype=float)

    for in_tr_idx, in_val_idx in gkf_in.split(X_tr, y_tr, groups=groups_tr):
        df_in_tr = df_train.iloc[in_tr_idx]
        w_in = compute_run_balanced_weights(df_in_tr)
        clf_in = make_rf()
        clf_in.fit(X_tr[in_tr_idx], y_tr[in_tr_idx], sample_weight=w_in)
        inner_prob[in_val_idx] = clf_in.predict_proba(X_tr[in_val_idx])[:, 1]
    return inner_prob


def run_audited_group_kfold(df, feature_cols, model_tag, n_splits=5, tune_threshold=True):
    """
    Jalankan 5-Fold GroupKFold berbasis run_id dengan:
    - Verifikasi tidak ada run_id yang bocor antara train dan test per fold.
    - Evaluasi per-fold + Mean ± Std.
    - Prediksi tetap (T=0.50) dan opsional nested inner-CV threshold (T* validasi).
    """
    gkf = GroupKFold(n_splits=n_splits)
    X = df[feature_cols].values
    y = df["label"].values
    groups = df["run_id"].values
    all_weights = compute_run_balanced_weights(df)

    oof_prob = np.zeros(len(df), dtype=float)
    oof_pred_05 = np.zeros(len(df), dtype=int)
    oof_pred_nested = np.zeros(len(df), dtype=int)
    fold_rows = []

    for fold_num, (train_idx, test_idx) in enumerate(gkf.split(X, y, groups=groups), start=1):
        df_train = df.iloc[train_idx].copy()
        df_test = df.iloc[test_idx].copy()
        assert set(df_train["run_id"]).isdisjoint(set(df_test["run_id"])), "Leakage run_id terdeteksi!"

        if tune_threshold:
            inner_prob = get_inner_oof_probabilities(df_train, feature_cols, inner_splits=4)
            t_star, _ = select_threshold_on_validation(df_train, inner_prob)
        else:
            t_star = 0.50

        w_train = compute_run_balanced_weights(df_train)
        clf = make_rf()
        clf.fit(X[train_idx], y[train_idx], sample_weight=w_train)

        prob_te = clf.predict_proba(X[test_idx])[:, 1]
        pred_te_05 = (prob_te >= 0.50).astype(int)
        pred_te_nested = (prob_te >= t_star).astype(int)

        oof_prob[test_idx] = prob_te
        oof_pred_05[test_idx] = pred_te_05
        oof_pred_nested[test_idx] = pred_te_nested

        w_test = compute_run_balanced_weights(df_test)
        y_te = y[test_idx]
        m_bal = compute_metrics(y_te, pred_te_05, prob_te, sample_weight=w_test)
        m_raw = compute_metrics(y_te, pred_te_05, prob_te, sample_weight=None)

        df_te_run = df_test[["run_id", "label"]].copy()
        df_te_run["pred"] = pred_te_05
        r_grp = df_te_run.groupby(["run_id", "label"])["pred"].sum().reset_index()
        s_runs = r_grp[r_grp["label"] == 1]
        n_runs = r_grp[r_grp["label"] == 0]

        fold_rows.append({
            "Model_Tag": model_tag,
            "Fold": f"Fold_{fold_num}",
            "Test_Windows": len(df_test),
            "Test_Runs_Normal": int(len(n_runs)),
            "Test_Runs_Scanning": int(len(s_runs)),
            "Scan_Runs_Detected": int((s_runs["pred"] >= 1).sum()),
            "Normal_Runs_FP": int((n_runs["pred"] >= 1).sum()),
            "Inner_Val_Threshold": t_star,
            "Bal_Accuracy": m_bal["Accuracy"],
            "Bal_Precision": m_bal["Precision"],
            "Bal_Recall": m_bal["Recall"],
            "Bal_F1": m_bal["F1_Score"],
            "Bal_ROC_AUC": m_bal["ROC_AUC"],
            "Bal_FPR": m_bal["FPR"],
            "Raw_Accuracy": m_raw["Accuracy"],
            "Raw_FPR": m_raw["FPR"],
            "FP_Raw": m_raw["FP_Raw"],
            "FN_Raw": m_raw["FN_Raw"],
        })

    df_folds = pd.DataFrame(fold_rows)
    numeric_cols = [
        "Inner_Val_Threshold", "Bal_Accuracy", "Bal_Precision", "Bal_Recall",
        "Bal_F1", "Bal_ROC_AUC", "Bal_FPR", "Raw_Accuracy", "Raw_FPR",
    ]
    mean_row = {"Model_Tag": model_tag, "Fold": "Mean"}
    std_row = {"Model_Tag": model_tag, "Fold": "Std"}
    for col in numeric_cols:
        mean_row[col] = float(df_folds[col].mean())
        std_row[col] = float(df_folds[col].std(ddof=1))
    df_folds = pd.concat([df_folds, pd.DataFrame([mean_row, std_row])], ignore_index=True)

    raw_05 = compute_metrics(y, oof_pred_05, oof_prob, sample_weight=None)
    bal_05 = compute_metrics(y, oof_pred_05, oof_prob, sample_weight=all_weights)
    raw_nested = compute_metrics(y, oof_pred_nested, oof_prob, sample_weight=None)
    bal_nested = compute_metrics(y, oof_pred_nested, oof_prob, sample_weight=all_weights)

    return {
        "oof_prob": oof_prob,
        "oof_pred_05": oof_pred_05,
        "oof_pred_nested": oof_pred_nested,
        "raw_05": raw_05,
        "bal_05": bal_05,
        "raw_nested": raw_nested,
        "bal_nested": bal_nested,
        "df_folds": df_folds,
    }


def build_run_level_summary(df, pred_14_05, pred_14_nested, pred_10_05):
    """Ringkas tingkat deteksi & false positive pada level sesi (run_id)."""
    tmp = df[["run_id", "label", "label_name", "tool", "variation"]].copy()
    tmp["p14_05"] = pred_14_05
    tmp["p14_nested"] = pred_14_nested
    tmp["p10_05"] = pred_10_05

    run_agg = (
        tmp.groupby(["run_id", "label", "label_name", "tool", "variation"], as_index=False)
        .agg(
            total_windows=("p14_05", "count"),
            hits_14_05=("p14_05", "sum"),
            hits_14_nested=("p14_nested", "sum"),
            hits_10_05=("p10_05", "sum"),
        )
    )
    run_agg["det_any_14_05"] = (run_agg["hits_14_05"] >= 1).astype(int)
    run_agg["det_2plus_14_05"] = (run_agg["hits_14_05"] >= 2).astype(int)
    run_agg["det_any_14_nested"] = (run_agg["hits_14_nested"] >= 1).astype(int)
    run_agg["det_2plus_14_nested"] = (run_agg["hits_14_nested"] >= 2).astype(int)
    run_agg["det_any_10_05"] = (run_agg["hits_10_05"] >= 1).astype(int)

    summary = (
        run_agg.groupby(["label_name", "tool", "variation"], as_index=False)
        .agg(
            Total_Runs=("run_id", "count"),
            Runs_Flagged_RF14_T05_Any=("det_any_14_05", "sum"),
            Runs_Flagged_RF14_T05_2Plus=("det_2plus_14_05", "sum"),
            Runs_Flagged_RF14_Nested_Any=("det_any_14_nested", "sum"),
            Runs_Flagged_RF14_Nested_2Plus=("det_2plus_14_nested", "sum"),
            Runs_Flagged_RF10_T05_Any=("det_any_10_05", "sum"),
            Avg_Trigger_Windows_RF14=("hits_14_05", "mean"),
        )
    )
    summary["Run_Rate_RF14_T05_Pct"] = (
        summary["Runs_Flagged_RF14_T05_Any"] / summary["Total_Runs"] * 100.0
    ).round(2)
    summary["Run_Rate_RF14_Nested_Pct"] = (
        summary["Runs_Flagged_RF14_Nested_Any"] / summary["Total_Runs"] * 100.0
    ).round(2)
    return summary, run_agg


def investigate_false_positives(df, prob_14, pred_14_05, pred_14_nested, prob_10):
    """Audit detail setiap window & run normal yang terkena false positive + fitur pemicunya."""
    df_norm = df[df["label"] == 0].copy()
    idx_norm = df["label"] == 0
    df_norm["rf14_prob"] = prob_14[idx_norm]
    df_norm["rf14_pred_05"] = pred_14_05[idx_norm]
    df_norm["rf14_pred_nested"] = pred_14_nested[idx_norm]
    df_norm["rf10_prob"] = prob_10[idx_norm]

    # Ringkasan per persona normal
    persona_rows = []
    for (tool, var), grp in df_norm.groupby(["tool", "variation"]):
        runs_fp_05 = grp.groupby("run_id")["rf14_pred_05"].max().sum()
        runs_fp_nst = grp.groupby("run_id")["rf14_pred_nested"].max().sum()
        n_runs = grp["run_id"].nunique()
        n_win = len(grp)
        fp_win_05 = int(grp["rf14_pred_05"].sum())
        fp_win_nst = int(grp["rf14_pred_nested"].sum())
        persona_rows.append({
            "Normal_Tool": tool,
            "Persona": var,
            "Total_Runs": n_runs,
            "Runs_With_FP_T05": int(runs_fp_05),
            "Runs_With_FP_Nested": int(runs_fp_nst),
            "Total_Windows": n_win,
            "FP_Windows_T05": fp_win_05,
            "Window_FPR_T05_Pct": round(fp_win_05 / n_win * 100.0, 2) if n_win else 0.0,
            "FP_Windows_Nested": fp_win_nst,
            "Window_FPR_Nested_Pct": round(fp_win_nst / n_win * 100.0, 2) if n_win else 0.0,
            "Max_RF14_Prob": round(float(grp["rf14_prob"].max()), 4),
            "Mean_RF14_Prob": round(float(grp["rf14_prob"].mean()), 4),
        })
    df_persona = pd.DataFrame(persona_rows)

    # Ambil semua window FP (T=0.50 atau Nested)
    fp_mask = (df_norm["rf14_pred_05"] == 1) | (df_norm["rf14_pred_nested"] == 1)
    df_fp = df_norm[fp_mask].copy()

    # Bandingkan fitur FP dengan rata-rata seluruh traffic normal & scanning
    norm_means = df[df["label"] == 0][FEATURES_ALL_14].mean()
    scan_means = df[df["label"] == 1][FEATURES_ALL_14].mean()
    if not df_fp.empty:
        top_drivers = []
        for _, row in df_fp.iterrows():
            # Hitung seberapa dekat setiap fitur window FP ini ke profil scanning dibanding normal
            driver_scores = []
            for f in FEATURES_BEHAVIOR_10:
                span = abs(scan_means[f] - norm_means[f])
                if span > 1e-6:
                    closeness = abs(row[f] - norm_means[f]) / span
                    driver_scores.append((closeness, f, row[f], norm_means[f]))
            driver_scores.sort(reverse=True)
            top3 = "; ".join(
                f"{f}={val:.3f} (norm_avg={n_avg:.3f})" for _, f, val, n_avg in driver_scores[:3]
            )
            top_drivers.append(top3)
        df_fp["Top_Contributing_Features"] = top_drivers

    return df_fp, df_persona


def run_loto_v2(df, feature_cols, feature_set_name):
    """
    Leave-One-Tool-Out (LOTO) penuh atas seluruh 35 run normal out-of-sample.
    - Untuk setiap heldout_tool, seluruh 35 run normal dibagi menjadi 5 GroupKFold.
    - Pada setiap fold normal, model dilatih ONLY pada (normal_train + 2 tool scanner lainnya).
    - Threshold T_val dipilih lewat inner GroupKFold pada data training saja (zero leakage).
    """
    tools = ["nikto", "sqlmap", "zap"]
    gkf_norm = GroupKFold(n_splits=5)
    df_norm = df[df["label"] == 0].copy().reset_index(drop=True)
    df_scan = df[df["label"] == 1].copy().reset_index(drop=True)
    norm_splits = list(gkf_norm.split(df_norm, df_norm["label"], groups=df_norm["run_id"].values))

    loto_rows = []
    for heldout_tool in tools:
        df_other_scan = df_scan[df_scan["tool"] != heldout_tool]
        df_heldout_scan = df_scan[df_scan["tool"] == heldout_tool].copy().reset_index(drop=True)
        assert not (df_other_scan["tool"] == heldout_tool).any()

        norm_oof_prob = np.zeros(len(df_norm), dtype=float)
        heldout_probs_per_fold = np.zeros((len(norm_splits), len(df_heldout_scan)), dtype=float)
        fold_thresholds = []

        for f_idx, (norm_tr_idx, norm_te_idx) in enumerate(norm_splits):
            df_tr = pd.concat([df_norm.iloc[norm_tr_idx], df_other_scan], ignore_index=True)
            df_te_norm = df_norm.iloc[norm_te_idx]
            assert set(df_tr["run_id"]).isdisjoint(set(df_te_norm["run_id"]))
            assert not (df_tr["tool"] == heldout_tool).any()

            # Pilih threshold validasi murni dari data training LOTO (2 tool + 80% normal)
            inner_prob = get_inner_oof_probabilities(df_tr, feature_cols, inner_splits=3)
            t_val, _ = select_threshold_on_validation(df_tr, inner_prob)
            fold_thresholds.append(t_val)

            w_tr = compute_run_balanced_weights(df_tr)
            clf = make_rf()
            clf.fit(df_tr[feature_cols].values, df_tr["label"].values, sample_weight=w_tr)

            norm_oof_prob[norm_te_idx] = clf.predict_proba(df_te_norm[feature_cols].values)[:, 1]
            heldout_probs_per_fold[f_idx] = clf.predict_proba(df_heldout_scan[feature_cols].values)[:, 1]

        heldout_mean_prob = heldout_probs_per_fold.mean(axis=0)
        selected_t_val = float(np.median(fold_thresholds))

        df_eval_loto = pd.concat([df_norm, df_heldout_scan], ignore_index=True)
        y_true_loto = df_eval_loto["label"].values
        y_prob_loto = np.concatenate([norm_oof_prob, heldout_mean_prob])
        w_eval_loto = compute_run_balanced_weights(df_eval_loto)

        for eval_thr_name, thr in [("T=0.50", 0.50), ("T_val_Nested", selected_t_val)]:
            y_pred_loto = (y_prob_loto >= thr).astype(int)
            m_bal = compute_metrics(y_true_loto, y_pred_loto, y_prob_loto, sample_weight=w_eval_loto)
            m_raw = compute_metrics(y_true_loto, y_pred_loto, y_prob_loto, sample_weight=None)

            df_tmp = df_eval_loto[["run_id", "label", "variation"]].copy()
            df_tmp["pred"] = y_pred_loto
            var_rec = (
                df_tmp[df_tmp["label"] == 1]
                .groupby("variation")["pred"]
                .mean()
                .to_dict()
            )
            run_grp = df_tmp.groupby(["run_id", "label"])["pred"].sum().reset_index()
            scan_r = run_grp[run_grp["label"] == 1]
            norm_r = run_grp[run_grp["label"] == 0]

            loto_rows.append({
                "Feature_Set": feature_set_name,
                "Heldout_Tool": heldout_tool,
                "Train_Tools": "+".join([t for t in tools if t != heldout_tool]),
                "Threshold_Mode": eval_thr_name,
                "Threshold_Value": round(thr, 2),
                "Bal_Recall": m_bal["Recall"],
                "Raw_Recall": m_raw["Recall"],
                "Recall_default": var_rec.get("default", 0.0),
                "Recall_ua": var_rec.get("ua", 0.0),
                "Recall_slow": var_rec.get("slow", 0.0),
                "Recall_ua_slow": var_rec.get("ua_slow", 0.0),
                "Bal_FPR_Normal": m_bal["FPR"],
                "Raw_FPR_Normal": m_raw["FPR"],
                "Bal_F1": m_bal["F1_Score"],
                "Bal_ROC_AUC": m_bal["ROC_AUC"],
                "Scan_Runs_Detected": int((scan_r["pred"] >= 1).sum()),
                "Scan_Runs_Total": int(len(scan_r)),
                "Normal_Runs_FP": int((norm_r["pred"] >= 1).sum()),
                "Normal_Runs_Total": int(len(norm_r)),
            })

    return pd.DataFrame(loto_rows)


def main():
    verify_inputs()
    os.makedirs(RESULTS_V2_DIR, exist_ok=True)

    print("=" * 78)
    print("MILESTONE M3 (v2 AUDITED): EVALUASI VALIDITAS, THRESHOLD, FP & LOTO")
    print("=" * 78)

    df_w15 = pd.read_csv(WINDOWS_W15_CSV)
    df_reqs = pd.read_csv(PARSED_REQUESTS_CSV)
    print(f"[+] Dataset W=15 loaded: {len(df_w15):,} windows | {df_w15['run_id'].nunique()} independent runs")

    y_true = df_w15["label"].values
    all_weights = compute_run_balanced_weights(df_w15)

    # 1. Evaluasi Audited 5-Fold GroupKFold (Fixed T=0.50 & Nested Validation Threshold)
    res_14 = run_audited_group_kfold(df_w15, FEATURES_ALL_14, "RF_14_Hybrid", tune_threshold=True)
    res_10 = run_audited_group_kfold(df_w15, FEATURES_BEHAVIOR_10, "RF_10_Behavior", tune_threshold=True)

    pred_crs_913 = (df_w15["scanner_rule_913_hits"].values > 0).astype(int)
    pred_crs_anom5 = (df_w15["max_anomaly_score"].values >= 5).astype(int)

    bal_crs913 = compute_metrics(y_true, pred_crs_913, sample_weight=all_weights)
    raw_crs913 = compute_metrics(y_true, pred_crs_913, sample_weight=None)
    bal_crs5 = compute_metrics(y_true, pred_crs_anom5, sample_weight=all_weights)
    raw_crs5 = compute_metrics(y_true, pred_crs_anom5, sample_weight=None)

    summary_rows = [
        {"Model": "Baseline 1: CRS Rule 913 (Scanner Detection)", "Eval_Mode": "Run-Balanced", "Threshold": "-", **bal_crs913},
        {"Model": "Baseline 2: CRS Full Anomaly Score (>=5)", "Eval_Mode": "Run-Balanced", "Threshold": "-", **bal_crs5},
        {"Model": "RF 14 Fitur Hybrid (T=0.50)", "Eval_Mode": "Run-Balanced", "Threshold": "0.50", **res_14["bal_05"]},
        {"Model": "RF 14 Fitur Hybrid (Nested Val T*)", "Eval_Mode": "Run-Balanced", "Threshold": "Nested-InnerCV", **res_14["bal_nested"]},
        {"Model": "RF 10 Fitur Perilaku (T=0.50 - Ablation)", "Eval_Mode": "Run-Balanced", "Threshold": "0.50", **res_10["bal_05"]},
        {"Model": "RF 10 Fitur Perilaku (Nested Val T*)", "Eval_Mode": "Run-Balanced", "Threshold": "Nested-InnerCV", **res_10["bal_nested"]},
        {"Model": "Baseline 1: CRS Rule 913 (Scanner Detection)", "Eval_Mode": "Raw-Windows", "Threshold": "-", **raw_crs913},
        {"Model": "Baseline 2: CRS Full Anomaly Score (>=5)", "Eval_Mode": "Raw-Windows", "Threshold": "-", **raw_crs5},
        {"Model": "RF 14 Fitur Hybrid (T=0.50)", "Eval_Mode": "Raw-Windows", "Threshold": "0.50", **res_14["raw_05"]},
        {"Model": "RF 14 Fitur Hybrid (Nested Val T*)", "Eval_Mode": "Raw-Windows", "Threshold": "Nested-InnerCV", **res_14["raw_nested"]},
        {"Model": "RF 10 Fitur Perilaku (T=0.50 - Ablation)", "Eval_Mode": "Raw-Windows", "Threshold": "0.50", **res_10["raw_05"]},
        {"Model": "RF 10 Fitur Perilaku (Nested Val T*)", "Eval_Mode": "Raw-Windows", "Threshold": "Nested-InnerCV", **res_10["raw_nested"]},
    ]
    df_summary_v2 = pd.DataFrame(summary_rows)
    df_summary_v2.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_model_comparison.csv"), index=False)

    # Tabel Perbandingan Before (v1) vs After (v2)
    ba_rows = []
    if os.path.exists(V1_COMPARISON_CSV):
        df_v1 = pd.read_csv(V1_COMPARISON_CSV)
        v1_rf14_bal = df_v1[
            (df_v1["Model"].str.contains("14 Fitur")) & (df_v1["Eval_Mode"] == "Run-Balanced")
        ].iloc[0]
        v1_rf10_bal = df_v1[
            (df_v1["Model"].str.contains("10 Fitur")) & (df_v1["Eval_Mode"] == "Run-Balanced")
        ].iloc[0]
        ba_rows = [
            {
                "Metric_Setting": "RF 14 Fitur Hybrid (Run-Balanced, T=0.50)",
                "v1_Accuracy": float(v1_rf14_bal["Accuracy"]),
                "v2_Accuracy": res_14["bal_05"]["Accuracy"],
                "v1_Recall": float(v1_rf14_bal["Recall"]),
                "v2_Recall": res_14["bal_05"]["Recall"],
                "v1_FPR_Reported": float(v1_rf14_bal["FPR"]),
                "v2_FPR_Weighted": res_14["bal_05"]["FPR"],
                "Note": "v1 FPR keliru memakai unweighted confusion_matrix (0.0114); v2 memakai weighted CM",
            },
            {
                "Metric_Setting": "RF 14 Fitur Hybrid (Run-Balanced, Nested Val T*)",
                "v1_Accuracy": float(v1_rf14_bal["Accuracy"]),
                "v2_Accuracy": res_14["bal_nested"]["Accuracy"],
                "v1_Recall": float(v1_rf14_bal["Recall"]),
                "v2_Recall": res_14["bal_nested"]["Recall"],
                "v1_FPR_Reported": float(v1_rf14_bal["FPR"]),
                "v2_FPR_Weighted": res_14["bal_nested"]["FPR"],
                "Note": "Threshold dipilih murni lewat inner 4-fold GroupKFold tanpa melihat test fold",
            },
            {
                "Metric_Setting": "RF 10 Fitur Perilaku (Run-Balanced, T=0.50)",
                "v1_Accuracy": float(v1_rf10_bal["Accuracy"]),
                "v2_Accuracy": res_10["bal_05"]["Accuracy"],
                "v1_Recall": float(v1_rf10_bal["Recall"]),
                "v2_Recall": res_10["bal_05"]["Recall"],
                "v1_FPR_Reported": float(v1_rf10_bal["FPR"]),
                "v2_FPR_Weighted": res_10["bal_05"]["FPR"],
                "Note": "v1 FPR keliru memakai unweighted CM (0.0114); v2 konsisten dengan sample_weight",
            },
        ]
    df_ba = pd.DataFrame(ba_rows)
    df_ba.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_before_after_comparison.csv"), index=False)

    # 2. Per-Fold Metrics (Fold 1..5 + Mean & Std)
    df_folds_all = pd.concat([res_14["df_folds"], res_10["df_folds"]], ignore_index=True)
    df_folds_all.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_fold_metrics.csv"), index=False)

    # 3. Run-Level Summary
    df_run_summary, df_run_agg = build_run_level_summary(
        df_w15, res_14["oof_pred_05"], res_14["oof_pred_nested"], res_10["oof_pred_05"]
    )
    df_run_summary.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_run_level_summary.csv"), index=False)

    # 4. Threshold Sweep (menggunakan probabilitas OOF 5-Fold GroupKFold sebagai baseline validasi)
    selected_thr_14, df_sweep_14 = select_threshold_on_validation(df_w15, res_14["oof_prob"])
    selected_thr_10, df_sweep_10 = select_threshold_on_validation(df_w15, res_10["oof_prob"])
    df_sweep_14["Feature_Set"] = "14_Fitur_Hybrid"
    df_sweep_10["Feature_Set"] = "10_Fitur_Perilaku"
    df_sweep_all = pd.concat([df_sweep_14, df_sweep_10], ignore_index=True)
    df_sweep_all.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_threshold_sweep.csv"), index=False)

    # 5. False Positive Investigation pada Traffic Normal
    df_fp, df_persona = investigate_false_positives(
        df_w15, res_14["oof_prob"], res_14["oof_pred_05"], res_14["oof_pred_nested"], res_10["oof_prob"]
    )
    df_fp.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_fp_investigation.csv"), index=False)
    df_persona.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_fp_persona_summary.csv"), index=False)

    # 6. Leave-One-Tool-Out (LOTO) Full Evaluation
    df_loto_14 = run_loto_v2(df_w15, FEATURES_ALL_14, "14_Fitur_Hybrid")
    df_loto_10 = run_loto_v2(df_w15, FEATURES_BEHAVIOR_10, "10_Fitur_Perilaku")
    df_loto_v2 = pd.concat([df_loto_14, df_loto_10], ignore_index=True)
    df_loto_v2.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_loto_detailed.csv"), index=False)

    # 7. Window Size Sensitivity (W = 5, 10, 15, 20, 30) dengan FPR weighted & raw konsisten
    win_rows = []
    for w_size in [5, 10, 15, 20, 30]:
        df_w = df_w15 if w_size == 15 else build_windows_for_size(df_reqs, window_size=w_size, step=5)
        r14_w = run_audited_group_kfold(df_w, FEATURES_ALL_14, f"RF14_W{w_size}", tune_threshold=False)
        r10_w = run_audited_group_kfold(df_w, FEATURES_BEHAVIOR_10, f"RF10_W{w_size}", tune_threshold=False)
        win_rows.append({
            "Window_Size_W": w_size,
            "Total_Windows": len(df_w),
            "Runs_Covered": df_w["run_id"].nunique(),
            "RF14_Bal_F1": r14_w["bal_05"]["F1_Score"],
            "RF14_Bal_Recall": r14_w["bal_05"]["Recall"],
            "RF14_Bal_FPR": r14_w["bal_05"]["FPR"],
            "RF14_Raw_FPR": r14_w["raw_05"]["FPR"],
            "RF10_Bal_F1": r10_w["bal_05"]["F1_Score"],
            "RF10_Bal_Recall": r10_w["bal_05"]["Recall"],
            "RF10_Bal_FPR": r10_w["bal_05"]["FPR"],
            "RF10_Raw_FPR": r10_w["raw_05"]["FPR"],
        })
    df_win_v2 = pd.DataFrame(win_rows)
    df_win_v2.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_window_sensitivity.csv"), index=False)

    # 8. Latih Model Final Full Training Set (W=15) & Simpan Metadata Reproducible
    clf_final_14 = make_rf()
    clf_final_14.fit(df_w15[FEATURES_ALL_14].values, y_true, sample_weight=all_weights)

    clf_final_10 = make_rf()
    clf_final_10.fit(df_w15[FEATURES_BEHAVIOR_10].values, y_true, sample_weight=all_weights)

    fi_10_map = dict(zip(FEATURES_BEHAVIOR_10, clf_final_10.feature_importances_))
    df_fi = pd.DataFrame({
        "Feature": FEATURES_ALL_14,
        "Group": (
            ["G1_Request"] * len(FEATURES_GROUP_1)
            + ["G2_Temporal_Window"] * len(FEATURES_GROUP_2)
            + ["G3_CRS_Signature"] * len(FEATURES_GROUP_3)
        ),
        "Importance_14_Hybrid": clf_final_14.feature_importances_,
        "Importance_10_Behavior": [fi_10_map.get(f, 0.0) for f in FEATURES_ALL_14],
    }).sort_values("Importance_14_Hybrid", ascending=False)
    df_fi.to_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_feature_importance.csv"), index=False)

    lib_versions = {
        "python": platform.python_version(),
        "scikit_learn": sklearn.__version__,
        "pandas": pd.__version__,
        "numpy": np.__version__,
        "joblib": joblib.__version__,
    }
    trained_at = datetime.now(timezone.utc).isoformat()

    model_14_path = os.path.join(RESULTS_V2_DIR, "rf_hybrid_waf_w15_full14_v2.joblib")
    model_10_path = os.path.join(RESULTS_V2_DIR, "rf_hybrid_waf_w15_behavior10_v2.joblib")

    joblib.dump({
        "model": clf_final_14,
        "features": FEATURES_ALL_14,
        "window_size": 15,
        "selected_threshold": selected_thr_14,
        "hyperparameters": RF_HYPERPARAMS,
        "library_versions": lib_versions,
        "trained_at_utc": trained_at,
        "eval_summary": {
            "groupkfold_bal_t05": res_14["bal_05"],
            "groupkfold_bal_nested": res_14["bal_nested"],
            "groupkfold_raw_t05": res_14["raw_05"],
        },
    }, model_14_path)

    joblib.dump({
        "model": clf_final_10,
        "features": FEATURES_BEHAVIOR_10,
        "window_size": 15,
        "selected_threshold": selected_thr_10,
        "hyperparameters": RF_HYPERPARAMS,
        "library_versions": lib_versions,
        "trained_at_utc": trained_at,
        "eval_summary": {
            "groupkfold_bal_t05": res_10["bal_05"],
            "groupkfold_bal_nested": res_10["bal_nested"],
            "groupkfold_raw_t05": res_10["raw_05"],
        },
    }, model_10_path)

    metadata = {
        "model_version": "M3_v2_audited",
        "trained_at_utc": trained_at,
        "training_scope": "Full W=15 dataset with run_id-balanced sample_weight (bukan model dari test fold)",
        "dataset_summary": {
            "total_windows_w15": int(len(df_w15)),
            "normal_windows": int((df_w15["label"] == 0).sum()),
            "scanning_windows": int((df_w15["label"] == 1).sum()),
            "total_runs": int(df_w15["run_id"].nunique()),
            "normal_runs": int(df_w15[df_w15["label"] == 0]["run_id"].nunique()),
            "scanning_runs": int(df_w15[df_w15["label"] == 1]["run_id"].nunique()),
        },
        "feature_order_14_hybrid": FEATURES_ALL_14,
        "feature_order_10_behavior": FEATURES_BEHAVIOR_10,
        "window_size": 15,
        "window_step_offline": 5,
        "selected_threshold_14_hybrid": selected_thr_14,
        "selected_threshold_10_behavior": selected_thr_10,
        "nested_fold_thresholds_14": res_14["df_folds"][
            res_14["df_folds"]["Fold"].str.startswith("Fold_")
        ]["Inner_Val_Threshold"].tolist(),
        "hyperparameters": RF_HYPERPARAMS,
        "library_versions": lib_versions,
        "staging_compatibility_note": (
            "Model diekspor di scikit-learn "
            + sklearn.__version__
            + ". Sebelum deploy produksi ke server Ubuntu (scikit-learn 1.7.2), jalankan train_evaluate_m3_v2.py langsung di Python server agar versi pickle identik dan bebas InconsistentVersionWarning."
        ),
        "metrics_summary_run_balanced": {
            "rf14_t05": res_14["bal_05"],
            "rf14_nested": res_14["bal_nested"],
            "rf10_t05": res_10["bal_05"],
            "crs_913": bal_crs913,
            "crs_anom5": bal_crs5,
        },
    }
    meta_path = os.path.join(RESULTS_V2_DIR, "model_metadata_v2.json")
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    # Ringkasan Console Output
    print("\n--- BEFORE vs AFTER PERBAIKAN (RUN-BALANCED GROUPKFOLD) ---")
    if not df_ba.empty:
        print(df_ba.to_string(index=False, float_format=lambda x: f"{x:.4f}"))

    print("\n--- RINGKASAN PER FOLD (RF 14 FITUR HYBRID) ---")
    print(res_14["df_folds"][
        ["Fold", "Test_Runs_Normal", "Test_Runs_Scanning", "Scan_Runs_Detected", "Normal_Runs_FP", "Inner_Val_Threshold", "Bal_Accuracy", "Bal_Recall", "Bal_FPR", "Raw_FPR", "Bal_F1"]
    ].to_string(index=False, float_format=lambda x: f"{x:.4f}"))

    print("\n--- INVESTIGASI FALSE POSITIVE PER PERSONA NORMAL ---")
    print(df_persona.to_string(index=False))
    if not df_fp.empty:
        print("\nDetail Window FP:")
        print(df_fp[["run_id", "variation", "window_start_idx", "rf14_prob", "rf14_pred_05", "rf14_pred_nested", "error_404_ratio", "request_rate_per_sec", "Top_Contributing_Features"]].to_string(index=False))

    print("\n--- THRESHOLD SWEEP (14 FITUR HYBRID) ---")
    print(df_sweep_14[
        ["Threshold", "Bal_Recall", "Bal_Precision", "Bal_F1", "Bal_FPR", "Raw_FPR", "Scan_Runs_Detected", "Normal_Runs_FP"]
    ].to_string(index=False, float_format=lambda x: f"{x:.4f}"))

    print("\n--- LEAVE-ONE-TOOL-OUT (LOTO) LENGKAP ---")
    print(df_loto_v2[
        ["Feature_Set", "Heldout_Tool", "Threshold_Mode", "Threshold_Value", "Bal_Recall", "Recall_default", "Recall_ua", "Recall_slow", "Recall_ua_slow", "Bal_FPR_Normal", "Raw_FPR_Normal", "Scan_Runs_Detected", "Normal_Runs_FP"]
    ].to_string(index=False, float_format=lambda x: f"{x:.4f}"))

    print("\n" + "=" * 78)
    print(f"[DONE] Seluruh artefak & laporan v2 tersimpan di: {RESULTS_V2_DIR}")
    print(f"Selected Threshold 14-Fitur: {selected_thr_14} | 10-Fitur: {selected_thr_10}")
    print("=" * 78)


if __name__ == "__main__":
    main()
