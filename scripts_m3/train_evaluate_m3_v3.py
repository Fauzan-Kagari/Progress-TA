#!/usr/bin/env python3
"""
Milestone M3 (v3 — Validasi Eksternal Dataset Sekunder):
Hybrid WAF (ModSecurity + Random Forest) — Platform Rolepath

Menjawab masukan dosen pembimbing:
1. Validasi eksternal lintas-server menggunakan AIT Log Data Set V2 (russellmitchell):
   - Log Apache nyata dari server lain (intranet, cloud, mail)
   - Scanner baru yang belum pernah ada di Rolepath: dirb & wpscan
   - Ekstraksi 10 Fitur Perilaku identik dengan pipeline Rolepath (sliding window W=15, step=5)
2. Perbandingan 4 skenario evaluasi:
   - Rolepath Only (5-Fold GroupKFold)
   - Zero-Shot Cross-Dataset (Latih: Rolepath -> Uji: AIT)
   - AIT Only (5-Fold GroupKFold)
   - Gabungan Rolepath + AIT (5-Fold GroupKFold) -> Ekspor model baru v3 (.joblib)
3. Uji pelengkap anomali HTTP pada CSIC 2010 (61.065 request, fitur isi request).

Semua keluaran disimpan terpisah di folder `results_m3_v3/` (tidak menimpa `results_m3_v2/`).
"""
import csv
import glob
import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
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
from sklearn.model_selection import GroupKFold, StratifiedKFold

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROLEPATH_W15_CSV = os.path.join(BASE_DIR, "dataset_m2", "window_features_w15.csv")
AIT_DIR = os.path.join(BASE_DIR, "russellmitchell_no-pcaps")
CSIC_CSV = os.path.join(BASE_DIR, "archive", "csic_database.csv")
OUT_DIR = os.path.join(BASE_DIR, "results_m3_v3")
os.makedirs(OUT_DIR, exist_ok=True)

# Exact same patterns & feature definitions as scripts_m2/parse_logs.py and scripts_m3/train_evaluate_m3_v2.py
SENSITIVE_PATTERNS = re.compile(
    r"(\.env|\.git|\.sql|\.bak|\.zip|wp-admin|wp-login|phpmyadmin|/admin|/config|etc/passwd|\.\./)",
    re.IGNORECASE,
)

FEATURES_BEHAVIOR_10 = [
    "mean_num_params",
    "max_payload_len",
    "mean_payload_len",
    "sensitive_path_ratio",
    "unique_endpoints",
    "error_404_ratio",
    "error_total_ratio",
    "request_rate_per_sec",
    "mean_interval",
    "std_interval",
]

RF_HYPERPARAMS = {
    "n_estimators": 200,
    "max_depth": 12,
    "min_samples_leaf": 2,
    "random_state": 42,
    "n_jobs": -1,
}

APACHE_LOG_RE = re.compile(
    r'^(?:\S+\s+)?(?P<ip>\d+\.\d+\.\d+\.\d+|::1|[0-9a-fA-F:]+)\s+\S+\s+\S+\s+'
    r'\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)


def parse_apache_ts(ts_str):
    try:
        dt = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        return dt.timestamp()
    except Exception:
        return 0.0


def load_ait_labels(label_file):
    """Map 1-indexed line number -> set of labels from AIT JSONL label file."""
    line_labels = {}
    if not os.path.exists(label_file):
        return line_labels
    with open(label_file, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
                line_labels[int(obj["line"])] = set(obj.get("labels", []))
            except Exception:
                continue
    return line_labels


def parse_ait_apache_logs():
    """Parse Apache access logs from AIT russellmitchell (intranet + cloud + mail)."""
    label_path = os.path.join(
        AIT_DIR, "labels", "intranet_server", "logs", "apache2",
        "intranet.smith.russellmitchell.com-access.log.2"
    )
    intranet_log2_labels = load_ait_labels(label_path)

    log_specs = [
        ("intranet", os.path.join(AIT_DIR, "gather", "intranet_server", "logs", "apache2", "intranet.smith.russellmitchell.com-access.log.*")),
        ("cloud", os.path.join(AIT_DIR, "gather", "webserver", "logs", "apache2", "cloud.smith.russellmitchell.com-access.log.*")),
        ("mail", os.path.join(AIT_DIR, "gather", "webserver", "logs", "apache2", "mail.smith.russellmitchell.com-access.log.*")),
    ]

    records = []
    scan_tags = {"dirb", "wpscan", "service_scan"}
    post_exploit_tags = {"webshell_upload", "webshell_cmd", "escalate"}

    for source_name, pattern in log_specs:
        for path in sorted(glob.glob(pattern)):
            fname = os.path.basename(path)
            is_labeled_file = (fname == "intranet.smith.russellmitchell.com-access.log.2")
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line_no, line in enumerate(f, start=1):
                    m = APACHE_LOG_RE.match(line)
                    if not m:
                        continue
                    ip = m.group("ip")
                    ts = parse_apache_ts(m.group("ts"))
                    uri = m.group("uri")
                    status = int(m.group("status"))

                    lbls = intranet_log2_labels.get(line_no, set()) if is_labeled_file else set()
                    # Exclude pure post-exploitation lines so scanning class stays pure reconnaissance
                    if (lbls & post_exploit_tags) and not (lbls & scan_tags):
                        continue

                    if lbls & scan_tags:
                        label = 1
                        label_name = "scanning"
                        if "dirb" in lbls:
                            tool = "ait_dirb"
                        elif "wpscan" in lbls:
                            tool = "ait_wpscan"
                        else:
                            tool = "ait_service_scan"
                    else:
                        label = 0
                        label_name = "normal"
                        tool = f"ait_{source_name}_normal"

                    parsed_uri = urlparse(uri)
                    req_path = parsed_uri.path or "/"
                    query = parsed_uri.query or ""
                    num_params = len(parse_qs(query, keep_blank_values=True))
                    payload_len = len(query)
                    is_sens = 1 if SENSITIVE_PATTERNS.search(uri) else 0

                    records.append({
                        "source_file": f"{source_name}_{fname}",
                        "seq_idx": line_no,
                        "client_ip": ip,
                        "timestamp": ts,
                        "path": req_path,
                        "num_params": num_params,
                        "payload_len": payload_len,
                        "is_sensitive_path": is_sens,
                        "http_code": status,
                        "is_404": 1 if status == 404 else 0,
                        "is_error": 1 if status >= 400 else 0,
                        "label": label,
                        "label_name": label_name,
                        "tool": tool,
                        "variation": "ait_v2",
                    })

    df = pd.DataFrame(records)
    # Create clean session run_id: per (source_file, client_ip, tool), and split very long sessions
    # into 200-request chunks so GroupKFold has many independent groups without mixing windows.
    df = df.sort_values(["source_file", "client_ip", "tool", "timestamp", "seq_idx"]).reset_index(drop=True)
    chunk_ids = []
    for (sf, ip, tool), g in df.groupby(["source_file", "client_ip", "tool"], sort=False):
        n = len(g)
        c = np.arange(n) // 250
        for ci in c:
            chunk_ids.append(f"ait-{tool}-{sf.split('.')[-1]}-{ip}-c{ci}")
    df["run_id"] = chunk_ids
    return df


def build_windows_10(df_reqs, window_size=15, step=5):
    rows = []
    for run_id, df_run in df_reqs.groupby("run_id", sort=False):
        n = len(df_run)
        if n < window_size:
            continue
        df_run = df_run.sort_values(["timestamp", "seq_idx"], kind="mergesort")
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
        all_diffs = np.diff(ts)

        for start in range(0, n - window_size + 1, step):
            end = start + window_size
            diffs = all_diffs[start : end - 1]
            duration = max(float(ts[end - 1] - ts[start]), 0.001)
            rows.append({
                "dataset": "AIT_russellmitchell",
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
            })
    return pd.DataFrame(rows)


def compute_run_balanced_weights(df):
    run_counts = df["run_id"].value_counts()
    w = df["run_id"].map(lambda r: 1.0 / run_counts[r]).values.astype(float)
    y = df["label"].values
    present = [c for c in (0, 1) if (y == c).sum() > 0]
    for c in present:
        mask = y == c
        w[mask] = w[mask] / w[mask].sum()
    return w * len(df) / max(len(present), 1)


def compute_metrics(y_true, y_pred, y_prob=None, sample_weight=None):
    cm_w = confusion_matrix(y_true, y_pred, labels=[0, 1], sample_weight=sample_weight)
    tn_w, fp_w, fn_w, tp_w = cm_w.ravel()
    fpr = float(fp_w / (fp_w + tn_w)) if (fp_w + tn_w) > 0 else 0.0

    cm_raw = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn_r, fp_r, fn_r, tp_r = cm_raw.ravel()

    auc = None
    if y_prob is not None and len(np.unique(y_true)) == 2:
        auc = float(roc_auc_score(y_true, y_prob, sample_weight=sample_weight))

    return {
        "Accuracy": float(accuracy_score(y_true, y_pred, sample_weight=sample_weight)),
        "Precision": float(precision_score(y_true, y_pred, sample_weight=sample_weight, zero_division=0)),
        "Recall": float(recall_score(y_true, y_pred, sample_weight=sample_weight, zero_division=0)),
        "F1_Score": float(f1_score(y_true, y_pred, sample_weight=sample_weight, zero_division=0)),
        "FPR": fpr,
        "ROC_AUC": auc,
        "TP_Raw": int(tp_r),
        "TN_Raw": int(tn_r),
        "FP_Raw": int(fp_r),
        "FN_Raw": int(fn_r),
    }


def eval_group_kfold(df, threshold=0.50):
    X = df[FEATURES_BEHAVIOR_10].values
    y = df["label"].values
    groups = df["run_id"].values
    w = compute_run_balanced_weights(df)

    gkf = GroupKFold(n_splits=5)
    oof_prob = np.zeros(len(df), dtype=float)
    for tr_idx, te_idx in gkf.split(X, y, groups):
        clf = RandomForestClassifier(**RF_HYPERPARAMS)
        clf.fit(X[tr_idx], y[tr_idx], sample_weight=w[tr_idx])
        oof_prob[te_idx] = clf.predict_proba(X[te_idx])[:, 1]

    y_pred = (oof_prob >= threshold).astype(int)
    m_bal = compute_metrics(y, y_pred, oof_prob, sample_weight=w)
    m_raw = compute_metrics(y, y_pred, oof_prob, sample_weight=None)
    return oof_prob, m_bal, m_raw


def evaluate_csic2010():
    """Supplementary evaluation on CSIC 2010 (61,065 HTTP requests) using request-level features."""
    rows = []
    with open(CSIC_CSV, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for r in reader:
            lbl_str = (r.get("") or "").strip().lower()
            if lbl_str not in ("normal", "anomalous"):
                continue
            label = 1 if lbl_str == "anomalous" else 0
            method = (r.get("Method") or "GET").strip().upper()
            url_raw = (r.get("URL") or "").strip().split(" ")[0]
            content = (r.get("content") or "").strip()
            parsed = urlparse(url_raw)
            query = parsed.query or ""
            num_params = len(parse_qs(query, keep_blank_values=True))
            if content and "=" in content:
                num_params += len(parse_qs(content, keep_blank_values=True))
            payload_len = len(query) + len(content)
            is_sens = 1 if SENSITIVE_PATTERNS.search(url_raw) else 0
            url_len = len(url_raw)
            special_chars = sum(1 for ch in (query + content) if ch in "'\"<>()%;--")
            rows.append((num_params, payload_len, is_sens, url_len, special_chars, 1 if method == "POST" else 0, label))

    df = pd.DataFrame(
        rows,
        columns=["num_params", "payload_len", "is_sensitive_path", "url_len", "special_chars", "is_post", "label"],
    )
    results = []
    for name, cols in [
        ("CSIC 2010 — 3 Fitur Group-1 Murni (num_params, payload_len, sensitive_path)", ["num_params", "payload_len", "is_sensitive_path"]),
        ("CSIC 2010 — 6 Fitur Request Lengkap (+url_len, special_chars, is_post)", ["num_params", "payload_len", "is_sensitive_path", "url_len", "special_chars", "is_post"]),
    ]:
        X = df[cols].values
        y = df["label"].values
        skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        oof_prob = np.zeros(len(df), dtype=float)
        for tr, te in skf.split(X, y):
            clf = RandomForestClassifier(**RF_HYPERPARAMS)
            clf.fit(X[tr], y[tr])
            oof_prob[te] = clf.predict_proba(X[te])[:, 1]
        y_pred = (oof_prob >= 0.50).astype(int)
        m = compute_metrics(y, y_pred, oof_prob, sample_weight=None)
        m["Scenario"] = name
        m["Total_Samples"] = len(df)
        results.append(m)
    return df, pd.DataFrame(results)


def make_comparison_chart(df_comp):
    NAVY = "#303870"; SLATE = "#525C91"; TEAL = "#1D6F63"; GRID = "#E6DDCC"
    fig, ax = plt.subplots(figsize=(10.5, 5.2))
    labels = df_comp["Short_Label"].tolist()
    rec = [v * 100 for v in df_comp["Bal_Recall"]]
    f1 = [v * 100 for v in df_comp["Bal_F1"]]
    x = np.arange(len(labels))
    w = 0.34
    b1 = ax.bar(x - w / 2 - 0.02, rec, width=w, color=TEAL, label="Recall (Run-Balanced)")
    b2 = ax.bar(x + w / 2 + 0.02, f1, width=w, color=NAVY, label="F1-Score (Run-Balanced)")
    for bars, col in ((b1, TEAL), (b2, NAVY)):
        for bar in bars:
            h = bar.get_height()
            txt_v = "100%" if h >= 99.995 else f"{h:.2f}%".replace(".", ",")
            ax.text(bar.get_x() + bar.get_width() / 2, h + 1.8, txt_v,
                    ha="center", va="bottom", fontsize=8.8, fontweight="bold", color=col)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=10.5, fontweight="bold", color=NAVY)
    ax.set_ylim(0, 116)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_ylabel("Persentase (%)", fontsize=11, color=SLATE)
    ax.set_title("Evaluasi Lintas-Dataset: Rolepath (Primer) vs AIT russellmitchell (Sekunder)", fontsize=13, fontweight="bold", color=NAVY, pad=28)
    ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False); ax.spines["left"].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="y", color=GRID, lw=0.8); ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="upper left", bbox_to_anchor=(0.0, 1.09), ncol=2, fontsize=10.5)
    plt.tight_layout()
    out_png = os.path.join(OUT_DIR, "m3_v3_cross_dataset_comparison.png")
    fig.savefig(out_png, dpi=300, facecolor="white")
    plt.close(fig)
    return out_png


def main():
    print("=== M3 v3: Validasi Eksternal Dataset Sekunder (AIT + CSIC 2010) ===")
    # 1. Load Rolepath primary windows
    df_rp = pd.read_csv(ROLEPATH_W15_CSV)
    df_rp["dataset"] = "Rolepath_Staging"
    print(f"[Rolepath] Windows: {len(df_rp)} | Runs: {df_rp['run_id'].nunique()} | Normal: {(df_rp['label']==0).sum()} | Scan: {(df_rp['label']==1).sum()}")

    # 2. Parse & window AIT russellmitchell
    print("[AIT] Parsing Apache access logs & labels...")
    df_ait_reqs = parse_ait_apache_logs()
    df_ait = build_windows_10(df_ait_reqs, window_size=15, step=5)
    df_ait.to_csv(os.path.join(OUT_DIR, "ait_windows_w15.csv"), index=False)
    print(f"[AIT] Parsed requests: {len(df_ait_reqs)} | Windows (W=15): {len(df_ait)} | Runs: {df_ait['run_id'].nunique()}")
    print("[AIT] Windows by tool:\n", df_ait["tool"].value_counts().to_string())

    # 3. Evaluate 4 core scenarios on 10 Behavior Features
    summary_rows = []

    # 3a. Rolepath Only (5-Fold GroupKFold)
    _, rp_bal, rp_raw = eval_group_kfold(df_rp, threshold=0.50)
    summary_rows.append({
        "Scenario": "1. Primer Rolepath Saja (5-Fold GroupKFold, T=0.50)",
        "Short_Label": "Rolepath Saja\n(5-Fold CV)",
        "Train_Data": "Rolepath", "Test_Data": "Rolepath (OOF)", "Threshold": 0.50,
        "Bal_Accuracy": rp_bal["Accuracy"], "Bal_Precision": rp_bal["Precision"],
        "Bal_Recall": rp_bal["Recall"], "Bal_F1": rp_bal["F1_Score"], "Bal_FPR": rp_bal["FPR"],
        "Bal_ROC_AUC": rp_bal["ROC_AUC"], "Raw_Recall": rp_raw["Recall"], "Raw_F1": rp_raw["F1_Score"],
        "Raw_FPR": rp_raw["FPR"], "TP_Raw": rp_raw["TP_Raw"], "TN_Raw": rp_raw["TN_Raw"],
        "FP_Raw": rp_raw["FP_Raw"], "FN_Raw": rp_raw["FN_Raw"],
    })

    # 3b. Zero-Shot Cross-Dataset: Train Rolepath ONLY -> Test AIT
    clf_rp = RandomForestClassifier(**RF_HYPERPARAMS)
    w_rp = compute_run_balanced_weights(df_rp)
    clf_rp.fit(df_rp[FEATURES_BEHAVIOR_10].values, df_rp["label"].values, sample_weight=w_rp)

    ait_prob_zs = clf_rp.predict_proba(df_ait[FEATURES_BEHAVIOR_10].values)[:, 1]
    w_ait = compute_run_balanced_weights(df_ait)
    for thr, short_lbl in [(0.50, "Zero-Shot\nRP → AIT\n(T=0,50)"), (0.65, "Zero-Shot\nRP → AIT\n(T=0,65)")]:
        pred_zs = (ait_prob_zs >= thr).astype(int)
        zs_bal = compute_metrics(df_ait["label"].values, pred_zs, ait_prob_zs, sample_weight=w_ait)
        zs_raw = compute_metrics(df_ait["label"].values, pred_zs, ait_prob_zs, sample_weight=None)
        summary_rows.append({
            "Scenario": f"2. Zero-Shot Lintas-Server (Latih Rolepath -> Uji AIT, T={thr:.2f})",
            "Short_Label": short_lbl,
            "Train_Data": "Rolepath Only", "Test_Data": "AIT russellmitchell", "Threshold": thr,
            "Bal_Accuracy": zs_bal["Accuracy"], "Bal_Precision": zs_bal["Precision"],
            "Bal_Recall": zs_bal["Recall"], "Bal_F1": zs_bal["F1_Score"], "Bal_FPR": zs_bal["FPR"],
            "Bal_ROC_AUC": zs_bal["ROC_AUC"], "Raw_Recall": zs_raw["Recall"], "Raw_F1": zs_raw["F1_Score"],
            "Raw_FPR": zs_raw["FPR"], "TP_Raw": zs_raw["TP_Raw"], "TN_Raw": zs_raw["TN_Raw"],
            "FP_Raw": zs_raw["FP_Raw"], "FN_Raw": zs_raw["FN_Raw"],
        })

    # Zero-shot breakdown per AIT tool
    ait_tool_rows = []
    for tool_name, g in df_ait.groupby("tool"):
        idx = g.index.values
        probs = ait_prob_zs[idx]
        lbl = int(g["label"].iloc[0])
        for thr in (0.50, 0.65):
            preds = (probs >= thr).astype(int)
            rate = float((preds == 1).mean())
            ait_tool_rows.append({
                "AIT_Tool": tool_name, "True_Label": "scanning" if lbl == 1 else "normal",
                "Windows": len(g), "Threshold": thr,
                "Predicted_Scan_Rate": rate,
                "Correct_Rate": rate if lbl == 1 else (1.0 - rate),
                "Mean_Prob": float(probs.mean()),
            })
    df_ait_tools = pd.DataFrame(ait_tool_rows)
    df_ait_tools.to_csv(os.path.join(OUT_DIR, "m3_v3_ait_zeroshot_by_tool.csv"), index=False)

    # 3c. AIT Only (5-Fold GroupKFold)
    _, ait_bal, ait_raw = eval_group_kfold(df_ait, threshold=0.50)
    summary_rows.append({
        "Scenario": "3. Sekunder AIT Saja (5-Fold GroupKFold, T=0.50)",
        "Short_Label": "AIT Saja\n(5-Fold CV)",
        "Train_Data": "AIT", "Test_Data": "AIT (OOF)", "Threshold": 0.50,
        "Bal_Accuracy": ait_bal["Accuracy"], "Bal_Precision": ait_bal["Precision"],
        "Bal_Recall": ait_bal["Recall"], "Bal_F1": ait_bal["F1_Score"], "Bal_FPR": ait_bal["FPR"],
        "Bal_ROC_AUC": ait_bal["ROC_AUC"], "Raw_Recall": ait_raw["Recall"], "Raw_F1": ait_raw["F1_Score"],
        "Raw_FPR": ait_raw["FPR"], "TP_Raw": ait_raw["TP_Raw"], "TN_Raw": ait_raw["TN_Raw"],
        "FP_Raw": ait_raw["FP_Raw"], "FN_Raw": ait_raw["FN_Raw"],
    })

    # 3d. Combined Rolepath + AIT (5-Fold GroupKFold)
    common_cols = ["dataset", "run_id", "label", "label_name", "tool", "variation", "window_start_idx"] + FEATURES_BEHAVIOR_10
    df_comb = pd.concat([df_rp[common_cols], df_ait[common_cols]], ignore_index=True)
    comb_oof_prob, comb_bal_05, comb_raw_05 = eval_group_kfold(df_comb, threshold=0.50)
    w_comb = compute_run_balanced_weights(df_comb)

    # Threshold sweep on combined OOF
    sweep_rows = []
    for thr in [round(0.30 + 0.05 * k, 2) for k in range(13)]:
        pr = (comb_oof_prob >= thr).astype(int)
        mb = compute_metrics(df_comb["label"].values, pr, comb_oof_prob, sample_weight=w_comb)
        mr = compute_metrics(df_comb["label"].values, pr, comb_oof_prob, sample_weight=None)
        sweep_rows.append({
            "Threshold": thr, "Bal_Accuracy": mb["Accuracy"], "Bal_Precision": mb["Precision"],
            "Bal_Recall": mb["Recall"], "Bal_F1": mb["F1_Score"], "Bal_FPR": mb["FPR"],
            "Raw_F1": mr["F1_Score"], "Raw_FPR": mr["FPR"], "FP_Raw": mr["FP_Raw"], "FN_Raw": mr["FN_Raw"],
        })
    df_sweep = pd.DataFrame(sweep_rows)
    df_sweep.to_csv(os.path.join(OUT_DIR, "m3_v3_combined_threshold_sweep.csv"), index=False)

    # Pick T=0.65 as well on combined
    pr_065 = (comb_oof_prob >= 0.65).astype(int)
    comb_bal_65 = compute_metrics(df_comb["label"].values, pr_065, comb_oof_prob, sample_weight=w_comb)
    comb_raw_65 = compute_metrics(df_comb["label"].values, pr_065, comb_oof_prob, sample_weight=None)

    summary_rows.append({
        "Scenario": "4. Gabungan Rolepath + AIT (5-Fold GroupKFold, T=0.50)",
        "Short_Label": "Gabungan\nRP + AIT\n(T=0,50)",
        "Train_Data": "Rolepath + AIT", "Test_Data": "Rolepath + AIT (OOF)", "Threshold": 0.50,
        "Bal_Accuracy": comb_bal_05["Accuracy"], "Bal_Precision": comb_bal_05["Precision"],
        "Bal_Recall": comb_bal_05["Recall"], "Bal_F1": comb_bal_05["F1_Score"], "Bal_FPR": comb_bal_05["FPR"],
        "Bal_ROC_AUC": comb_bal_05["ROC_AUC"], "Raw_Recall": comb_raw_05["Recall"], "Raw_F1": comb_raw_05["F1_Score"],
        "Raw_FPR": comb_raw_05["FPR"], "TP_Raw": comb_raw_05["TP_Raw"], "TN_Raw": comb_raw_05["TN_Raw"],
        "FP_Raw": comb_raw_05["FP_Raw"], "FN_Raw": comb_raw_05["FN_Raw"],
    })
    summary_rows.append({
        "Scenario": "5. Gabungan Rolepath + AIT (5-Fold GroupKFold, T=0.65)",
        "Short_Label": "Gabungan\nRP + AIT\n(T=0,65)",
        "Train_Data": "Rolepath + AIT", "Test_Data": "Rolepath + AIT (OOF)", "Threshold": 0.65,
        "Bal_Accuracy": comb_bal_65["Accuracy"], "Bal_Precision": comb_bal_65["Precision"],
        "Bal_Recall": comb_bal_65["Recall"], "Bal_F1": comb_bal_65["F1_Score"], "Bal_FPR": comb_bal_65["FPR"],
        "Bal_ROC_AUC": comb_bal_65["ROC_AUC"], "Raw_Recall": comb_raw_65["Recall"], "Raw_F1": comb_raw_65["F1_Score"],
        "Raw_FPR": comb_raw_65["FPR"], "TP_Raw": comb_raw_65["TP_Raw"], "TN_Raw": comb_raw_65["TN_Raw"],
        "FP_Raw": comb_raw_65["FP_Raw"], "FN_Raw": comb_raw_65["FN_Raw"],
    })

    df_comp = pd.DataFrame(summary_rows)
    df_comp.to_csv(os.path.join(OUT_DIR, "m3_v3_cross_dataset_comparison.csv"), index=False)

    # Train final combined model v3 & export .joblib
    clf_comb = RandomForestClassifier(**RF_HYPERPARAMS)
    clf_comb.fit(df_comb[FEATURES_BEHAVIOR_10].values, df_comb["label"].values, sample_weight=w_comb)
    model_path = os.path.join(OUT_DIR, "rf_hybrid_waf_w15_behavior10_combined_v3.joblib")
    joblib.dump(clf_comb, model_path)

    # 4. Supplementary CSIC 2010 evaluation
    print("[CSIC 2010] Evaluating 61,065 HTTP requests...")
    _, df_csic_res = evaluate_csic2010()
    df_csic_res.to_csv(os.path.join(OUT_DIR, "m3_v3_csic2010_evaluation.csv"), index=False)

    # 5. Chart
    chart_path = make_comparison_chart(df_comp)

    # 6. Metadata JSON
    meta = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "features_10_behavior": FEATURES_BEHAVIOR_10,
        "rf_hyperparams": RF_HYPERPARAMS,
        "datasets": {
            "primary_rolepath": {"windows": int(len(df_rp)), "runs": int(df_rp["run_id"].nunique())},
            "secondary_ait_russellmitchell": {
                "parsed_requests": int(len(df_ait_reqs)),
                "windows": int(len(df_ait)),
                "runs": int(df_ait["run_id"].nunique()),
                "normal_windows": int((df_ait["label"] == 0).sum()),
                "scanning_windows": int((df_ait["label"] == 1).sum()),
                "tools": df_ait["tool"].value_counts().to_dict(),
            },
            "secondary_csic_2010": {"requests": 61065, "normal": 36000, "anomalous": 25065},
        },
        "model_v3_path": model_path,
        "chart_path": chart_path,
    }
    with open(os.path.join(OUT_DIR, "model_metadata_v3.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    print("\n=== RINGKASAN HASIL LINTAS-DATASET (10 FITUR PERILAKU) ===")
    cols_show = ["Scenario", "Bal_Accuracy", "Bal_Precision", "Bal_Recall", "Bal_F1", "Bal_FPR", "FP_Raw", "FN_Raw"]
    print(df_comp[cols_show].to_string(index=False))
    print("\n=== ZERO-SHOT PER TOOL AIT ===")
    print(df_ait_tools.to_string(index=False))
    print("\n=== RINGKASAN CSIC 2010 (61.065 REQUEST HTTP) ===")
    print(df_csic_res[["Scenario", "Accuracy", "Precision", "Recall", "F1_Score", "FPR", "ROC_AUC"]].to_string(index=False))
    print("\nSelesai! Semua output tersimpan di:", OUT_DIR)


if __name__ == "__main__":
    main()
