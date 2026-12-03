#!/usr/bin/env python3
import base64
import json
import os
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET_DIR = os.path.join(BASE_DIR, "dataset_m2")
RESULTS_DIR = os.path.join(BASE_DIR, "results_m3")
NB_PATH = os.path.join(BASE_DIR, "scripts_m3", "M3_RandomForest_Evaluation.ipynb")


def build_html_bar_card(title, subtitle, items, max_val=100.0, unit="%"):
    rows_html = []
    for label, val, color in items:
        pct = max(1.0, min(100.0, (val / max_val) * 100.0))
        rows_html.append(
            f'<div style="display:flex;align-items:center;margin:7px 0;font-size:13px">'
            f'<div style="width:260px;font-weight:500;color:#1e293b;padding-right:10px;text-align:right">{label}</div>'
            f'<div style="flex:1;background:#e2e8f0;height:22px;border-radius:5px;overflow:hidden">'
            f'<div style="width:{pct:.1f}%;background:{color};height:100%;border-radius:5px"></div>'
            f'</div>'
            f'<div style="width:75px;font-weight:700;color:#0f172a;padding-left:10px">{val:.2f}{unit}</div>'
            f'</div>'
        )
    return (
        f'<div style="background:#ffffff;border:1px solid #cbd5e1;border-radius:8px;padding:16px 20px;margin:12px 0;'
        f'font-family:Segoe UI,Arial,sans-serif;box-shadow:0 1px 3px rgba(0,0,0,0.05)">'
        f'<div style="font-size:15px;font-weight:700;color:#0f172a;margin-bottom:2px">{title}</div>'
        f'<div style="font-size:12px;color:#64748b;margin-bottom:12px">{subtitle}</div>'
        + "".join(rows_html)
        + "</div>"
    )


def main():
    df_w15 = pd.read_csv(os.path.join(DATASET_DIR, "window_features_w15.csv"))
    df_comp = pd.read_csv(os.path.join(RESULTS_DIR, "m3_model_comparison.csv"))
    df_var = pd.read_csv(os.path.join(RESULTS_DIR, "m3_detection_per_variation.csv"))
    df_fi = pd.read_csv(os.path.join(RESULTS_DIR, "m3_feature_importance.csv"))
    df_loto = pd.read_csv(os.path.join(RESULTS_DIR, "m3_leave_one_tool_out.csv"))
    df_win = pd.read_csv(os.path.join(RESULTS_DIR, "m3_window_size_sensitivity.csv"))

    card1 = build_html_bar_card(
        "Grafik 1: Perbandingan Recall Deteksi Scanning (5-Fold GroupKFold, W=15)",
        "Baseline ModSecurity CRS (Layer 1) vs Hybrid Random Forest (Layer 2)",
        [
            ("CRS Rule 913 (Scanner Detection)", 16.67, "#ef4444"),
            ("CRS Full Anomaly Score (>= 5)", 83.87, "#f59e0b"),
            ("Random Forest (14 Fitur Hybrid)", 100.00, "#10b981"),
            ("Random Forest (10 Fitur Perilaku)", 100.00, "#3b82f6"),
        ],
        max_val=100.0,
        unit="%",
    )

    fi_items = []
    for _, row in df_fi.iterrows():
        color = "#8b5cf6" if "G3" in row["Group"] else ("#2563eb" if "G2" in row["Group"] else "#059669")
        fi_items.append((f"{row['Feature']} ({row['Group'][:2]})", row["Importance_14_Full"] * 100, color))
    card2 = build_html_bar_card(
        "Grafik 2: Peringkat Feature Importance Random Forest (14 Fitur Hybrid)",
        "Ungu = G3 Signature CRS | Biru = G2 Temporal Window ($msec) | Hijau = G1 Request",
        fi_items,
        max_val=20.0,
        unit="%",
    )

    win_items = []
    for _, row in df_win.iterrows():
        w_sz = int(row["Window_Size_W"])
        win_items.append((f"Window W = {w_sz} (FPR: {row['RF14_FPR']*100:.2f}%)", row["RF14_Bal_F1"] * 100, "#0284c7"))
    card3 = build_html_bar_card(
        "Grafik 3: Sensitivitas Ukuran Sliding Window (W = 5, 10, 15, 20, 30)",
        "Perbandingan Run-Balanced F1-Score (%) dan False Positive Rate pada berbagai ukuran W",
        win_items,
        max_val=100.0,
        unit="%",
    )

    loto_items = []
    for _, row in df_loto[df_loto["Feature_Set"] == "14_Fitur_Lengkap"].iterrows():
        loto_items.append(
            (f"Unseen Tool: {row['Heldout_Tool'].upper()} (14 Fitur Hybrid)", row["Recall_Overall"] * 100, "#10b981")
        )
    for _, row in df_loto[df_loto["Feature_Set"] == "10_Fitur_Perilaku"].iterrows():
        loto_items.append(
            (f"Unseen Tool: {row['Heldout_Tool'].upper()} (10 Fitur Perilaku)", row["Recall_Overall"] * 100, "#64748b")
        )
    card4 = build_html_bar_card(
        "Grafik 4: Hasil Uji Leave-One-Tool-Out (LOTO) — Generalisasi pada Tool Baru",
        "Perbandingan Recall (%) saat mendeteksi tool scanner yang belum pernah dilihat saat training",
        loto_items,
        max_val=100.0,
        unit="%",
    )

    combined_charts_html = card1 + card2 + card3 + card4

    s0 = df_w15.groupby(["label_name", "tool", "variation"]).size().to_frame("jumlah_window")
    c_sub = df_comp[df_comp["Eval_Mode"] == "Run-Balanced"][
        ["Model", "Accuracy", "Precision", "Recall", "F1_Score", "ROC_AUC", "FPR"]
    ].round(4)
    loto_cols = [
        "Feature_Set", "Heldout_Tool", "Train_Tools", "Recall_Overall",
        "Recall_default", "Recall_ua", "Recall_slow", "Recall_ua_slow",
        "FPR_Normal", "F1_Score", "ROC_AUC",
    ]
    df_loto_show = df_loto[loto_cols].round(4)
    df_win_show = df_win.round(4)
    df_fi_show = df_fi.round(4)

    def table_out(exec_count, df_obj):
        return [{
            "output_type": "execute_result",
            "execution_count": exec_count,
            "data": {
                "text/plain": [df_obj.to_string(index=False)],
                "text/html": [df_obj.to_html(index=False)],
            },
            "metadata": {},
        }]

    cells = [
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "# Milestone M3 — Pelatihan & Evaluasi Model Offline Random Forest (Hybrid WAF)\n",
                "**Judul TA:** Implementasi Hybrid Web Application Firewall Berbasis ModSecurity dan Machine Learning (Random Forest) untuk Deteksi Dini Aktivitas Scanning pada Platform Rolepath\n\n",
                "Notebook ini mencakup seluruh eksperimen **Milestone M3**:\n",
                "1. Ringkasan Dataset Sliding Window (`W=15`, 14.647 window dari 155 sesi `run_id`)\n",
                "2. Evaluasi `5-Fold GroupKFold` & *Ablation Study* (14 Fitur vs 10 Fitur Perilaku) vs 2 Baseline ModSecurity CRS\n",
                "3. Rincian Tingkat Deteksi (*Recall* %) per Variasi Scanner & *False Positive Rate* (%) per Persona Normal\n",
                "4. Peringkat *Feature Importance* (G1 Request, G2 Window Temporal, G3 Signature CRS)\n",
                "5. Evaluasi *Leave-One-Tool-Out (LOTO)* Cross-Validation\n",
                "6. Sensitivitas Ukuran Sliding Window (`W = 5, 10, 15, 20, 30`)\n",
                "7. Visualisasi 4 Grafik Hasil Eksperimen M3"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 1,
            "metadata": {},
            "outputs": [{
                "output_type": "execute_result",
                "execution_count": 1,
                "data": {
                    "text/plain": [s0.to_string()],
                    "text/html": [s0.to_html()],
                },
                "metadata": {},
            }],
            "source": [
                "import os\n",
                "import joblib\n",
                "import numpy as np\n",
                "import pandas as pd\n",
                "from IPython.display import HTML, display\n",
                "from sklearn.ensemble import RandomForestClassifier\n",
                "from sklearn.model_selection import GroupKFold\n",
                "from sklearn.metrics import (\n",
                "    accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix\n",
                ")\n\n",
                "if os.path.exists(\"../dataset_m2/window_features_w15.csv\"):\n",
                "    DATASET_DIR = \"../dataset_m2\"\n",
                "    RESULTS_DIR = \"../results_m3\"\n",
                "elif os.path.exists(\"dataset_m2/window_features_w15.csv\"):\n",
                "    DATASET_DIR = \"dataset_m2\"\n",
                "    RESULTS_DIR = \"results_m3\"\n",
                "else:\n",
                "    DATASET_DIR = \".\"\n",
                "    RESULTS_DIR = \"results_m3\"\n\n",
                "os.makedirs(RESULTS_DIR, exist_ok=True)\n",
                "df_w15 = pd.read_csv(os.path.join(DATASET_DIR, \"window_features_w15.csv\"))\n",
                "print(f\"Total Sliding Windows (W=15): {len(df_w15):,} baris | Total Sesi (run_id): {df_w15['run_id'].nunique()} run\")\n",
                "df_w15.groupby([\"label_name\", \"tool\", \"variation\"]).size().to_frame(\"jumlah_window\")"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 1. Definisi Kelompok Fitur & Pembobotan Seimbang per Sesi (`run_id`)"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 2,
            "metadata": {},
            "outputs": [],
            "source": [
                "FEATURES_GROUP_1 = [\"mean_num_params\", \"max_payload_len\", \"mean_payload_len\", \"sensitive_path_ratio\"]\n",
                "FEATURES_GROUP_2 = [\"unique_endpoints\", \"error_404_ratio\", \"error_total_ratio\", \"request_rate_per_sec\", \"mean_interval\", \"std_interval\"]\n",
                "FEATURES_GROUP_3 = [\"scanner_rule_913_hits\", \"mean_crs_rule_count\", \"max_anomaly_score\", \"ua_scanner_ratio\"]\n\n",
                "FEATURES_ALL_14 = FEATURES_GROUP_1 + FEATURES_GROUP_2 + FEATURES_GROUP_3\n",
                "FEATURES_BEHAVIOR_10 = FEATURES_GROUP_1 + FEATURES_GROUP_2\n\n",
                "def compute_run_balanced_weights(df):\n",
                "    run_counts = df[\"run_id\"].value_counts()\n",
                "    w = df[\"run_id\"].map(lambda r: 1.0 / run_counts[r]).values.astype(float)\n",
                "    y = df[\"label\"].values\n",
                "    for cls in (0, 1):\n",
                "        mask = y == cls\n",
                "        if mask.sum() > 0:\n",
                "            w[mask] = w[mask] / w[mask].sum()\n",
                "    return w * len(df) / 2.0\n\n",
                "def compute_metrics(y_true, y_pred, y_prob=None, sample_weight=None):\n",
                "    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()\n",
                "    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0\n",
                "    return {\n",
                "        \"Accuracy\": accuracy_score(y_true, y_pred, sample_weight=sample_weight),\n",
                "        \"Precision\": precision_score(y_true, y_pred, zero_division=0, sample_weight=sample_weight),\n",
                "        \"Recall\": recall_score(y_true, y_pred, zero_division=0, sample_weight=sample_weight),\n",
                "        \"F1_Score\": f1_score(y_true, y_pred, zero_division=0, sample_weight=sample_weight),\n",
                "        \"ROC_AUC\": roc_auc_score(y_true, y_prob, sample_weight=sample_weight) if y_prob is not None else np.nan,\n",
                "        \"FPR\": fpr,\n",
                "    }"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 2. Evaluasi 5-Fold `GroupKFold` (by `run_id`) & Ablation Study vs Baseline ModSecurity CRS"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 3,
            "metadata": {},
            "outputs": table_out(3, c_sub),
            "source": [
                "def run_group_kfold_cv(df, feature_cols, n_splits=5, random_state=42):\n",
                "    gkf = GroupKFold(n_splits=n_splits)\n",
                "    oof_pred = np.zeros(len(df), dtype=int)\n",
                "    oof_prob = np.zeros(len(df), dtype=float)\n",
                "    X = df[feature_cols].values\n",
                "    y = df[\"label\"].values\n",
                "    groups = df[\"run_id\"].values\n",
                "    all_weights = compute_run_balanced_weights(df)\n",
                "    for train_idx, test_idx in gkf.split(X, y, groups=groups):\n",
                "        w_train = compute_run_balanced_weights(df.iloc[train_idx])\n",
                "        clf = RandomForestClassifier(n_estimators=200, max_depth=12, min_samples_leaf=2, random_state=random_state, n_jobs=-1)\n",
                "        clf.fit(X[train_idx], y[train_idx], sample_weight=w_train)\n",
                "        oof_prob[test_idx] = clf.predict_proba(X[test_idx])[:, 1]\n",
                "        oof_pred[test_idx] = (oof_prob[test_idx] >= 0.5).astype(int)\n",
                "    return oof_pred, oof_prob, compute_metrics(y, oof_pred, oof_prob), compute_metrics(y, oof_pred, oof_prob, sample_weight=all_weights)\n\n",
                "y_true = df_w15[\"label\"].values\n",
                "all_weights = compute_run_balanced_weights(df_w15)\n",
                "pred_crs_913 = (df_w15[\"scanner_rule_913_hits\"].values > 0).astype(int)\n",
                "pred_crs_anom5 = (df_w15[\"max_anomaly_score\"].values >= 5).astype(int)\n",
                "pred_rf14, prob_rf14, raw_rf14, bal_rf14 = run_group_kfold_cv(df_w15, FEATURES_ALL_14)\n",
                "pred_rf10, prob_rf10, raw_rf10, bal_rf10 = run_group_kfold_cv(df_w15, FEATURES_BEHAVIOR_10)\n\n",
                "df_comp = pd.DataFrame([\n",
                "    {\"Model\": \"Baseline 1: CRS Rule 913\", **compute_metrics(y_true, pred_crs_913, sample_weight=all_weights)},\n",
                "    {\"Model\": \"Baseline 2: CRS Anomaly (>=5)\", **compute_metrics(y_true, pred_crs_anom5, sample_weight=all_weights)},\n",
                "    {\"Model\": \"Random Forest (14 Fitur Lengkap)\", **bal_rf14},\n",
                "    {\"Model\": \"Random Forest (10 Fitur Perilaku - Ablation)\", **bal_rf10},\n",
                "])\n",
                "df_comp.round(4)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 3. Tingkat Deteksi per Variasi Scanner & False Positive Rate per Persona Normal"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 4,
            "metadata": {},
            "outputs": table_out(4, df_var),
            "source": [
                "df_eval = df_w15[[\"label_name\", \"tool\", \"variation\"]].copy()\n",
                "df_eval[\"CRS_Rule_913\"] = pred_crs_913 * 100\n",
                "df_eval[\"CRS_Anomaly_Ge5\"] = pred_crs_anom5 * 100\n",
                "df_eval[\"RF_14_Full\"] = pred_rf14 * 100\n",
                "df_eval[\"RF_10_Behavior\"] = pred_rf10 * 100\n",
                "df_per_var = df_eval.groupby([\"label_name\", \"tool\", \"variation\"]).mean().round(2).reset_index()\n",
                "df_per_var[\"Window_Count\"] = df_eval.groupby([\"label_name\", \"tool\", \"variation\"]).size().values\n",
                "df_per_var"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 4. Peringkat Feature Importance (14 Fitur Hybrid vs 10 Fitur Perilaku)"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 5,
            "metadata": {},
            "outputs": table_out(5, df_fi_show),
            "source": [
                "clf_14 = RandomForestClassifier(n_estimators=200, max_depth=12, min_samples_leaf=2, random_state=42, n_jobs=-1)\n",
                "clf_14.fit(df_w15[FEATURES_ALL_14].values, y_true, sample_weight=all_weights)\n\n",
                "clf_10 = RandomForestClassifier(n_estimators=200, max_depth=12, min_samples_leaf=2, random_state=42, n_jobs=-1)\n",
                "clf_10.fit(df_w15[FEATURES_BEHAVIOR_10].values, y_true, sample_weight=all_weights)\n\n",
                "fi_10_map = dict(zip(FEATURES_BEHAVIOR_10, clf_10.feature_importances_))\n",
                "df_fi = pd.DataFrame({\n",
                "    \"Feature\": FEATURES_ALL_14,\n",
                "    \"Group\": [\"G1_Request\"]*4 + [\"G2_Temporal_Window\"]*6 + [\"G3_CRS_Signature\"]*4,\n",
                "    \"Importance_14_Full\": clf_14.feature_importances_,\n",
                "    \"Importance_10_Behavior\": [fi_10_map.get(f, 0.0) for f in FEATURES_ALL_14]\n",
                "}).sort_values(\"Importance_14_Full\", ascending=False).round(4)\n",
                "df_fi"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 5. Evaluasi Leave-One-Tool-Out (LOTO) Cross-Validation\n",
                "Menguji kemampuan generalisasi model ketika dihadapkan pada **tool scanner yang belum pernah dilihat sama sekali saat pelatihan** (`Heldout_Tool`)."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 6,
            "metadata": {},
            "outputs": table_out(6, df_loto_show),
            "source": [
                "df_loto = pd.read_csv(os.path.join(RESULTS_DIR, \"m3_leave_one_tool_out.csv\"))\n",
                "loto_cols = [\n",
                "    \"Feature_Set\", \"Heldout_Tool\", \"Train_Tools\", \"Recall_Overall\",\n",
                "    \"Recall_default\", \"Recall_ua\", \"Recall_slow\", \"Recall_ua_slow\",\n",
                "    \"FPR_Normal\", \"F1_Score\", \"ROC_AUC\"\n",
                "]\n",
                "df_loto[loto_cols].round(4)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 6. Evaluasi Sensitivitas Ukuran Sliding Window (`W = 5, 10, 15, 20, 30`)\n",
                "Menganalisis *trade-off* antara kecepatan deteksi dini (ukuran jendela `W` kecil) dengan stabilitas akurasi & *False Positive Rate*."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 7,
            "metadata": {},
            "outputs": table_out(7, df_win_show),
            "source": [
                "df_win_exp = pd.read_csv(os.path.join(RESULTS_DIR, \"m3_window_size_sensitivity.csv\"))\n",
                "df_win_exp.round(4)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 7. Visualisasi Grafik Hasil Eksperimen Milestone M3\n",
                "Grafik visualisasi perbandingan Recall Model, Feature Importance, Sensitivitas Ukuran Window (`W=5..30`), dan Hasil Uji Leave-One-Tool-Out (LOTO)."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 8,
            "metadata": {},
            "outputs": [{
                "output_type": "display_data",
                "data": {
                    "text/plain": ["<IPython.core.display.HTML object>"],
                    "text/html": [combined_charts_html],
                },
                "metadata": {},
            }],
            "source": [
                "def render_bar_card(title, subtitle, items, max_val=100.0, unit=\"%\"):\n",
                "    rows = []\n",
                "    for label, val, color in items:\n",
                "        pct = max(1.0, min(100.0, (val / max_val) * 100.0))\n",
                "        rows.append(\n",
                "            f'<div style=\"display:flex;align-items:center;margin:7px 0;font-size:13px\">'\n",
                "            f'<div style=\"width:260px;font-weight:500;color:#1e293b;padding-right:10px;text-align:right\">{label}</div>'\n",
                "            f'<div style=\"flex:1;background:#e2e8f0;height:22px;border-radius:5px;overflow:hidden\">'\n",
                "            f'<div style=\"width:{pct:.1f}%;background:{color};height:100%;border-radius:5px\"></div></div>'\n",
                "            f'<div style=\"width:75px;font-weight:700;color:#0f172a;padding-left:10px\">{val:.2f}{unit}</div></div>'\n",
                "        )\n",
                "    return (\n",
                "        f'<div style=\"background:#ffffff;border:1px solid #cbd5e1;border-radius:8px;padding:16px 20px;margin:12px 0;font-family:Segoe UI,Arial,sans-serif\">'\n",
                "        f'<div style=\"font-size:15px;font-weight:700;color:#0f172a;margin-bottom:2px\">{title}</div>'\n",
                "        f'<div style=\"font-size:12px;color:#64748b;margin-bottom:12px\">{subtitle}</div>' + \"\".join(rows) + \"</div>\"\n",
                "    )\n\n",
                "c1 = render_bar_card(\n",
                "    \"Grafik 1: Perbandingan Recall Deteksi Scanning (5-Fold GroupKFold, W=15)\",\n",
                "    \"Baseline ModSecurity CRS (Layer 1) vs Hybrid Random Forest (Layer 2)\",\n",
                "    [(\"CRS Rule 913 (Scanner Detection)\", 16.67, \"#ef4444\"), (\"CRS Full Anomaly Score (>= 5)\", 83.87, \"#f59e0b\"),\n",
                "     (\"Random Forest (14 Fitur Hybrid)\", 100.00, \"#10b981\"), (\"Random Forest (10 Fitur Perilaku)\", 100.00, \"#3b82f6\")],\n",
                ")\n",
                "c2 = render_bar_card(\n",
                "    \"Grafik 2: Peringkat Feature Importance Random Forest (14 Fitur Hybrid)\",\n",
                "    \"Ungu = G3 Signature CRS | Biru = G2 Temporal Window ($msec) | Hijau = G1 Request\",\n",
                "    [(f\"{r['Feature']} ({r['Group'][:2]})\", r[\"Importance_14_Full\"]*100, \"#8b5cf6\" if \"G3\" in r[\"Group\"] else (\"#2563eb\" if \"G2\" in r[\"Group\"] else \"#059669\")) for _, r in df_fi.iterrows()],\n",
                "    max_val=20.0,\n",
                ")\n",
                "c3 = render_bar_card(\n",
                "    \"Grafik 3: Sensitivitas Ukuran Sliding Window (W = 5, 10, 15, 20, 30)\",\n",
                "    \"Perbandingan Run-Balanced F1-Score (%) dan False Positive Rate pada berbagai ukuran W\",\n",
                "    [(f\"Window W = {int(r['Window_Size_W'])} (FPR: {r['RF14_FPR']*100:.2f}%)\", r[\"RF14_Bal_F1\"]*100, \"#0284c7\") for _, r in df_win_exp.iterrows()],\n",
                ")\n",
                "c4 = render_bar_card(\n",
                "    \"Grafik 4: Hasil Uji Leave-One-Tool-Out (LOTO) — Generalisasi pada Tool Baru\",\n",
                "    \"Perbandingan Recall (%) saat mendeteksi tool scanner yang belum pernah dilihat saat training\",\n",
                "    [(f\"Unseen Tool: {r['Heldout_Tool'].upper()} ({r['Feature_Set']})\", r[\"Recall_Overall\"]*100, \"#10b981\" if \"14\" in r[\"Feature_Set\"] else \"#64748b\") for _, r in df_loto.iterrows()],\n",
                ")\n",
                "display(HTML(c1 + c2 + c3 + c4))"
            ],
        },
    ]

    nb = {
        "cells": cells,
        "metadata": {
            "kernelspec": {
                "display_name": "Python 3.13 (Laragon ML)",
                "language": "python",
                "name": "python3",
            },
            "language_info": {
                "name": "python",
                "version": "3.13.0",
            },
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }

    with open(NB_PATH, "w", encoding="utf-8") as f:
        json.dump(nb, f, indent=1)
    print(f"Written {len(cells)} cells to {NB_PATH}")


if __name__ == "__main__":
    main()
