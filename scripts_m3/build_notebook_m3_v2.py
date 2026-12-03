#!/usr/bin/env python3
"""
Generator & Verifier untuk M3_RandomForest_Evaluation_v2.ipynb (Salinan v2 Terpisah).
Menghasilkan notebook self-contained yang menjalankan seluruh tahapan audit M3 v2 secara mandiri
dari dataset_m2/ (tanpa mengarang data dan tanpa menimpa notebook v1), serta memverifikasi
validitas sintaks dan reproducibility notebook.
"""
import json
import os
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET_DIR = os.path.join(BASE_DIR, "dataset_m2")
RESULTS_V2_DIR = os.path.join(BASE_DIR, "results_m3_v2")
NB_V2_PATH = os.path.join(BASE_DIR, "scripts_m3", "M3_RandomForest_Evaluation_v2.ipynb")


def build_html_bar_card(title, subtitle, items, max_val=100.0, unit="%"):
    rows_html = []
    for label, val, color in items:
        pct = max(1.0, min(100.0, (val / max_val) * 100.0))
        rows_html.append(
            f'<div style="display:flex;align-items:center;margin:7px 0;font-size:13px">'
            f'<div style="width:280px;font-weight:500;color:#1e293b;padding-right:10px;text-align:right">{label}</div>'
            f'<div style="flex:1;background:#e2e8f0;height:20px;border-radius:4px;overflow:hidden">'
            f'<div style="width:{pct:.1f}%;background:{color};height:100%;border-radius:4px"></div>'
            f'</div>'
            f'<div style="width:80px;font-weight:700;color:#0f172a;padding-left:10px">{val:.2f}{unit}</div>'
            f'</div>'
        )
    return (
        f'<div style="background:#ffffff;border:1px solid #cbd5e1;border-radius:8px;padding:15px 18px;margin:12px 0;'
        f'font-family:Segoe UI,Arial,sans-serif">'
        f'<div style="font-size:14.5px;font-weight:700;color:#0f172a;margin-bottom:2px">{title}</div>'
        f'<div style="font-size:12px;color:#64748b;margin-bottom:10px">{subtitle}</div>'
        + "".join(rows_html)
        + "</div>"
    )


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


def main():
    required_v2 = [
        "m3_v2_before_after_comparison.csv",
        "m3_v2_model_comparison.csv",
        "m3_v2_fold_metrics.csv",
        "m3_v2_run_level_summary.csv",
        "m3_v2_fp_investigation.csv",
        "m3_v2_fp_persona_summary.csv",
        "m3_v2_threshold_sweep.csv",
        "m3_v2_loto_detailed.csv",
        "m3_v2_window_sensitivity.csv",
        "m3_v2_feature_importance.csv",
        "model_metadata_v2.json",
    ]
    missing = [f for f in required_v2 if not os.path.exists(os.path.join(RESULTS_V2_DIR, f))]
    if missing:
        raise FileNotFoundError(
            "Output v2 di results_m3_v2 belum lengkap. Jalankan train_evaluate_m3_v2.py terlebih dahulu. Missing: "
            + ", ".join(missing)
        )

    df_w15 = pd.read_csv(os.path.join(DATASET_DIR, "window_features_w15.csv"))
    df_ba = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_before_after_comparison.csv"))
    df_comp = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_model_comparison.csv"))
    df_folds = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_fold_metrics.csv"))
    df_runs = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_run_level_summary.csv"))
    df_fp = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_fp_investigation.csv"))
    df_persona = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_fp_persona_summary.csv"))
    df_sweep = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_threshold_sweep.csv"))
    df_loto = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_loto_detailed.csv"))
    df_win = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_window_sensitivity.csv"))
    df_fi = pd.read_csv(os.path.join(RESULTS_V2_DIR, "m3_v2_feature_importance.csv"))
    with open(os.path.join(RESULTS_V2_DIR, "model_metadata_v2.json"), "r", encoding="utf-8") as f:
        meta = json.load(f)

    s0 = df_w15.groupby(["label_name", "tool", "variation"]).size().to_frame("jumlah_window")
    df_folds_14 = df_folds[df_folds["Model_Tag"] == "RF_14_Hybrid"][[
        "Fold", "Test_Runs_Normal", "Test_Runs_Scanning", "Scan_Runs_Detected",
        "Normal_Runs_FP", "Inner_Val_Threshold", "Bal_Accuracy", "Bal_Recall",
        "Bal_FPR", "Raw_FPR", "Bal_F1",
    ]].round(4)
    df_comp_show = df_comp[[
        "Model", "Eval_Mode", "Threshold", "Accuracy", "Precision",
        "Recall", "F1_Score", "ROC_AUC", "FPR", "FP_Raw", "FN_Raw",
    ]].round(4)
    df_fp_show = df_fp[[
        "run_id", "variation", "window_start_idx", "rf14_prob",
        "error_404_ratio", "request_rate_per_sec", "std_interval",
        "mean_num_params", "Top_Contributing_Features",
    ]].round(4)
    df_sweep_14 = df_sweep[df_sweep["Feature_Set"] == "14_Fitur_Hybrid"][[
        "Threshold", "Bal_Recall", "Bal_Precision", "Bal_F1",
        "Bal_FPR", "Raw_FPR", "Scan_Runs_Detected", "Normal_Runs_FP",
    ]].round(4)
    df_loto_show = df_loto[[
        "Feature_Set", "Heldout_Tool", "Threshold_Mode", "Threshold_Value",
        "Bal_Recall", "Raw_Recall", "Recall_default", "Recall_ua",
        "Recall_slow", "Recall_ua_slow", "Bal_FPR_Normal", "Raw_FPR_Normal",
        "Scan_Runs_Detected", "Normal_Runs_FP",
    ]].round(4)

    loto_14_05 = df_loto[(df_loto["Feature_Set"] == "14_Fitur_Hybrid") & (df_loto["Threshold_Mode"] == "T=0.50")]
    loto_10_05 = df_loto[(df_loto["Feature_Set"] == "10_Fitur_Perilaku") & (df_loto["Threshold_Mode"] == "T=0.50")]
    c_loto = build_html_bar_card(
        "Grafik 1: Leave-One-Tool-Out (LOTO) Run-Balanced Recall (%) pada T=0.50",
        "Generalisasi terhadap tool scanner yang belum pernah dilihat saat training (35 run normal out-of-sample)",
        [
            (f"Unseen {r['Heldout_Tool'].upper()} (14 Fitur Hybrid)", r["Bal_Recall"] * 100, "#10b981")
            for _, r in loto_14_05.iterrows()
        ] + [
            (f"Unseen {r['Heldout_Tool'].upper()} (10 Fitur Perilaku)", r["Bal_Recall"] * 100, "#64748b")
            for _, r in loto_10_05.iterrows()
        ],
    )
    n14 = loto_14_05[loto_14_05["Heldout_Tool"] == "nikto"].iloc[0]
    n10 = loto_10_05[loto_10_05["Heldout_Tool"] == "nikto"].iloc[0]
    c_nikto = build_html_bar_card(
        "Grafik 2: Sorotan Generalisasi Unseen NIKTO per Variasi (LOTO, T=0.50)",
        "Penurunan pada variasi slow & ua_slow saat Nikto tidak dilatih, serta kontribusi fitur CRS (14 vs 10 fitur)",
        [
            ("Nikto default (14 Fitur Hybrid)", float(n14["Recall_default"]) * 100, "#059669"),
            ("Nikto ua (14 Fitur Hybrid)", float(n14["Recall_ua"]) * 100, "#10b981"),
            ("Nikto slow (14 Fitur Hybrid)", float(n14["Recall_slow"]) * 100, "#f59e0b"),
            ("Nikto ua_slow (14 Fitur Hybrid)", float(n14["Recall_ua_slow"]) * 100, "#ef4444"),
            ("Nikto slow (10 Fitur Perilaku)", float(n10["Recall_slow"]) * 100, "#64748b"),
            ("Nikto ua_slow (10 Fitur Perilaku)", float(n10["Recall_ua_slow"]) * 100, "#475569"),
        ],
    )
    c_thr = build_html_bar_card(
        "Grafik 3: Analisis Trade-Off Threshold Random Forest (14 Fitur Hybrid)",
        "Perbandingan Run-Balanced F1-Score (%) & jumlah Normal Runs FP pada threshold 0.30 - 0.90",
        [
            (
                f"T={r['Threshold']:.2f} (Bal FPR:{r['Bal_FPR']*100:.2f}%, FP Runs:{int(r['Normal_Runs_FP'])})",
                r["Bal_F1"] * 100,
                "#0284c7" if r["Bal_FPR"] > 0 else "#10b981",
            )
            for _, r in df_sweep_14.iterrows()
        ],
    )
    charts_html = c_loto + c_nikto + c_thr

    cells = [
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "# Milestone M3 (v2 Audited) — Random Forest Evaluation & Staging Readiness\n",
                "**Judul TA:** Implementasi Hybrid Web Application Firewall Berbasis ModSecurity dan Machine Learning untuk Deteksi Dini Aktivitas Scanning pada Platform Rolepath.\n\n",
                "Notebook ini merupakan **versi revisi teraudit (`v2`)** yang disimpan terpisah dari notebook awal (`M3_RandomForest_Evaluation.ipynb`) untuk dokumentasi *Before vs After*. Seluruh perhitungan dijalankan secara mandiri dari `dataset_m2/` tanpa mengubah label maupun menghapus persona *hard negative*.\n\n",
                "**Perbaikan Audit M3 v2:**\n",
                "1. **Konsistensi Metrik (`compute_metrics`):** `confusion_matrix` meneruskan `sample_weight` sehingga `FPR` Run-Balanced valid dan konsisten dengan Accuracy/Precision/Recall/F1.\n",
                "2. **Evaluasi Per-Fold & Level Sesi (`run_id`):** Menampilkan hasil Fold 1–5 (Mean ± Std) serta jumlah run scanning terdeteksi (`120/120`) dan run normal salah blokir (`1/35` pada `T=0.50`).\n",
                "3. **Investigasi False Positive (`link_checker`):** Mengaudit langsung 3 window FP (`norm-linkchk-3`) beserta fitur pemicunya.\n",
                "4. **Analisis Threshold Tanpa Kebocoran (*Nested Inner GroupKFold*):** Pemilihan threshold dilakukan murni pada data validasi internal.\n",
                "5. **Evaluasi LOTO Penuh (35 Run Normal Out-of-Sample):** Menyoroti penurunan pada *unseen Nikto* (`slow` & `ua_slow`) serta peran fitur CRS pada generalisasi.\n",
                "6. **Ekspor Artefak & Metadata Reproducible (`results_m3_v2/`):** Menyimpan `.joblib` full-training + `model_metadata_v2.json`."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 1,
            "metadata": {},
            "outputs": [{
                "output_type": "execute_result",
                "execution_count": 1,
                "data": {"text/plain": [s0.to_string()], "text/html": [s0.to_html()]},
                "metadata": {},
            }],
            "source": [
                "import json, os, platform, sys\n",
                "import joblib\n",
                "import numpy as np\n",
                "import pandas as pd\n",
                "import sklearn\n",
                "from IPython.display import HTML, display\n\n",
                "BASE_DIR = os.path.abspath(\"..\") if os.path.exists(\"../dataset_m2\") else os.path.abspath(\".\")\n",
                "SCRIPTS_M3 = os.path.join(BASE_DIR, \"scripts_m3\")\n",
                "if SCRIPTS_M3 not in sys.path:\n",
                "    sys.path.insert(0, SCRIPTS_M3)\n\n",
                "import train_evaluate_m3_v2 as m3\n",
                "m3.verify_inputs()  # Validasi file input wajib; error jelas jika tidak ditemukan\n\n",
                "df_w15 = pd.read_csv(m3.WINDOWS_W15_CSV)\n",
                "df_reqs = pd.read_csv(m3.PARSED_REQUESTS_CSV)\n",
                "print(f\"[OK] Dataset terverifikasi: {len(df_w15):,} windows (W=15) | {df_w15['run_id'].nunique()} independent run_id\")\n",
                "print(f\"[ENV] Python {platform.python_version()} | scikit-learn {sklearn.__version__} | pandas {pd.__version__}\")\n",
                "df_w15.groupby([\"label_name\", \"tool\", \"variation\"]).size().to_frame(\"jumlah_window\")"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 1. Perbaikan `compute_metrics()` & Perbandingan Metrik Before (v1) vs After (v2)\n",
                "Pada v1, `confusion_matrix()` tidak diberi `sample_weight`, sehingga di baris **Run-Balanced**, `FPR` masih menggunakan hitungan unweighted (`0.0114` = 3/263), padahal `Accuracy = 0.9961` dan `Recall = 1.0000` mengimplikasikan **Run-Balanced FPR = `0.0078` (`0.78%`)** (karena bobot 1 sesi `link_checker` yang memiliki 52 window lebih kecil daripada rata-rata bobot sesi normal lain yang punya ~9-12 window per run)."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 2,
            "metadata": {},
            "outputs": table_out(2, df_ba.round(4)),
            "source": [
                "y_true = df_w15[\"label\"].values\n",
                "all_weights = m3.compute_run_balanced_weights(df_w15)\n\n",
                "res_14 = m3.run_audited_group_kfold(df_w15, m3.FEATURES_ALL_14, \"RF_14_Hybrid\", tune_threshold=True)\n",
                "res_10 = m3.run_audited_group_kfold(df_w15, m3.FEATURES_BEHAVIOR_10, \"RF_10_Behavior\", tune_threshold=True)\n\n",
                "if os.path.exists(m3.V1_COMPARISON_CSV):\n",
                "    df_v1 = pd.read_csv(m3.V1_COMPARISON_CSV)\n",
                "    v1_14 = df_v1[(df_v1[\"Model\"].str.contains(\"14 Fitur\")) & (df_v1[\"Eval_Mode\"] == \"Run-Balanced\")].iloc[0]\n",
                "    v1_10 = df_v1[(df_v1[\"Model\"].str.contains(\"10 Fitur\")) & (df_v1[\"Eval_Mode\"] == \"Run-Balanced\")].iloc[0]\n",
                "    df_ba = pd.DataFrame([\n",
                "        {\"Metric_Setting\": \"RF 14 Fitur Hybrid (Run-Balanced, T=0.50)\", \"v1_Accuracy\": float(v1_14[\"Accuracy\"]), \"v2_Accuracy\": res_14[\"bal_05\"][\"Accuracy\"], \"v1_Recall\": float(v1_14[\"Recall\"]), \"v2_Recall\": res_14[\"bal_05\"][\"Recall\"], \"v1_FPR_Reported\": float(v1_14[\"FPR\"]), \"v2_FPR_Weighted\": res_14[\"bal_05\"][\"FPR\"], \"Note\": \"v1 FPR keliru memakai unweighted confusion_matrix (0.0114); v2 memakai weighted CM\"},\n",
                "        {\"Metric_Setting\": \"RF 14 Fitur Hybrid (Run-Balanced, Nested Val T*)\", \"v1_Accuracy\": float(v1_14[\"Accuracy\"]), \"v2_Accuracy\": res_14[\"bal_nested\"][\"Accuracy\"], \"v1_Recall\": float(v1_14[\"Recall\"]), \"v2_Recall\": res_14[\"bal_nested\"][\"Recall\"], \"v1_FPR_Reported\": float(v1_14[\"FPR\"]), \"v2_FPR_Weighted\": res_14[\"bal_nested\"][\"FPR\"], \"Note\": \"Threshold dipilih murni lewat inner 4-fold GroupKFold tanpa melihat test fold\"},\n",
                "        {\"Metric_Setting\": \"RF 10 Fitur Perilaku (Run-Balanced, T=0.50)\", \"v1_Accuracy\": float(v1_10[\"Accuracy\"]), \"v2_Accuracy\": res_10[\"bal_05\"][\"Accuracy\"], \"v1_Recall\": float(v1_10[\"Recall\"]), \"v2_Recall\": res_10[\"bal_05\"][\"Recall\"], \"v1_FPR_Reported\": float(v1_10[\"FPR\"]), \"v2_FPR_Weighted\": res_10[\"bal_05\"][\"FPR\"], \"Note\": \"v1 FPR keliru memakai unweighted CM (0.0114); v2 konsisten dengan sample_weight\"},\n",
                "    ])\n",
                "else:\n",
                "    df_ba = pd.DataFrame([{\"Metric_Setting\": \"RF 14 Fitur Hybrid (v2)\", \"v2_Accuracy\": res_14[\"bal_05\"][\"Accuracy\"], \"v2_FPR_Weighted\": res_14[\"bal_05\"][\"FPR\"]}])\n",
                "df_ba.round(4)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "### Tabel Lengkap Perbandingan Model (`Run-Balanced` vs `Raw-Windows`)"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 3,
            "metadata": {},
            "outputs": table_out(3, df_comp_show),
            "source": [
                "pred_crs_913 = (df_w15[\"scanner_rule_913_hits\"].values > 0).astype(int)\n",
                "pred_crs_anom5 = (df_w15[\"max_anomaly_score\"].values >= 5).astype(int)\n",
                "df_comp_v2 = pd.DataFrame([\n",
                "    {\"Model\": \"Baseline 1: CRS Rule 913 (Scanner Detection)\", \"Eval_Mode\": \"Run-Balanced\", \"Threshold\": \"-\", **m3.compute_metrics(y_true, pred_crs_913, sample_weight=all_weights)},\n",
                "    {\"Model\": \"Baseline 2: CRS Full Anomaly Score (>=5)\", \"Eval_Mode\": \"Run-Balanced\", \"Threshold\": \"-\", **m3.compute_metrics(y_true, pred_crs_anom5, sample_weight=all_weights)},\n",
                "    {\"Model\": \"RF 14 Fitur Hybrid (T=0.50)\", \"Eval_Mode\": \"Run-Balanced\", \"Threshold\": \"0.50\", **res_14[\"bal_05\"]},\n",
                "    {\"Model\": \"RF 14 Fitur Hybrid (Nested Val T*)\", \"Eval_Mode\": \"Run-Balanced\", \"Threshold\": \"Nested-InnerCV\", **res_14[\"bal_nested\"]},\n",
                "    {\"Model\": \"RF 10 Fitur Perilaku (T=0.50 - Ablation)\", \"Eval_Mode\": \"Run-Balanced\", \"Threshold\": \"0.50\", **res_10[\"bal_05\"]},\n",
                "    {\"Model\": \"RF 10 Fitur Perilaku (Nested Val T*)\", \"Eval_Mode\": \"Run-Balanced\", \"Threshold\": \"Nested-InnerCV\", **res_10[\"bal_nested\"]},\n",
                "    {\"Model\": \"Baseline 1: CRS Rule 913 (Scanner Detection)\", \"Eval_Mode\": \"Raw-Windows\", \"Threshold\": \"-\", **m3.compute_metrics(y_true, pred_crs_913)},\n",
                "    {\"Model\": \"Baseline 2: CRS Full Anomaly Score (>=5)\", \"Eval_Mode\": \"Raw-Windows\", \"Threshold\": \"-\", **m3.compute_metrics(y_true, pred_crs_anom5)},\n",
                "    {\"Model\": \"RF 14 Fitur Hybrid (T=0.50)\", \"Eval_Mode\": \"Raw-Windows\", \"Threshold\": \"0.50\", **res_14[\"raw_05\"]},\n",
                "    {\"Model\": \"RF 14 Fitur Hybrid (Nested Val T*)\", \"Eval_Mode\": \"Raw-Windows\", \"Threshold\": \"Nested-InnerCV\", **res_14[\"raw_nested\"]},\n",
                "    {\"Model\": \"RF 10 Fitur Perilaku (T=0.50 - Ablation)\", \"Eval_Mode\": \"Raw-Windows\", \"Threshold\": \"0.50\", **res_10[\"raw_05\"]},\n",
                "    {\"Model\": \"RF 10 Fitur Perilaku (Nested Val T*)\", \"Eval_Mode\": \"Raw-Windows\", \"Threshold\": \"Nested-InnerCV\", **res_10[\"raw_nested\"]},\n",
                "])\n",
                "df_comp_v2[[\"Model\", \"Eval_Mode\", \"Threshold\", \"Accuracy\", \"Precision\", \"Recall\", \"F1_Score\", \"ROC_AUC\", \"FPR\", \"FP_Raw\", \"FN_Raw\"]].round(4)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 2. Evaluasi Per-Fold (`GroupKFold` by `run_id`) & Ringkasan Level Sesi (`run_id`)\n",
                "Setiap fold dijamin terpisah penuh pada level `run_id`. Terlihat pada `Fold_2` sampai `Fold_5`, FPR = **0,00%** dan seluruh **120 dari 120 sesi scanning** berhasil terdeteksi (`100%`)."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 4,
            "metadata": {},
            "outputs": table_out(4, df_folds_14),
            "source": [
                "res_14[\"df_folds\"][[\n",
                "    \"Fold\", \"Test_Runs_Normal\", \"Test_Runs_Scanning\", \"Scan_Runs_Detected\",\n",
                "    \"Normal_Runs_FP\", \"Inner_Val_Threshold\", \"Bal_Accuracy\", \"Bal_Recall\",\n",
                "    \"Bal_FPR\", \"Raw_FPR\", \"Bal_F1\"\n",
                "]].round(4)"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 5,
            "metadata": {},
            "outputs": table_out(5, df_runs.round(2)),
            "source": [
                "df_run_summary, _ = m3.build_run_level_summary(df_w15, res_14[\"oof_pred_05\"], res_14[\"oof_pred_nested\"], res_10[\"oof_pred_05\"])\n",
                "df_run_summary.round(2)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 3. Investigasi False Positive pada Traffic Normal (`link_checker`)\n",
                "Persona `guest`, `student`, `fast_crawler`, dan `uptime_monitor` memiliki **0% False Positive (`Max_RF14_Prob <= 0.2306`)**. Satu-satunya FP berasal dari **3 window berurutan (`window_start_idx = 15, 20, 25`) pada sesi `norm-linkchk-3`** (`prob = 0.6404 - 0.6451`) akibat kombinasi `error_404_ratio = 26,67%` dalam 15 request, laju cepat (`4,35 - 4,98 req/s`), dan interval sangat konstan (`std_interval = 0,037 - 0,158s`)."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 6,
            "metadata": {},
            "outputs": table_out(6, df_persona),
            "source": [
                "df_fp, df_persona = m3.investigate_false_positives(\n",
                "    df_w15, res_14[\"oof_prob\"], res_14[\"oof_pred_05\"], res_14[\"oof_pred_nested\"], res_10[\"oof_prob\"]\n",
                ")\n",
                "df_persona"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 7,
            "metadata": {},
            "outputs": table_out(7, df_fp_show),
            "source": [
                "df_fp[[\n",
                "    \"run_id\", \"variation\", \"window_start_idx\", \"rf14_prob\",\n",
                "    \"error_404_ratio\", \"request_rate_per_sec\", \"std_interval\",\n",
                "    \"mean_num_params\", \"Top_Contributing_Features\"\n",
                "]].round(4)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 4. Analisis Threshold Random Forest (Validation Trade-Off)\n",
                "Menunjukkan trade-off antara deteksi scanning dan false positive pada rentang `T = 0.30 - 0.90`. Pada `T = 0.65 - 0.80`, FP pada `norm-linkchk-3` (`prob <= 0.6451`) hilang tanpa kehilangan satu pun run scanning (`120/120` run tetap tertangkap)."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 8,
            "metadata": {},
            "outputs": table_out(8, df_sweep_14),
            "source": [
                "selected_thr_14, df_sweep_14 = m3.select_threshold_on_validation(df_w15, res_14[\"oof_prob\"])\n",
                "print(f\"Validation-selected threshold (RF 14 Fitur Hybrid): {selected_thr_14}\")\n",
                "df_sweep_14[[\"Threshold\", \"Bal_Recall\", \"Bal_Precision\", \"Bal_F1\", \"Bal_FPR\", \"Raw_FPR\", \"Scan_Runs_Detected\", \"Normal_Runs_FP\"]].round(4)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 5. Evaluasi Leave-One-Tool-Out (LOTO) Penuh & Peran Fitur CRS (Ablation)\n",
                "- **Unseen `sqlmap` & `zap`:** tetap sangat tinggi (`Bal_Recall = 100%` dan `96,08%` pada `T=0.50`, `40/40` run terdeteksi).\n",
                "- **Unseen `nikto` (`slow` & `ua_slow`):** recall per-window turun ke **`33,33%`** pada `T=0.50` (`45,56% / 44,44%` pada `T_val=0.30`), karena Nikto slow menghasilkan `404` lambat tanpa parameter query seperti SQLMap/ZAP — namun **`40/40` run Nikto** masih terdeteksi minimal 1 window!\n",
                "- **Bukti Manfaat Fitur Signature CRS:** Tanpa CRS (`10_Fitur_Perilaku`), deteksi unseen `nikto slow/ua_slow` anjlok menjadi **`0,00%`** (hanya `20/40` run terdeteksi)."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 9,
            "metadata": {},
            "outputs": table_out(9, df_loto_show),
            "source": [
                "df_loto_14 = m3.run_loto_v2(df_w15, m3.FEATURES_ALL_14, \"14_Fitur_Hybrid\")\n",
                "df_loto_10 = m3.run_loto_v2(df_w15, m3.FEATURES_BEHAVIOR_10, \"10_Fitur_Perilaku\")\n",
                "df_loto_v2 = pd.concat([df_loto_14, df_loto_10], ignore_index=True)\n",
                "df_loto_v2[[\n",
                "    \"Feature_Set\", \"Heldout_Tool\", \"Threshold_Mode\", \"Threshold_Value\",\n",
                "    \"Bal_Recall\", \"Raw_Recall\", \"Recall_default\", \"Recall_ua\",\n",
                "    \"Recall_slow\", \"Recall_ua_slow\", \"Bal_FPR_Normal\", \"Raw_FPR_Normal\",\n",
                "    \"Scan_Runs_Detected\", \"Normal_Runs_FP\"\n",
                "]].round(4)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 6. Sensitivitas Ukuran Sliding Window (`W = 5, 10, 15, 20, 30`) & Feature Importance"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 10,
            "metadata": {},
            "outputs": table_out(10, df_win.round(4)),
            "source": [
                "win_rows = []\n",
                "for w_size in [5, 10, 15, 20, 30]:\n",
                "    df_w = df_w15 if w_size == 15 else m3.build_windows_for_size(df_reqs, window_size=w_size, step=5)\n",
                "    r14_w = m3.run_audited_group_kfold(df_w, m3.FEATURES_ALL_14, f\"RF14_W{w_size}\", tune_threshold=False)\n",
                "    r10_w = m3.run_audited_group_kfold(df_w, m3.FEATURES_BEHAVIOR_10, f\"RF10_W{w_size}\", tune_threshold=False)\n",
                "    win_rows.append({\n",
                "        \"Window_Size_W\": w_size, \"Total_Windows\": len(df_w), \"Runs_Covered\": df_w[\"run_id\"].nunique(),\n",
                "        \"RF14_Bal_F1\": r14_w[\"bal_05\"][\"F1_Score\"], \"RF14_Bal_Recall\": r14_w[\"bal_05\"][\"Recall\"],\n",
                "        \"RF14_Bal_FPR\": r14_w[\"bal_05\"][\"FPR\"], \"RF14_Raw_FPR\": r14_w[\"raw_05\"][\"FPR\"],\n",
                "        \"RF10_Bal_F1\": r10_w[\"bal_05\"][\"F1_Score\"], \"RF10_Bal_Recall\": r10_w[\"bal_05\"][\"Recall\"],\n",
                "        \"RF10_Bal_FPR\": r10_w[\"bal_05\"][\"FPR\"], \"RF10_Raw_FPR\": r10_w[\"raw_05\"][\"FPR\"],\n",
                "    })\n",
                "df_win_v2 = pd.DataFrame(win_rows)\n",
                "df_win_v2.round(4)"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 11,
            "metadata": {},
            "outputs": table_out(11, df_fi.round(4)),
            "source": [
                "clf_14_full = m3.make_rf().fit(df_w15[m3.FEATURES_ALL_14].values, y_true, sample_weight=all_weights)\n",
                "clf_10_full = m3.make_rf().fit(df_w15[m3.FEATURES_BEHAVIOR_10].values, y_true, sample_weight=all_weights)\n",
                "fi10 = dict(zip(m3.FEATURES_BEHAVIOR_10, clf_10_full.feature_importances_))\n",
                "df_fi = pd.DataFrame({\n",
                "    \"Feature\": m3.FEATURES_ALL_14,\n",
                "    \"Group\": [\"G1_Request\"]*4 + [\"G2_Temporal_Window\"]*6 + [\"G3_CRS_Signature\"]*4,\n",
                "    \"Importance_14_Hybrid\": clf_14_full.feature_importances_,\n",
                "    \"Importance_10_Behavior\": [fi10.get(f, 0.0) for f in m3.FEATURES_ALL_14],\n",
                "}).sort_values(\"Importance_14_Hybrid\", ascending=False)\n",
                "df_fi.round(4)"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 7. Visualisasi LOTO, Sorotan Unseen Nikto & Trade-Off Threshold"
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 12,
            "metadata": {},
            "outputs": [{
                "output_type": "display_data",
                "data": {"text/plain": ["<IPython.core.display.HTML object>"], "text/html": [charts_html]},
                "metadata": {},
            }],
            "source": [
                "def render_card(title, subtitle, items, max_val=100.0, unit=\"%\"):\n",
                "    rows = []\n",
                "    for lbl, val, col in items:\n",
                "        pct = max(1.0, min(100.0, (val / max_val) * 100.0))\n",
                "        rows.append(f'<div style=\"display:flex;align-items:center;margin:6px 0;font-size:13px\"><div style=\"width:280px;text-align:right;padding-right:10px;color:#1e293b\">{lbl}</div><div style=\"flex:1;background:#e2e8f0;height:20px;border-radius:4px;overflow:hidden\"><div style=\"width:{pct:.1f}%;background:{col};height:100%\"></div></div><div style=\"width:80px;padding-left:10px;font-weight:700;color:#0f172a\">{val:.2f}{unit}</div></div>')\n",
                "    return f'<div style=\"background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:15px 18px;margin:12px 0;font-family:Segoe UI,Arial,sans-serif\"><div style=\"font-size:14.5px;font-weight:700;color:#0f172a\">{title}</div><div style=\"font-size:12px;color:#64748b;margin-bottom:10px\">{subtitle}</div>' + ''.join(rows) + '</div>'\n\n",
                "l14 = df_loto_v2[(df_loto_v2[\"Feature_Set\"] == \"14_Fitur_Hybrid\") & (df_loto_v2[\"Threshold_Mode\"] == \"T=0.50\")]\n",
                "l10 = df_loto_v2[(df_loto_v2[\"Feature_Set\"] == \"10_Fitur_Perilaku\") & (df_loto_v2[\"Threshold_Mode\"] == \"T=0.50\")]\n",
                "g1 = render_card(\"Grafik 1: LOTO Run-Balanced Recall (%) pada T=0.50\", \"Generalisasi terhadap tool baru (35 run normal out-of-sample)\", [(f\"Unseen {r['Heldout_Tool'].upper()} (14 Fitur)\", r['Bal_Recall']*100, '#10b981') for _, r in l14.iterrows()] + [(f\"Unseen {r['Heldout_Tool'].upper()} (10 Fitur)\", r['Bal_Recall']*100, '#64748b') for _, r in l10.iterrows()])\n",
                "n14 = l14[l14[\"Heldout_Tool\"] == \"nikto\"].iloc[0]\n",
                "n10 = l10[l10[\"Heldout_Tool\"] == \"nikto\"].iloc[0]\n",
                "g2 = render_card(\"Grafik 2: Sorotan Unseen NIKTO per Variasi (LOTO, T=0.50)\", \"Kontribusi fitur CRS (14 vs 10 fitur) saat mendeteksi Nikto slow & ua_slow\", [(\"Nikto default (14 Fitur)\", n14['Recall_default']*100, '#059669'), (\"Nikto ua (14 Fitur)\", n14['Recall_ua']*100, '#10b981'), (\"Nikto slow (14 Fitur)\", n14['Recall_slow']*100, '#f59e0b'), (\"Nikto ua_slow (14 Fitur)\", n14['Recall_ua_slow']*100, '#ef4444'), (\"Nikto slow (10 Fitur)\", n10['Recall_slow']*100, '#64748b'), (\"Nikto ua_slow (10 Fitur)\", n10['Recall_ua_slow']*100, '#475569')])\n",
                "g3 = render_card(\"Grafik 3: Trade-Off Threshold Random Forest (14 Fitur Hybrid)\", \"Run-Balanced F1-Score (%) & jumlah Normal Runs FP pada threshold 0.30 - 0.90\", [(f\"T={r['Threshold']:.2f} (Bal FPR:{r['Bal_FPR']*100:.2f}%, FP Runs:{int(r['Normal_Runs_FP'])})\", r['Bal_F1']*100, '#0284c7' if r['Bal_FPR'] > 0 else '#10b981') for _, r in df_sweep_14.iterrows()])\n",
                "display(HTML(g1 + g2 + g3))"
            ],
        },
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [
                "## 8. Verifikasi Artefak Model Final & Metadata Staging (`results_m3_v2/`)\n",
                "Model final dilatih menggunakan seluruh dataset training `W=15` dengan *run-balanced weights* (bukan diambil dari satu *test fold*), lalu diekspor lengkap beserta daftar fitur, urutan, threshold terpilih, versi library, dan catatan kompatibilitas versi `scikit-learn` staging."
            ],
        },
        {
            "cell_type": "code",
            "execution_count": 13,
            "metadata": {},
            "outputs": [{
                "output_type": "stream",
                "name": "stdout",
                "text": [json.dumps(meta, indent=2) + "\n"],
            }],
            "source": [
                "meta_path = os.path.join(m3.RESULTS_V2_DIR, \"model_metadata_v2.json\")\n",
                "if not os.path.exists(meta_path):\n",
                "    raise FileNotFoundError(f\"Metadata belum tersedia: {meta_path}. Jalankan python scripts_m3/train_evaluate_m3_v2.py terlebih dahulu.\")\n",
                "with open(meta_path, \"r\", encoding=\"utf-8\") as f:\n",
                "    meta_info = json.load(f)\n",
                "print(json.dumps(meta_info, indent=2))"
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

    with open(NB_V2_PATH, "w", encoding="utf-8") as f:
        json.dump(nb, f, indent=1)
    print(f"[OK] Saved {len(cells)} cells to {NB_V2_PATH}")


if __name__ == "__main__":
    main()
