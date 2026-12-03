#!/usr/bin/env python3
"""Generate scripts_m3/M3_RandomForest_Evaluation_v3.ipynb (clean, reproducible notebook for BAB IV & Bimbingan)."""
import os
import nbformat as nbf

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NB_PATH = os.path.join(BASE_DIR, "scripts_m3", "M3_RandomForest_Evaluation_v3.ipynb")

nb = nbf.v4.new_notebook()
cells = []

cells.append(nbf.v4.new_markdown_cell("""# Evaluasi M3 v3 — Validasi Eksternal Dataset Sekunder (AIT Log Data Set V2 & CSIC 2010)
**Hybrid Web Application Firewall (ModSecurity + Random Forest) — Platform Rolepath**

Notebook ini mendokumentasikan hasil evaluasi tambahan untuk menjawab masukan dosen pembimbing terkait validasi eksternal di luar data staging Rolepath:
1. **AIT Log Data Set V2 (`russellmitchell`)**: Log Apache nyata dari server lain (*intranet*, *cloud*, *mail*) dengan 2 tool scanner baru yang tidak ada di Rolepath (**`dirb`** dan **`wpscan`**), diekstrak menjadi **10 Fitur Perilaku** pada *sliding window* `W = 15, step = 5`.
2. **Perbandingan 4 Skenario**:
   - Primer Rolepath Saja (*5-Fold GroupKFold*)
   - **Zero-Shot Lintas-Server** (Latih Rolepath saja → Uji AIT)
   - Sekunder AIT Saja (*5-Fold GroupKFold*)
   - **Model Gabungan v3** (Rolepath + AIT, *5-Fold GroupKFold* anti-leakage)
3. **CSIC 2010 HTTP Dataset (61.065 request)**: Evaluasi pelengkap anomali isi request (SQLi, XSS, path traversal, dll.)."""))

cells.append(nbf.v4.new_code_cell("""import json, os
import pandas as pd
from IPython.display import Image, display

RESULTS_DIR = os.path.join("..", "results_m3_v3")
with open(os.path.join(RESULTS_DIR, "model_metadata_v3.json"), "r", encoding="utf-8") as f:
    meta = json.load(f)

print("Sklearn version :", meta["sklearn_version"])
print("Dataset Primer  :", meta["datasets"]["primary_rolepath"])
print("Dataset AIT V2  :", meta["datasets"]["secondary_ait_russellmitchell"])
print("Dataset CSIC2010:", meta["datasets"]["secondary_csic_2010"])"""))

cells.append(nbf.v4.new_markdown_cell("""## 1. Perbandingan Lintas-Dataset (10 Fitur Perilaku, `W = 15`)
Tabel di bawah menunjukkan hasil *Run-Balanced* dan *Raw* pada seluruh skenario evaluasi."""))

cells.append(nbf.v4.new_code_cell("""df_comp = pd.read_csv(os.path.join(RESULTS_DIR, "m3_v3_cross_dataset_comparison.csv"))
cols = ["Scenario", "Bal_Accuracy", "Bal_Precision", "Bal_Recall", "Bal_F1", "Bal_FPR", "Bal_ROC_AUC", "FP_Raw", "FN_Raw"]
df_show = df_comp[cols].copy()
for c in ["Bal_Accuracy", "Bal_Precision", "Bal_Recall", "Bal_F1", "Bal_FPR", "Bal_ROC_AUC"]:
    df_show[c] = (df_show[c] * 100).round(2)
display(df_show)"""))

cells.append(nbf.v4.new_code_cell("""display(Image(filename=os.path.join(RESULTS_DIR, "m3_v3_cross_dataset_comparison.png"), width=820))"""))

cells.append(nbf.v4.new_markdown_cell("""## 2. Rincian Zero-Shot per Tool di AIT (`dirb`, `wpscan`, & Trafik Normal)
Mengukur kemampuan model yang **hanya dilatih di Rolepath** saat langsung dihadapkan pada server & scanner baru di AIT."""))

cells.append(nbf.v4.new_code_cell("""df_tools = pd.read_csv(os.path.join(RESULTS_DIR, "m3_v3_ait_zeroshot_by_tool.csv"))
df_tools["Predicted_Scan_Rate_%"] = (df_tools["Predicted_Scan_Rate"] * 100).round(2)
df_tools["Correct_Rate_%"] = (df_tools["Correct_Rate"] * 100).round(2)
df_tools["Mean_Prob"] = df_tools["Mean_Prob"].round(4)
display(df_tools[["AIT_Tool", "True_Label", "Windows", "Threshold", "Predicted_Scan_Rate_%", "Correct_Rate_%", "Mean_Prob"]])"""))

cells.append(nbf.v4.new_markdown_cell("""## 3. Threshold Sweep Model Gabungan v3 (Rolepath + AIT)"""))

cells.append(nbf.v4.new_code_cell("""df_sweep = pd.read_csv(os.path.join(RESULTS_DIR, "m3_v3_combined_threshold_sweep.csv"))
for c in ["Bal_Accuracy", "Bal_Precision", "Bal_Recall", "Bal_F1", "Bal_FPR", "Raw_F1", "Raw_FPR"]:
    df_sweep[c] = (df_sweep[c] * 100).round(2)
display(df_sweep)"""))

cells.append(nbf.v4.new_markdown_cell("""## 4. Uji Pelengkap CSIC 2010 HTTP Dataset (61.065 Request)
CSIC 2010 tidak memiliki kolom IP, timestamp, dan status HTTP 404, sehingga evaluasi dilakukan pada tingkat fitur isi request (5-Fold StratifiedKFold). Hasil ini sekaligus menunjukkan mengapa fitur perilaku temporal (`W = 15`) sangat penting untuk melengkapi fitur isi request tunggal."""))

cells.append(nbf.v4.new_code_cell("""df_csic = pd.read_csv(os.path.join(RESULTS_DIR, "m3_v3_csic2010_evaluation.csv"))
for c in ["Accuracy", "Precision", "Recall", "F1_Score", "FPR", "ROC_AUC"]:
    df_csic[c] = (df_csic[c] * 100).round(2)
display(df_csic[["Scenario", "Total_Samples", "Accuracy", "Precision", "Recall", "F1_Score", "FPR", "ROC_AUC"]])"""))

nb["cells"] = cells
nb["metadata"]["kernelspec"] = {
    "display_name": "Python 3",
    "language": "python",
    "name": "python3",
}
with open(NB_PATH, "w", encoding="utf-8") as f:
    nbf.write(nb, f)
print("Notebook saved:", NB_PATH)
