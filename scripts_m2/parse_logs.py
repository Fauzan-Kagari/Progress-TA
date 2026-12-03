#!/usr/bin/env python3
import csv
import json
import os
import re
from collections import defaultdict, deque
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs
import pandas as pd

MANIFEST_PATH = "/opt/ta-m2/dataset/runs_manifest.csv"
OUT_REQUESTS_CSV = "/opt/ta-m2/dataset/parsed_requests.csv"
OUT_WINDOWS_CSV = "/opt/ta-m2/dataset/window_features_w15.csv"
WINDOW_SIZE = 15

SENSITIVE_PATTERNS = re.compile(
    r"(\.env|\.git|\.sql|\.bak|\.zip|wp-admin|wp-login|phpmyadmin|/admin|/config|etc/passwd|\.\./)",
    re.IGNORECASE,
)
EXTERNAL_ASSET_PATHS = {"/NvOEaoh.jpg", "/QHyOff8.jpg", "/iTqeBEM.png"}
SCANNER_UA_PATTERNS = re.compile(
    r"(sqlmap|nikto|zaproxy|owasp|nmap|nuclei|gobuster|dirbuster|wfuzz|curl|python-requests)",
    re.IGNORECASE,
)


def parse_modsec_timestamp(ts_str):
    try:
        # ModSecurity audit log container memakai UTC
        dt = datetime.strptime(ts_str, "%a %b %d %H:%M:%S %Y")
        return dt.replace(tzinfo=timezone.utc).timestamp()
    except Exception:
        return 0.0


def load_access_msec_index(access_log_path):
    """Baca Nginx access log berformat JSON ($msec) untuk mendapatkan resolusi milidetik."""
    by_exact = defaultdict(deque)
    by_port_method = defaultdict(deque)
    if not os.path.exists(access_log_path):
        return by_exact, by_port_method
    with open(access_log_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                msec = float(rec.get("msec", 0.0))
                ip = rec.get("client_ip", "")
                port = int(rec.get("client_port", 0) or 0)
                method = rec.get("method", "GET")
                uri = rec.get("uri", "/")
                entry = (msec, rec)
                by_exact[(ip, port, method, uri)].append(entry)
                by_port_method[(ip, port, method)].append(entry)
            except Exception:
                continue
    return by_exact, by_port_method


def pop_matching_msec(queues, key, modsec_ts):
    q = queues.get(key)
    if not q:
        return None
    for idx, (msec, _) in enumerate(q):
        if modsec_ts == 0.0 or abs(msec - modsec_ts) <= 3.0:
            item = q[idx]
            del q[idx]
            return item[0]
    return None


def parse_single_line(obj, seq_idx, run_id, label, tool, variation, by_exact, by_port_method):
    tx = obj.get("transaction", {})
    req = tx.get("request", {})
    resp = tx.get("response", {})
    msgs = tx.get("messages", []) or obj.get("messages", [])

    client_ip = tx.get("client_ip", "")
    client_port = int(tx.get("client_port", 0) or 0)
    method = req.get("method", "GET")
    uri = req.get("uri", "/")
    modsec_ts = parse_modsec_timestamp(tx.get("time_stamp", ""))

    # Cocokkan dengan timestamp milidetik ($msec) dari Nginx access log
    ts = pop_matching_msec(by_exact, (client_ip, client_port, method, uri), modsec_ts)
    if ts is None:
        ts = pop_matching_msec(by_port_method, (client_ip, client_port, method), modsec_ts)
    if ts is None:
        ts = modsec_ts

    parsed_uri = urlparse(uri)
    path = parsed_uri.path or "/"
    query_params = parse_qs(parsed_uri.query, keep_blank_values=True)
    num_params = len(query_params)

    body = req.get("body", "") or ""
    payload_len = len(parsed_uri.query) + len(body)

    headers = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
    ua = headers.get("user-agent", "")

    rule_ids = []
    scanner_rule_hit = 0
    anomaly_score = 0
    for m in msgs:
        details = m.get("details", {})
        rid = str(details.get("ruleId", ""))
        if rid:
            rule_ids.append(rid)
        if rid.startswith("913"):
            scanner_rule_hit = 1
        match_str = details.get("match", "")
        if rid == "949110":
            m_score = re.search(r"Value:\s*`(\d+)'", match_str)
            if m_score:
                anomaly_score = int(m_score.group(1))

    http_code = int(resp.get("http_code", 0) or 0)

    return {
        "run_id": run_id,
        "seq_idx": seq_idx,
        "label": 1 if label == "scanning" else 0,
        "label_name": label,
        "tool": tool,
        "variation": variation,
        "client_ip": client_ip,
        "timestamp": ts,
        "method": method,
        "path": path,
        "num_params": num_params,
        "payload_len": payload_len,
        "is_sensitive_path": 1 if SENSITIVE_PATTERNS.search(uri) else 0,
        "http_code": http_code,
        "is_404": 1 if http_code == 404 else 0,
        "is_error": 1 if http_code >= 400 else 0,
        "scanner_rule_913": scanner_rule_hit,
        "crs_rule_count": len([r for r in rule_ids if r != "949110"]),
        "anomaly_score": anomaly_score,
        "ua_is_known_scanner": 1 if SCANNER_UA_PATTERNS.search(ua) else 0,
    }


def build_windows(df_run, window_size=WINDOW_SIZE, step=5):
    windows = []
    n = len(df_run)
    if n < window_size:
        return windows
    df_run = df_run.sort_values(["timestamp", "seq_idx"], kind="mergesort").reset_index(drop=True)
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
            # Kelompok 1: Fitur Permintaan
            "mean_num_params": w["num_params"].mean(),
            "max_payload_len": w["payload_len"].max(),
            "mean_payload_len": w["payload_len"].mean(),
            "sensitive_path_ratio": w["is_sensitive_path"].mean(),
            # Kelompok 2: Fitur Jendela / Sesi
            "unique_endpoints": w["path"].nunique(),
            "error_404_ratio": w["is_404"].mean(),
            "error_total_ratio": w["is_error"].mean(),
            "request_rate_per_sec": len(w) / duration,
            "mean_interval": diffs.mean() if len(diffs) > 0 else 0.0,
            "std_interval": diffs.std() if len(diffs) > 1 else 0.0,
            # Kelompok 3: Fitur Signature CRS & User-Agent
            "scanner_rule_913_hits": w["scanner_rule_913"].sum(),
            "mean_crs_rule_count": w["crs_rule_count"].mean(),
            "max_anomaly_score": w["anomaly_score"].max(),
            "ua_scanner_ratio": w["ua_is_known_scanner"].mean(),
        })
    return windows


def main():
    if not os.path.exists(MANIFEST_PATH):
        print("Manifest belum ditemukan:", MANIFEST_PATH)
        return
    all_reqs = []
    all_windows = []
    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            log_file = row["log_file"]
            if not os.path.exists(log_file):
                continue
            access_log_file = log_file.replace(".jsonl", ".access.jsonl")
            by_exact, by_port_method = load_access_msec_index(access_log_file)
            run_reqs = []
            with open(log_file, "r", encoding="utf-8", errors="ignore") as lf:
                for seq_idx, line in enumerate(lf):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        parsed = parse_single_line(
                            obj, seq_idx, row["run_id"], row["label"], row["tool"], row["variation"],
                            by_exact, by_port_method
                        )
                        if parsed["path"] in EXTERNAL_ASSET_PATHS:
                            continue
                        run_reqs.append(parsed)
                        all_reqs.append(parsed)
                    except Exception:
                        continue
            if run_reqs:
                df_run = pd.DataFrame(run_reqs)
                all_windows.extend(build_windows(df_run))

    df_all = pd.DataFrame(all_reqs)
    df_win = pd.DataFrame(all_windows)
    df_all.to_csv(OUT_REQUESTS_CSV, index=False)
    df_win.to_csv(OUT_WINDOWS_CSV, index=False)
    print(f"Total request berhasil diparsing : {len(df_all)} -> {OUT_REQUESTS_CSV}")
    print(f"Total sliding window (W={WINDOW_SIZE}): {len(df_win)} -> {OUT_WINDOWS_CSV}")
    if not df_all.empty:
        frac_nonzero = ((df_all["timestamp"] % 1) != 0).mean() * 100
        print(f"Persentase request beresolusi sub-detik ($msec): {frac_nonzero:.1f}%")
    if not df_win.empty:
        print("\nRingkasan Window per Label & Variasi:")
        print(df_win.groupby(["label_name", "tool", "variation"]).size())


if __name__ == "__main__":
    main()
