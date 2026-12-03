#!/usr/bin/env python3
"""
Milestone M4: Layer 2 Real-Time Hybrid WAF Daemon
Memantau /var/log/modsec_audit.log secara real-time, mengekstrak 14 fitur sliding window (W=15)
per client_ip, mengklasifikasikan dengan Random Forest, dan memblokir IP scanner otomatis di Nginx.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs
import joblib
import numpy as np
import pandas as pd

AUDIT_LOG_PATH = "/var/log/modsec_audit.log"
BLOCKLIST_CONF_PATH = "/opt/waf-rolepath/blocklist_ips.conf"
ALERTS_LOG_PATH = "/opt/ta-m4/logs/alerts.jsonl"
DEFAULT_MODEL_PATH = "/opt/ta-m4/models/rf_hybrid_waf_w15_full14.joblib"

WINDOW_SIZE = 15
EVAL_STEP = 1  # Evaluasi segera saat mencapai W=15 dan setiap request berikutnya
RF_THRESHOLD = 0.50
WHITELIST_IPS = {"127.0.0.1"}  # Hanya berlaku jika request tidak membawa X-Forwarded-For

SENSITIVE_PATTERNS = re.compile(
    r"(\.env|\.git|\.sql|\.bak|\.zip|wp-admin|wp-login|phpmyadmin|/admin|/config|etc/passwd|\.\./)",
    re.IGNORECASE,
)
SCANNER_UA_PATTERNS = re.compile(
    r"(sqlmap|nikto|zaproxy|owasp|nmap|nuclei|gobuster|dirbuster|wfuzz|curl|python-requests)",
    re.IGNORECASE,
)

BLOCKLIST_HEADER = """# Hybrid WAF M4 - Real-IP & Dynamic IP Blocklist (Loaded in Nginx http{} context)
set_real_ip_from 127.0.0.1;
set_real_ip_from 100.86.229.61;
real_ip_header X-Forwarded-For;
real_ip_recursive on;

# --- DYNAMIC BLOCKED IPS ---
"""


def load_blocked_ips():
    blocked = set()
    if not os.path.exists(BLOCKLIST_CONF_PATH):
        return blocked
    with open(BLOCKLIST_CONF_PATH, "r", encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^\s*deny\s+([^\s;]+)\s*;", line)
            if m:
                blocked.add(m.group(1))
    return blocked


def write_blocked_ips(blocked_ips, reload_nginx=True):
    """Tulis ulang file blocklist_ips.conf secara in-place (menjaga inode bind-mount Docker)."""
    content = BLOCKLIST_HEADER
    for ip in sorted(blocked_ips):
        content += f"deny {ip};\n"
    with open(BLOCKLIST_CONF_PATH, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
    if reload_nginx:
        subprocess.run(
            ["docker", "exec", "rolepath-waf", "nginx", "-s", "reload"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def parse_transaction(obj, arrival_ts):
    tx = obj.get("transaction", {})
    req = tx.get("request", {})
    resp = tx.get("response", {})
    msgs = tx.get("messages", []) or obj.get("messages", [])

    headers = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
    # Utamakan X-Forwarded-For jika disetel (agar selaras dengan ngx_http_realip_module)
    xff = headers.get("x-forwarded-for", "").strip()
    if xff:
        client_ip = xff.split(",")[0].strip()
    else:
        client_ip = tx.get("client_ip", "")

    uri = req.get("uri", "/")
    parsed_uri = urlparse(uri)
    path = parsed_uri.path or "/"
    query_params = parse_qs(parsed_uri.query, keep_blank_values=True)
    num_params = len(query_params)

    body = req.get("body", "") or ""
    payload_len = len(parsed_uri.query) + len(body)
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
        "client_ip": client_ip,
        "timestamp": arrival_ts,
        "method": req.get("method", "GET"),
        "uri": uri,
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


def extract_window_features(window_list, feature_order):
    w = pd.DataFrame(window_list)
    diffs = w["timestamp"].diff().dropna()
    duration = max(w["timestamp"].iloc[-1] - w["timestamp"].iloc[0], 0.001)
    feat_dict = {
        "mean_num_params": float(w["num_params"].mean()),
        "max_payload_len": float(w["payload_len"].max()),
        "mean_payload_len": float(w["payload_len"].mean()),
        "sensitive_path_ratio": float(w["is_sensitive_path"].mean()),
        "unique_endpoints": float(w["path"].nunique()),
        "error_404_ratio": float(w["is_404"].mean()),
        "error_total_ratio": float(w["is_error"].mean()),
        "request_rate_per_sec": float(len(w) / duration),
        "mean_interval": float(diffs.mean()) if len(diffs) > 0 else 0.0,
        "std_interval": float(diffs.std()) if len(diffs) > 1 else 0.0,
        "scanner_rule_913_hits": float(w["scanner_rule_913"].sum()),
        "mean_crs_rule_count": float(w["crs_rule_count"].mean()),
        "max_anomaly_score": float(w["anomaly_score"].max()),
        "ua_scanner_ratio": float(w["ua_is_known_scanner"].mean()),
    }
    vec = np.array([[feat_dict[f] for f in feature_order]], dtype=float)
    return vec, feat_dict


def run_daemon(model_path, threshold=RF_THRESHOLD):
    print("=" * 74)
    print("HYBRID WAF LAYER 2 REAL-TIME DAEMON (MODSECURITY + RANDOM FOREST)")
    print("=" * 74)
    bundle = joblib.load(model_path)
    clf = bundle["model"]
    features = bundle["features"]
    print(f"[+] Loaded Model     : {model_path} ({len(features)} features, W={WINDOW_SIZE})")
    print(f"[+] Audit Log Stream : {AUDIT_LOG_PATH}")
    print(f"[+] Nginx Blocklist  : {BLOCKLIST_CONF_PATH}")
    print(f"[+] Alerts Log       : {ALERTS_LOG_PATH}")

    os.makedirs(os.path.dirname(ALERTS_LOG_PATH), exist_ok=True)
    blocked_ips = load_blocked_ips()
    print(f"[+] Currently Blocked: {sorted(blocked_ips) if blocked_ips else 'None'}")
    print("-" * 74)

    ip_windows = defaultdict(lambda: deque(maxlen=WINDOW_SIZE))
    ip_total_reqs = defaultdict(int)
    ip_first_ts = {}

    with open(AUDIT_LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
        # Mulai baca dari akhir file (real-time tail)
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.05)
                continue
            line = line.strip()
            if not line:
                continue
            now_ts = time.time()
            try:
                obj = json.loads(line)
                rec = parse_transaction(obj, now_ts)
            except Exception:
                continue

            ip = rec["client_ip"]
            if not ip or ip in blocked_ips:
                continue

            # Jika request langsung diblokir Layer 1 CRS (HTTP 403 & anomaly_score >= 5), catat log info
            if rec["http_code"] == 403 and rec["anomaly_score"] >= 5 and ip_total_reqs[ip] == 0:
                print(
                    f"[LAYER-1 CRS BLOCK] IP={ip} | URI={rec['uri']} | "
                    f"CRS_Score={rec['anomaly_score']} | Rule913={rec['scanner_rule_913']}"
                )

            if ip not in ip_first_ts:
                ip_first_ts[ip] = now_ts
            ip_total_reqs[ip] += 1
            ip_windows[ip].append(rec)

            req_count = ip_total_reqs[ip]
            if len(ip_windows[ip]) == WINDOW_SIZE and (
                (req_count - WINDOW_SIZE) % EVAL_STEP == 0
            ):
                vec, feat_dict = extract_window_features(list(ip_windows[ip]), features)
                prob_scan = float(clf.predict_proba(vec)[0, 1])

                if prob_scan >= threshold:
                    ttd_seconds = round(now_ts - ip_first_ts[ip], 3)
                    blocked_ips.add(ip)
                    write_blocked_ips(blocked_ips, reload_nginx=True)

                    alert = {
                        "detected_at": datetime.now(timezone.utc).isoformat(),
                        "client_ip": ip,
                        "action": "BLOCKED_NGINX_403",
                        "detector": "Layer2_RandomForest",
                        "rf_probability": round(prob_scan, 4),
                        "threshold": threshold,
                        "time_to_detect_requests": req_count,
                        "time_to_detect_seconds": ttd_seconds,
                        "key_features": {
                            "error_404_ratio": round(feat_dict["error_404_ratio"], 3),
                            "error_total_ratio": round(feat_dict["error_total_ratio"], 3),
                            "unique_endpoints": int(feat_dict["unique_endpoints"]),
                            "mean_num_params": round(feat_dict["mean_num_params"], 3),
                            "request_rate_per_sec": round(feat_dict["request_rate_per_sec"], 3),
                            "std_interval": round(feat_dict["std_interval"], 3),
                            "max_anomaly_score": int(feat_dict["max_anomaly_score"]),
                        },
                    }
                    with open(ALERTS_LOG_PATH, "a", encoding="utf-8") as af:
                        af.write(json.dumps(alert) + "\n")

                    print(
                        f"\n[ALERT][LAYER-2 RF AUTO-BLOCK] IP={ip} | Prob={prob_scan*100:.2f}% | "
                        f"TTD={req_count} reqs ({ttd_seconds:.2f}s) | "
                        f"404={feat_dict['error_404_ratio']:.2f} | "
                        f"uniq_ep={int(feat_dict['unique_endpoints'])} | "
                        f"params={feat_dict['mean_num_params']:.2f} | "
                        f"CRS_max={int(feat_dict['max_anomaly_score'])}\n"
                    )
                else:
                    print(
                        f"[WINDOW OK - NORMAL] IP={ip} | Reqs={req_count} | "
                        f"RF_Prob={prob_scan*100:.2f}% | 404={feat_dict['error_404_ratio']:.2f} | "
                        f"uniq_ep={int(feat_dict['unique_endpoints'])}"
                    )


def main():
    parser = argparse.ArgumentParser(description="Hybrid WAF Layer 2 Real-Time Daemon")
    parser.add_argument("--model", default=DEFAULT_MODEL_PATH, help="Path ke file model .joblib")
    parser.add_argument("--threshold", type=float, default=RF_THRESHOLD, help="Threshold probabilitas RF")
    parser.add_argument("--clear-blocks", action="store_true", help="Bersihkan seluruh IP yang diblokir")
    parser.add_argument("--unblock", metavar="IP", help="Hapus 1 IP dari blocklist Nginx")
    parser.add_argument("--list-blocks", action="store_true", help="Tampilkan daftar IP yang sedang diblokir")
    args = parser.parse_args()

    if args.clear_blocks:
        write_blocked_ips(set(), reload_nginx=True)
        print("[+] Seluruh blocklist IP telah dibersihkan dan Nginx di-reload.")
        return
    if args.unblock:
        b = load_blocked_ips()
        b.discard(args.unblock)
        write_blocked_ips(b, reload_nginx=True)
        print(f"[+] IP {args.unblock} telah dihapus dari blocklist.")
        return
    if args.list_blocks:
        print("Blocked IPs:", sorted(load_blocked_ips()))
        return

    run_daemon(args.model, args.threshold)


if __name__ == "__main__":
    main()
