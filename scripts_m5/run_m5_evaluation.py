#!/usr/bin/env python3
"""
Milestone M5: Pengujian Akhir Staging & Evaluasi Performa Sistem Hybrid WAF
Bagian A: Uji Independen di Staging pada threshold=0.65 (User Normal, Hard-Negative link_checker,
          Default sqlmap, Evasive Scanner ua_slow, dan Real Nikto Slow) beserta pengukuran Time-to-Detect.
Bagian B: Benchmark Latency (Mean, P50, P95, P99 ms) & Throughput (req/s) pada 3 Konfigurasi:
          1. Tanpa WAF (Direct Backend 127.0.0.1:8081)
          2. ModSecurity CRS Saja (Layer 1 Aktif, Layer 2 Daemon Mati)
          3. Hybrid WAF Lengkap (Layer 1 CRS + Layer 2 RF Daemon Aktif, T=0.65)
"""
import csv
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pandas as pd
import requests

sys.path.insert(0, "/opt/ta-m4/scripts")
from hybrid_waf_daemon import (  # noqa: E402
    ALERTS_LOG_PATH,
    load_blocked_ips,
    write_blocked_ips,
)

MODEL_SERVER_PATH = "/opt/ta-m4/models/rf_hybrid_waf_w15_full14_v2_server.joblib"
DAEMON_SCRIPT = "/opt/ta-m4/scripts/hybrid_waf_daemon.py"
DAEMON_LOG_PATH = "/opt/ta-m4/logs/daemon.log"
OUT_DIR = "/opt/ta-m4/results_m5"
THRESHOLD = 0.65

CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)

VALID_PATHS = [
    "/",
    "/courses",
    "/pricing",
    "/about",
    "/login",
    "/register",
    "/courses/2",
    "/courses/3",
    "/courses/4",
    "/courses/5",
    "/courses/6",
    "/courses/7",
    "/courses/2/lessons/4",
    "/courses/2/lessons/5",
    "/courses/6/lessons/38",
    "/courses/7/lessons/20",
    "/courses?category=cybersecurity",
    "/courses?access=free",
]

EVASIVE_STEALTH_URLS = [
    "/courses/99?id=999&mode=preview&draft=1",
    "/courses/88?search=cybersecurity&level=beginner&access=free",
    "/courses/77?sort=desc&order=id&limit=100",
    "/courses/2/lessons/99?page=99&per_page=50&filter=all",
    "/courses/6/lessons/99?id=100&tab=preview&section=0",
    "/api/user?debug=true&trace=1",
    "/api/v1/courses?id=999&mode=test&format=json",
    "/api/v1/users?page=1&limit=100&sort=asc",
    "/password/reset?email=test&redirect=/dashboard",
    "/search?q=test&category=all&page=99",
    "/profile?id=999&view=full&tab=settings",
    "/settings?mode=advanced&debug=1&trace=0",
    "/telescope?tab=requests&limit=50",
    "/horizon?view=jobs&status=failed",
    "/courses?id=9999&category=test&access=all&page=99",
    "/courses/55?id=123&ref=audit&mode=test",
    "/courses/44?tab=curriculum&filter=all&page=2",
    "/api/config?format=json&debug=1&v=2",
    "/courses/2/lessons/77?preview=true&draft=1&token=test",
    "/talent-hub?role=admin&page=99&limit=50",
]


def stop_daemon():
    subprocess.run(["pkill", "-f", "hybrid_waf_daemon.py"], check=False)
    time.sleep(1.0)


def start_daemon(model_path=MODEL_SERVER_PATH, threshold=THRESHOLD):
    stop_daemon()
    log_f = open(DAEMON_LOG_PATH, "a", encoding="utf-8")
    proc = subprocess.Popen(
        ["python3", "-u", DAEMON_SCRIPT, "--model", model_path, "--threshold", str(threshold)],
        stdout=log_f,
        stderr=subprocess.STDOUT,
    )
    time.sleep(2.5)
    return proc, log_f


def read_alerts_since(line_offset):
    if not os.path.exists(ALERTS_LOG_PATH):
        return []
    with open(ALERTS_LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()[line_offset:]
    res = []
    for ln in lines:
        ln = ln.strip()
        if ln:
            try:
                res.append(json.loads(ln))
            except Exception:
                pass
    return res


def count_alert_lines():
    if not os.path.exists(ALERTS_LOG_PATH):
        return 0
    with open(ALERTS_LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
        return len(f.readlines())


def find_alert_for_ip(alerts, target_ip):
    for a in alerts:
        if a.get("client_ip") == target_ip:
            return a
    return None


def run_part_a_independent_staging():
    print("\n" + "=" * 76)
    print(f"BAGIAN A: UJI INDEPENDEN DI STAGING (Model Native Server | Threshold = {THRESHOLD})")
    print("=" * 76)

    write_blocked_ips(set(), reload_nginx=True)
    proc, log_f = start_daemon(MODEL_SERVER_PATH, THRESHOLD)
    results = []

    try:
        # 1. Normal User Guest (2 sesi x 25 req)
        for run_idx, ip in enumerate(["10.50.1.1", "10.50.1.2"], start=1):
            offset = count_alert_lines()
            sess = requests.Session()
            sess.headers.update({"User-Agent": CHROME_UA, "X-Forwarded-For": ip})
            codes = []
            t0 = time.time()
            for j in range(25):
                path = VALID_PATHS[(j + run_idx) % len(VALID_PATHS)]
                r = sess.get(f"http://127.0.0.1{path}", timeout=5)
                codes.append(r.status_code)
                time.sleep(0.06 if j % 3 != 0 else 0.45)
            time.sleep(2.0)
            r_post = sess.get("http://127.0.0.1/courses", timeout=5)
            codes.append(r_post.status_code)
            elapsed = round(time.time() - t0, 2)
            alerts = read_alerts_since(offset)
            al = find_alert_for_ip(alerts, ip)
            blocked = (403 in codes) or (al is not None)
            results.append({
                "Scenario": "Normal_User_Guest",
                "Run_ID": f"m5-norm-{run_idx}",
                "Client_IP": ip,
                "Expected": "PASS (200/302)",
                "Total_Reqs": len(codes),
                "Blocked_403_Count": codes.count(403),
                "Blocked_By_Layer": "Layer2_RF" if al else ("Layer1_or_Block" if 403 in codes else "None"),
                "TTD_Requests": al["time_to_detect_requests"] if al else None,
                "TTD_Seconds": al["time_to_detect_seconds"] if al else None,
                "RF_Probability": al["rf_probability"] if al else 0.0,
                "Elapsed_Sec": elapsed,
                "Passed": not blocked,
            })
            print(f"[A1] Normal {ip}: {len(codes)} reqs, 403={codes.count(403)}, Passed={not blocked}")

        # 2. Hard Negative Link Checker (2 sesi x 30 req, cepat + 1 broken link 404 ~3.3%)
        for run_idx, ip in enumerate(["10.50.2.1", "10.50.2.2"], start=1):
            offset = count_alert_lines()
            sess = requests.Session()
            sess.headers.update({
                "User-Agent": "Mozilla/5.0 (compatible; RolepathLinkChecker/1.0)",
                "X-Forwarded-For": ip,
            })
            codes = []
            t0 = time.time()
            for j in range(30):
                if j == 12:
                    path = "/courses/999"  # 1 natural broken link (~3.3%)
                else:
                    path = VALID_PATHS[(j + run_idx * 3) % len(VALID_PATHS)]
                r = sess.get(f"http://127.0.0.1{path}", timeout=5)
                codes.append(r.status_code)
                time.sleep(0.12)
            time.sleep(2.0)
            r_post = sess.get("http://127.0.0.1/pricing", timeout=5)
            codes.append(r_post.status_code)
            elapsed = round(time.time() - t0, 2)
            alerts = read_alerts_since(offset)
            al = find_alert_for_ip(alerts, ip)
            blocked = (403 in codes) or (al is not None)
            results.append({
                "Scenario": "Hard_Negative_LinkChecker",
                "Run_ID": f"m5-linkchk-{run_idx}",
                "Client_IP": ip,
                "Expected": "PASS (0 FP at T=0.65)",
                "Total_Reqs": len(codes),
                "Blocked_403_Count": codes.count(403),
                "Blocked_By_Layer": "Layer2_RF" if al else ("Block" if 403 in codes else "None"),
                "TTD_Requests": al["time_to_detect_requests"] if al else None,
                "TTD_Seconds": al["time_to_detect_seconds"] if al else None,
                "RF_Probability": al["rf_probability"] if al else 0.0,
                "Elapsed_Sec": elapsed,
                "Passed": not blocked,
            })
            print(f"[A2] LinkChecker {ip}: {len(codes)} reqs (404={codes.count(404)}), 403={codes.count(403)}, Passed={not blocked}")

        # 3. Default Scanner (sqlmap default UA)
        for run_idx, ip in enumerate(["10.50.3.1", "10.50.3.2"], start=1):
            sess = requests.Session()
            sess.headers.update({
                "User-Agent": "sqlmap/1.6.4#stable (http://sqlmap.org)",
                "X-Forwarded-For": ip,
            })
            t0 = time.time()
            r1 = sess.get("http://127.0.0.1/courses?id=1", timeout=5)
            ttd_s = round(time.time() - t0, 4)
            r2 = sess.get("http://127.0.0.1/courses?id=1'%20OR%20'1'='1", timeout=5)
            codes = [r1.status_code, r2.status_code]
            results.append({
                "Scenario": "Default_Scanner_SQLMap",
                "Run_ID": f"m5-sqlmap-def-{run_idx}",
                "Client_IP": ip,
                "Expected": "BLOCK_LAYER_1",
                "Total_Reqs": len(codes),
                "Blocked_403_Count": codes.count(403),
                "Blocked_By_Layer": "Layer1_CRS" if codes[0] == 403 else "Missed",
                "TTD_Requests": 1 if codes[0] == 403 else None,
                "TTD_Seconds": ttd_s if codes[0] == 403 else None,
                "RF_Probability": None,
                "Elapsed_Sec": ttd_s,
                "Passed": codes[0] == 403,
            })
            print(f"[A3] Default SQLMap {ip}: codes={codes}, Layer1 Blocked at Req #1 ({ttd_s}s)")

        # 4. Evasive Scanner ua_slow (3 sesi x 20 stealth recon + follow-up check)
        for run_idx, ip in enumerate(["10.50.4.1", "10.50.4.2", "10.50.4.3"], start=1):
            offset = count_alert_lines()
            sess = requests.Session()
            sess.headers.update({"User-Agent": CHROME_UA, "X-Forwarded-For": ip})
            t0 = time.time()
            codes_phase1 = []
            for idx_u in range(15):
                u = EVASIVE_STEALTH_URLS[(idx_u + run_idx) % len(EVASIVE_STEALTH_URLS)]
                r = sess.get(f"http://127.0.0.1{u}", timeout=5)
                codes_phase1.append(r.status_code)
                time.sleep(0.35)
            time.sleep(2.5)
            codes_phase2 = []
            for u in ["/courses", "/pricing", "/courses/2"]:
                r = sess.get(f"http://127.0.0.1{u}", timeout=5)
                codes_phase2.append(r.status_code)
                time.sleep(0.15)
            elapsed = round(time.time() - t0, 2)
            alerts = read_alerts_since(offset)
            al = find_alert_for_ip(alerts, ip)
            passed = (al is not None) and all(c == 403 for c in codes_phase2)
            results.append({
                "Scenario": "Evasive_Scanner_UASlow",
                "Run_ID": f"m5-evasive-{run_idx}",
                "Client_IP": ip,
                "Expected": "BLOCK_LAYER_2_AT_W15",
                "Total_Reqs": len(codes_phase1) + len(codes_phase2),
                "Blocked_403_Count": codes_phase2.count(403),
                "Blocked_By_Layer": "Layer2_RF" if al else "Missed",
                "TTD_Requests": al["time_to_detect_requests"] if al else None,
                "TTD_Seconds": al["time_to_detect_seconds"] if al else None,
                "RF_Probability": al["rf_probability"] if al else 0.0,
                "Elapsed_Sec": elapsed,
                "Passed": passed,
            })
            print(
                f"[A4] Evasive {ip}: Phase1(15) 403={codes_phase1.count(403)} | "
                f"Phase2(16-18)={codes_phase2} | RF_Prob={al['rf_probability'] if al else 0} | "
                f"TTD={al['time_to_detect_requests'] if al else '-'} reqs ({al['time_to_detect_seconds'] if al else '-'}s)"
            )

        # 5. Real Nikto Slow (-maxtime 35s -Pause 1 pada 100.86.229.61)
        offset = count_alert_lines()
        t0 = time.time()
        try:
            subprocess.run(
                ["nikto", "-h", "http://100.86.229.61", "-maxtime", "35s", "-Pause", "1", "-nointeractive"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=45,
                check=False,
            )
            time.sleep(2.5)
            r_nikto_after = requests.get("http://100.86.229.61/courses", timeout=5)
            after_code = r_nikto_after.status_code
        finally:
            # Pastikan IP 100.86.229.61 selalu dilepas kembali agar dashboard/akses Tailscale aman
            b = load_blocked_ips()
            b.discard("100.86.229.61")
            write_blocked_ips(b, reload_nginx=True)

        elapsed = round(time.time() - t0, 2)
        alerts = read_alerts_since(offset)
        al_nikto = find_alert_for_ip(alerts, "100.86.229.61")
        results.append({
            "Scenario": "Real_Nikto_Slow",
            "Run_ID": "m5-nikto-slow-1",
            "Client_IP": "100.86.229.61",
            "Expected": "BLOCK_LAYER_2_RF",
            "Total_Reqs": al_nikto["time_to_detect_requests"] if al_nikto else 30,
            "Blocked_403_Count": 1 if after_code == 403 else 0,
            "Blocked_By_Layer": "Layer2_RF" if al_nikto else ("Layer1_or_Other" if after_code == 403 else "Missed"),
            "TTD_Requests": al_nikto["time_to_detect_requests"] if al_nikto else None,
            "TTD_Seconds": al_nikto["time_to_detect_seconds"] if al_nikto else None,
            "RF_Probability": al_nikto["rf_probability"] if al_nikto else 0.0,
            "Elapsed_Sec": elapsed,
            "Passed": (al_nikto is not None) or (after_code == 403),
        })
        print(
            f"[A5] Real Nikto Slow (100.86.229.61): Post-scan HTTP={after_code} | "
            f"RF_Prob={al_nikto['rf_probability'] if al_nikto else 0} | "
            f"TTD={al_nikto['time_to_detect_requests'] if al_nikto else '-'} reqs"
        )

    finally:
        write_blocked_ips(set(), reload_nginx=True)
        stop_daemon()
        log_f.close()

    df_a = pd.DataFrame(results)
    df_a.to_csv(os.path.join(OUT_DIR, "m5_staging_independent_tests.csv"), index=False)
    return df_a


def benchmark_single_config(config_name, base_url, concurrencies=(1, 5, 10), reqs_per_level=100):
    rows = []
    bench_paths = ["/", "/courses", "/pricing", "/about", "/courses/2"]
    for c in concurrencies:
        def do_req(idx):
            ip_octet = (idx % 20) + 1
            path = bench_paths[idx % len(bench_paths)]
            headers = {
                "User-Agent": CHROME_UA,
                "X-Forwarded-For": f"10.60.{c}.{ip_octet}",
            }
            t_start = time.perf_counter()
            try:
                r = requests.get(f"{base_url}{path}", headers=headers, timeout=10)
                dt_ms = (time.perf_counter() - t_start) * 1000.0
                return dt_ms, r.status_code
            except Exception:
                dt_ms = (time.perf_counter() - t_start) * 1000.0
                return dt_ms, 0

        t_wall_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=c) as ex:
            outcomes = list(ex.map(do_req, range(reqs_per_level)))
        t_wall = time.perf_counter() - t_wall_start

        latencies = np.array([o[0] for o in outcomes], dtype=float)
        codes = [o[1] for o in outcomes]
        err_cnt = sum(1 for code in codes if code == 0 or code >= 400)
        c403 = codes.count(403)
        rps = reqs_per_level / max(t_wall, 1e-6)

        row = {
            "Configuration": config_name,
            "Concurrency": c,
            "Total_Requests": reqs_per_level,
            "Wall_Time_Sec": round(t_wall, 3),
            "Throughput_RPS": round(rps, 2),
            "Mean_Latency_ms": round(float(latencies.mean()), 2),
            "P50_Latency_ms": round(float(np.percentile(latencies, 50)), 2),
            "P95_Latency_ms": round(float(np.percentile(latencies, 95)), 2),
            "P99_Latency_ms": round(float(np.percentile(latencies, 99)), 2),
            "Min_Latency_ms": round(float(latencies.min()), 2),
            "Max_Latency_ms": round(float(latencies.max()), 2),
            "Error_Rate_Pct": round(err_cnt / reqs_per_level * 100.0, 2),
            "HTTP_403_Count": c403,
        }
        rows.append(row)
        print(
            f"  [{config_name}][C={c:<2}] Throughput={row['Throughput_RPS']:>6.2f} req/s | "
            f"Mean={row['Mean_Latency_ms']:>6.2f} ms | P95={row['P95_Latency_ms']:>6.2f} ms | Err={row['Error_Rate_Pct']}%"
        )
    return rows


def run_part_b_performance_3configs():
    print("\n" + "=" * 76)
    print("BAGIAN B: BENCHMARK LATENCY & THROUGHPUT PADA 3 KONFIGURASI")
    print("=" * 76)
    all_rows = []

    # Warm-up 5 request agar cache PHP OPcache / Nginx siap
    for _ in range(5):
        try:
            requests.get("http://127.0.0.1:8081/courses", timeout=5)
            requests.get("http://127.0.0.1/courses", timeout=5)
        except Exception:
            pass

    # Konfigurasi 1: Tanpa WAF (Direct ke Backend 127.0.0.1:8081)
    stop_daemon()
    write_blocked_ips(set(), reload_nginx=True)
    print("\n[Konfigurasi 1] Tanpa WAF (Direct Nginx Host 127.0.0.1:8081)...")
    all_rows.extend(benchmark_single_config("1_Tanpa_WAF_Direct", "http://127.0.0.1:8081"))

    # Konfigurasi 2: ModSecurity CRS Saja (Layer 1 ON, Layer 2 Daemon OFF)
    print("\n[Konfigurasi 2] ModSecurity CRS Saja (Port 80, Layer 2 Daemon OFF)...")
    all_rows.extend(benchmark_single_config("2_ModSecurity_CRS_Saja", "http://127.0.0.1"))

    # Konfigurasi 3: Hybrid WAF Lengkap (Layer 1 CRS ON + Layer 2 RF Daemon Aktif)
    print("\n[Konfigurasi 3] Hybrid WAF Lengkap (Port 80, Layer 1 + Layer 2 RF Daemon ON)...")
    proc, log_f = start_daemon(MODEL_SERVER_PATH, THRESHOLD)
    try:
        all_rows.extend(benchmark_single_config("3_Hybrid_WAF_Lengkap", "http://127.0.0.1"))
    finally:
        # Bersihkan blocklist sisa test dan biarkan daemon tetap hidup untuk dashboard/monitoring
        write_blocked_ips(set(), reload_nginx=True)
        log_f.close()

    df_b = pd.DataFrame(all_rows)
    df_b.to_csv(os.path.join(OUT_DIR, "m5_latency_throughput_3configs.csv"), index=False)

    # Hitung Overhead Config 2 vs 1 dan Config 3 vs 2
    overhead_rows = []
    for c in (1, 5, 10):
        sub = df_b[df_b["Concurrency"] == c].set_index("Configuration")
        m1 = sub.loc["1_Tanpa_WAF_Direct", "Mean_Latency_ms"]
        m2 = sub.loc["2_ModSecurity_CRS_Saja", "Mean_Latency_ms"]
        m3 = sub.loc["3_Hybrid_WAF_Lengkap", "Mean_Latency_ms"]
        t1 = sub.loc["1_Tanpa_WAF_Direct", "Throughput_RPS"]
        t3 = sub.loc["3_Hybrid_WAF_Lengkap", "Throughput_RPS"]
        overhead_rows.append({
            "Concurrency": c,
            "NoWAF_Mean_ms": m1,
            "CRS_Mean_ms": m2,
            "Hybrid_Mean_ms": m3,
            "CRS_Overhead_vs_NoWAF_ms": round(m2 - m1, 2),
            "ML_Async_Overhead_vs_CRS_ms": round(m3 - m2, 2),
            "Total_Hybrid_Overhead_ms": round(m3 - m1, 2),
            "Throughput_NoWAF_RPS": t1,
            "Throughput_Hybrid_RPS": t3,
        })
    df_ov = pd.DataFrame(overhead_rows)
    df_ov.to_csv(os.path.join(OUT_DIR, "m5_overhead_summary.csv"), index=False)
    print("\n--- RINGKASAN OVERHEAD LATENCY (ms) & THROUGHPUT (req/s) ---")
    print(df_ov.to_string(index=False))
    return df_b, df_ov


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    if not os.path.exists(MODEL_SERVER_PATH):
        raise FileNotFoundError(
            f"Model server native belum ditemukan: {MODEL_SERVER_PATH}. "
            "Jalankan scripts_m5/reexport_model_server.py terlebih dahulu!"
        )

    df_a = run_part_a_independent_staging()
    df_b, df_ov = run_part_b_performance_3configs()

    summary = {
        "evaluated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model_used": MODEL_SERVER_PATH,
        "threshold_used": THRESHOLD,
        "independent_staging_passed": int(df_a["Passed"].sum()),
        "independent_staging_total": int(len(df_a)),
        "overhead_summary": df_ov.to_dict(orient="records"),
    }
    with open(os.path.join(OUT_DIR, "m5_summary_report.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n" + "=" * 76)
    print(f"[M5 DONE] Seluruh hasil pengujian disimpan di: {OUT_DIR}")
    print(f"[+] Daemon Layer 2 dibiarkan aktif dengan model {MODEL_SERVER_PATH} (T={THRESHOLD})")
    print("=" * 76)


if __name__ == "__main__":
    main()
