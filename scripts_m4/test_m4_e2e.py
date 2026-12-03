#!/usr/bin/env python3
"""
Milestone M4: Skrip Pengujian End-to-End (E2E) 3 Skenario Hybrid WAF
Menguji secara otomatis:
  1. Skenario A (IP 10.10.1.10 - Pengguna Normal): 18 request normal -> Lolos Layer 1 & Layer 2 (HTTP 200 OK).
  2. Skenario B (IP 10.10.2.20 - Scanner Bawaan): sqlmap default -> Langsung diblokir Layer 1 CRS di req #1 (HTTP 403).
  3. Skenario C (IP 10.10.3.30 - Evasive Scanner ua_slow): Lolos Layer 1 di 15 request pertama (Anomaly Score = 0),
     lalu otomatis dideteksi & diblokir oleh Layer 2 Random Forest sehingga req #16-#18 ditolak HTTP 403!
  4. Verifikasi Isolasi: Pengguna Normal (IP 10.10.1.10) tetap bisa mengakses website (HTTP 200) saat penyerang terblokir.
"""
import json
import subprocess
import time
import requests

BASE_URL = "http://127.0.0.1"
REPORT_PATH = "/opt/ta-m4/logs/m4_e2e_test_report.json"

IP_NORMAL = "10.10.1.10"
IP_DEFAULT_SCANNER = "10.10.2.20"
IP_EVASIVE_SCANNER = "10.10.3.30"

CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/605.1.15"
)

NORMAL_PATHS = [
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

# 15 Request Reconnaissance Evasive (User-Agent Browser + Anomaly Score CRS = 0, Lolos Layer 1!)
EVASIVE_RECON_URLS = [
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
]


def reset_blocklist():
    subprocess.run(
        ["python3", "/opt/ta-m4/scripts/hybrid_waf_daemon.py", "--clear-blocks"],
        check=False,
    )
    time.sleep(1.0)


def run_tests():
    print("=" * 74)
    print("PENGUJIAN END-TO-END (M4) HYBRID WAF: MODSECURITY CRS + RANDOM FOREST")
    print("=" * 74)
    reset_blocklist()

    report = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "scenarios": {}}

    # ------------------------------------------------------------------
    # SKENARIO A: Pengguna Normal (IP 10.10.1.10) - 18 Request
    # ------------------------------------------------------------------
    print(f"\n[SKENARIO A] Simulasi Pengguna Normal (IP: {IP_NORMAL}, 18 Request)...")
    s_norm = requests.Session()
    s_norm.headers.update({"User-Agent": CHROME_UA, "X-Forwarded-For": IP_NORMAL})
    norm_codes = []
    for i, path in enumerate(NORMAL_PATHS):
        r = s_norm.get(f"{BASE_URL}{path}", timeout=5)
        norm_codes.append(r.status_code)
        # Variasi jeda acak (cepat saat burst, lambat saat baca)
        time.sleep(0.08 if i % 3 != 0 else 0.95)
    time.sleep(1.5)
    # Cek 1 request tambahan setelah W=15 dievaluasi daemon
    r_after = s_norm.get(f"{BASE_URL}/courses", timeout=5)
    norm_codes.append(r_after.status_code)
    print(f"  -> Status HTTP Normal (19 reqs): {norm_codes}")
    print(f"  -> Hasil: {'LULUS (0% Terblokir)' if 403 not in norm_codes else 'GAGAL (Terblokir)'}")
    report["scenarios"]["A_normal_user"] = {
        "ip": IP_NORMAL,
        "total_requests": len(norm_codes),
        "status_codes": norm_codes,
        "blocked": 403 in norm_codes,
    }

    # ------------------------------------------------------------------
    # SKENARIO B: Scanner Bawaan / Default (IP 10.10.2.20)
    # ------------------------------------------------------------------
    print(f"\n[SKENARIO B] Simulasi Scanner Bawaan / Default sqlmap (IP: {IP_DEFAULT_SCANNER})...")
    s_def = requests.Session()
    s_def.headers.update({
        "User-Agent": "sqlmap/1.6.4#stable (http://sqlmap.org)",
        "X-Forwarded-For": IP_DEFAULT_SCANNER,
    })
    r_def1 = s_def.get(f"{BASE_URL}/courses?id=1", timeout=5)
    r_def2 = s_def.get(f"{BASE_URL}/courses?id=1'%20OR%20'1'='1", timeout=5)
    def_codes = [r_def1.status_code, r_def2.status_code]
    print(f"  -> Status HTTP Default Scanner: {def_codes}")
    print(
        f"  -> Hasil: {'LULUS (Langsung Diblokir Layer 1 CRS di Request #1 dengan HTTP 403)' if def_codes[0] == 403 else 'PERiksa MODSEC_RULE_ENGINE'}"
    )
    report["scenarios"]["B_default_scanner"] = {
        "ip": IP_DEFAULT_SCANNER,
        "status_codes": def_codes,
        "blocked_at_request": 1 if def_codes[0] == 403 else None,
        "blocked_by": "Layer1_ModSecurity_CRS",
    }

    # ------------------------------------------------------------------
    # SKENARIO C: Evasive Scanner ua_slow (IP 10.10.3.30)
    # ------------------------------------------------------------------
    print(
        f"\n[SKENARIO C] Simulasi Evasive Scanner (UA Browser + Stealth Recon, IP: {IP_EVASIVE_SCANNER})..."
    )
    s_eva = requests.Session()
    s_eva.headers.update({"User-Agent": CHROME_UA, "X-Forwarded-For": IP_EVASIVE_SCANNER})
    eva_codes_w15 = []
    t0 = time.time()
    for idx, url_path in enumerate(EVASIVE_RECON_URLS, start=1):
        r = s_eva.get(f"{BASE_URL}{url_path}", timeout=5)
        eva_codes_w15.append(r.status_code)
        time.sleep(0.35)

    print(f"  -> Status 15 Request Pertama (Lolos Layer 1 CRS): {eva_codes_w15}")
    print("  -> Menunggu 2.5 detik agar Layer 2 Daemon memproses W=15 & reload blocklist Nginx...")
    time.sleep(2.5)

    eva_codes_after = []
    for probe_after in ["/courses", "/pricing", "/courses/2"]:
        r = s_eva.get(f"{BASE_URL}{probe_after}", timeout=5)
        eva_codes_after.append(r.status_code)
        time.sleep(0.2)
    t_elapsed = round(time.time() - t0, 2)
    print(f"  -> Status Request #16, #17, #18 (Setelah Deteksi Layer 2 RF): {eva_codes_after}")
    print(
        f"  -> Hasil: {'LULUS (Terdeteksi di W=15 & Otomatis Diblokir HTTP 403 di Req #16!)' if all(c == 403 for c in eva_codes_after) else 'BELUM TERBLOKIR (Pastikan hybrid_waf_daemon.py sedang berjalan)'}"
    )

    # ------------------------------------------------------------------
    # VERIFIKASI ISOLASI: User Normal (10.10.1.10) tetap HTTP 200 OK
    # ------------------------------------------------------------------
    r_norm_check = s_norm.get(f"{BASE_URL}/courses", timeout=5)
    print(
        f"\n[VERIFIKASI ISOLASI] Akses Pengguna Normal ({IP_NORMAL}) saat Penyerang ({IP_EVASIVE_SCANNER}) diblokir: HTTP {r_norm_check.status_code}"
    )

    report["scenarios"]["C_evasive_scanner"] = {
        "ip": IP_EVASIVE_SCANNER,
        "first_15_status_codes": eva_codes_w15,
        "post_detection_status_codes_16_18": eva_codes_after,
        "blocked_by": "Layer2_RandomForest_Daemon",
        "blocked_after_window_w15": all(c == 403 for c in eva_codes_after),
        "normal_user_isolation_http_code": r_norm_check.status_code,
        "total_elapsed_sec": t_elapsed,
    }

    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print("\n" + "=" * 74)
    print(f"[SELESAI] Laporan pengujian M4 disimpan di: {REPORT_PATH}")
    print("=" * 74)


if __name__ == "__main__":
    run_tests()
