#!/usr/bin/env python3
import random
import sys
import time
import requests

BASE_URL = "http://100.86.229.61"

BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
]

DEFAULT_ZAP_UA = "Mozilla/5.0 (compatible; OWASP ZAP/2.15.0; zaproxy)"

ZAP_SPIDER_PATHS = [
    "/", "/courses", "/pricing", "/about", "/login", "/register", "/talent-hub",
    "/robots.txt", "/sitemap.xml", "/courses/1", "/courses/2", "/courses/3",
    "/courses/4", "/courses/5", "/courses/6", "/courses/7", "/courses/8",
    "/courses/9", "/courses/10", "/courses/99", "/courses/2/lessons/1",
    "/courses/2/lessons/4", "/courses/2/lessons/99", "/courses/6/lessons/38",
    "/courses/6/lessons/99", "/courses/7/lessons/20", "/admin/dashboard",
    "/admin/courses", "/admin/users", "/.env", "/.git/HEAD",
    "/storage/logs/laravel.log", "/api/user", "/api/v1/courses",
    "/password/reset", "/auth/google", "/auth/google/callback",
    "/search", "/profile", "/settings", "/logout", "/debug", "/telescope",
    "/horizon", "/_ignition/health-check", "/backup.sql", "/phpinfo.php",
]

ZAP_RECON_QUERIES = [
    "",
    "?q=test",
    "?search=cybersecurity&level=beginner&access=free",
    "?debug=true&trace=1",
    "?sort=desc&order=id&limit=100",
    "?id=999&mode=preview&draft=1",
    "?page=99&per_page=50&filter=all",
    "?redirect=/dashboard&next=/admin",
]

ZAP_ACTIVE_PROBES = [
    "?q=<script>alert(1)</script>",
    "?id=1' OR '1'='1",
    "?page=../../etc/passwd",
]


def get_sleep_interval(variation):
    if variation in ("slow", "ua_slow"):
        return random.uniform(0.35, 0.75)
    return random.uniform(0.03, 0.12)


def run_zap_time_bounded(variation, max_seconds=45):
    """Simulasi OWASP ZAP Spider + Active/Passive Recon berbatas waktu wajar (tanpa warmup /up)."""
    session = requests.Session()
    if variation in ("ua", "ua_slow"):
        ua = random.choice(BROWSER_UAS)
    else:
        ua = DEFAULT_ZAP_UA
    session.headers.update({"User-Agent": ua})

    deadline = time.time() + max_seconds
    idx = 0
    while time.time() < deadline:
        # Fase awal: spidering terurut seperti ZAP Spider, lalu lanjut probing acak
        if idx < len(ZAP_SPIDER_PATHS):
            base_path = ZAP_SPIDER_PATHS[idx]
        else:
            base_path = random.choice(ZAP_SPIDER_PATHS)

        # Pada mode default/slow sesekali uji probe aktif; pada ua/ua_slow fokus stealth recon
        if variation in ("default", "slow") and random.random() < 0.25:
            probe_q = random.choice(ZAP_ACTIVE_PROBES)
        else:
            probe_q = random.choice(ZAP_RECON_QUERIES)

        url = f"{BASE_URL}{base_path}{probe_q}"
        try:
            session.get(url, timeout=5, allow_redirects=False)
        except Exception:
            pass
        idx += 1
        time.sleep(get_sleep_interval(variation))


if __name__ == "__main__":
    tool = sys.argv[1] if len(sys.argv) > 1 else "zap"
    variation = sys.argv[2] if len(sys.argv) > 2 else "default"
    max_sec = int(sys.argv[3]) if len(sys.argv) > 3 else (60 if variation in ("slow", "ua_slow") else 45)
    run_zap_time_bounded(variation, max_sec)
