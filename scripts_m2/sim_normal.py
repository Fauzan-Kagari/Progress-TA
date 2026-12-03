#!/usr/bin/env python3
import random
import re
import sys
import time
from urllib.parse import urlparse
import requests

BASE_URL = "http://127.0.0.1"

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Edg/130.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
]

CRAWLER_AGENTS = [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
]

LINK_CHECKER_AGENTS = [
    "Mozilla/5.0 (compatible; RolepathLinkChecker/1.0; +http://127.0.0.1/about)",
]

UPTIME_AGENTS = [
    "UptimeRobot/2.0; http://www.uptimerobot.com/",
]

# Path publik valid di Rolepath (HTTP 200)
PUBLIC_PAGES = [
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
    "/courses/2/lessons/6",
    "/courses/2/lessons/7",
    "/courses/6/lessons/38",
    "/courses/6/lessons/39",
    "/courses/7/lessons/20",
    "/courses/7/lessons/21",
]

PUBLIC_QUERY_VARIATIONS = [
    "/courses?category=cybersecurity",
    "/courses?category=cybersecurity&page=1",
    "/courses?category=web-development&page=2",
    "/courses?access=free&page=1",
    "/courses?access=free&sort=latest",
    "/courses?search=laravel",
    "/courses?search=network&page=1",
    "/courses?page=2",
]

STUDENT_PAGES = [
    "/dashboard",
    "/courses",
    "/talent-hub",
    "/courses/2",
    "/courses/2/lessons/4",
    "/courses/2/lessons/5",
    "/courses/2/lessons/6",
    "/courses/2/lessons/7",
    "/courses/2/lessons/8",
    "/courses/6",
    "/courses/6/lessons/38",
    "/courses/6/lessons/39",
    "/courses/6/lessons/40",
    "/courses/7",
    "/courses/7/lessons/20",
    "/courses/7/lessons/21",
    "/pricing",
    "/about",
    "/courses?category=cybersecurity&page=1",
    "/courses?access=free&page=2",
]

# Sedikit 404/403 yang wajar pada pengguna & crawler normal (1-5%)
NATURAL_404_PATHS = [
    "/courses/999",
    "/courses/2/lessons/999",
    "/panduan-karir",
    "/images/banner-lama.png",
]

NATURAL_403_PATHS = [
    "/admin/dashboard",
]


def extract_csrf(html_text):
    m = re.search(r'name="_token"\s+value="([^"]+)"', html_text)
    return m.group(1) if m else None


def discover_static_assets(session):
    """Ambil file CSS/JS/gambar asli dari halaman Rolepath."""
    assets = []
    try:
        r = session.get(f"{BASE_URL}/", timeout=5)
        for m in re.findall(r'(?:href|src)="([^"]+\.(?:css|js|png|jpg|jpeg|svg|ico|webp)[^"]*)"', r.text):
            parsed = urlparse(m)
            # Abaikan URL eksternal (misal https://imgur.com/...) kecuali mengarah ke host lokal
            if parsed.netloc and parsed.netloc not in ("127.0.0.1", "localhost", "100.86.229.61"):
                continue
            path = parsed.path
            if parsed.query:
                path = f"{path}?{parsed.query}"
            if path.startswith("/") and path not in assets:
                assets.append(path)
    except Exception:
        pass
    if not assets:
        assets = ["/robots.txt", "/up"]
    return assets


def lognormal_human_pause(min_s=1.0, max_s=24.0):
    """Jeda membaca halaman oleh manusia menggunakan distribusi lognormal."""
    delay = random.lognormvariate(0.85, 0.75)
    delay = max(min_s, min(max_s, delay))
    time.sleep(delay)


def burst_static_assets(session, static_assets, remaining):
    """Simulasi browser memuat 1-3 aset statis cepat tepat setelah membuka HTML."""
    if not static_assets or remaining <= 0:
        return 0
    k = min(remaining, random.randint(1, 3))
    chosen = random.sample(static_assets, min(k, len(static_assets)))
    sent = 0
    for asset in chosen:
        try:
            session.get(f"{BASE_URL}{asset}", timeout=5)
        except Exception:
            pass
        sent += 1
        time.sleep(random.uniform(0.02, 0.11))
    return sent


def run_guest_profile(num_requests=50):
    session = requests.Session()
    session.headers.update({"User-Agent": random.choice(USER_AGENTS)})
    static_assets = discover_static_assets(session)
    count = 1  # / dari discover_static_assets

    while count < num_requests:
        r_roll = random.random()
        if r_roll < 0.03:
            path = random.choice(NATURAL_404_PATHS)
        elif r_roll < 0.25:
            path = random.choice(PUBLIC_QUERY_VARIATIONS)
        else:
            path = random.choice(PUBLIC_PAGES)

        try:
            session.get(f"{BASE_URL}{path}", timeout=5)
        except Exception:
            pass
        count += 1

        if count < num_requests and random.random() < 0.55:
            count += burst_static_assets(session, static_assets, num_requests - count)

        if count < num_requests:
            lognormal_human_pause(1.0, 24.0)


def run_student_profile(num_requests=55):
    session = requests.Session()
    session.headers.update({"User-Agent": random.choice(USER_AGENTS)})
    static_assets = discover_static_assets(session)
    count = 1

    # Buka halaman register & POST registrasi akun siswa
    r_reg = session.get(f"{BASE_URL}/register", timeout=5)
    count += 1
    csrf = extract_csrf(r_reg.text)
    rand_id = random.randint(100000, 999999)
    email = f"siswa_{rand_id}@rolepath.test"
    password = "Password123"
    if csrf and count < num_requests:
        session.post(
            f"{BASE_URL}/register",
            data={
                "_token": csrf,
                "name": f"Siswa Simulasi {rand_id}",
                "email": email,
                "password": password,
                "password_confirmation": password,
                "role": "student",
            },
            timeout=5,
        )
        count += 1

    while count < num_requests:
        r_roll = random.random()
        if r_roll < 0.02:
            path = random.choice(NATURAL_404_PATHS)
            is_err = True
        elif r_roll < 0.035:
            path = random.choice(NATURAL_403_PATHS)
            is_err = True
        else:
            path = random.choice(STUDENT_PAGES)
            is_err = False

        try:
            resp = session.get(f"{BASE_URL}{path}", timeout=5)
        except Exception:
            resp = None
        count += 1

        if not is_err and count < num_requests and random.random() < 0.45:
            count += burst_static_assets(session, static_assets, num_requests - count)

        if not is_err and resp is not None and count < num_requests and "/lessons/" in path and random.random() < 0.35:
            token = extract_csrf(resp.text)
            if token:
                try:
                    session.post(
                        f"{BASE_URL}{path}/complete",
                        data={"_token": token},
                        timeout=5,
                    )
                except Exception:
                    pass
                count += 1

        if count < num_requests:
            lognormal_human_pause(1.0, 24.0)


def run_fast_crawler_profile(num_requests=70):
    """Hard negative 1: crawler SEO cepat & terurut dengan sesekali 404 wajar."""
    session = requests.Session()
    session.headers.update({"User-Agent": random.choice(CRAWLER_AGENTS)})
    crawl_list = ["/robots.txt"] + PUBLIC_PAGES + PUBLIC_QUERY_VARIATIONS
    for i in range(num_requests):
        if random.random() < 0.025:
            path = random.choice(NATURAL_404_PATHS)
        else:
            path = crawl_list[i % len(crawl_list)]
        try:
            session.get(f"{BASE_URL}{path}", timeout=5)
        except Exception:
            pass
        time.sleep(random.uniform(0.10, 0.38))


def run_link_checker_profile(num_requests=70):
    """Hard negative 2: link checker cepat dengan ~4% broken link (404)."""
    session = requests.Session()
    session.headers.update({"User-Agent": random.choice(LINK_CHECKER_AGENTS)})
    static_assets = discover_static_assets(session)
    all_targets = PUBLIC_PAGES + PUBLIC_QUERY_VARIATIONS + static_assets
    count = 1
    idx = 0
    while count < num_requests:
        if random.random() < 0.04:
            path = random.choice(NATURAL_404_PATHS)
        else:
            path = all_targets[idx % len(all_targets)]
            idx += 1
        try:
            session.get(f"{BASE_URL}{path}", timeout=5)
        except Exception:
            pass
        count += 1
        time.sleep(random.uniform(0.06, 0.22))


def run_uptime_monitor_profile(num_requests=45):
    """Hard negative 3: uptime monitor dengan interval konstan."""
    session = requests.Session()
    session.headers.update({"User-Agent": random.choice(UPTIME_AGENTS)})
    targets = ["/up", "/", "/courses", "/login"]
    for i in range(num_requests):
        path = targets[i % len(targets)]
        try:
            session.get(f"{BASE_URL}{path}", timeout=5)
        except Exception:
            pass
        time.sleep(random.uniform(0.50, 0.85))


if __name__ == "__main__":
    profile = sys.argv[1] if len(sys.argv) > 1 else "guest"
    default_counts = {
        "guest": 50,
        "student": 55,
        "fast_crawler": 70,
        "link_checker": 70,
        "uptime_monitor": 45,
    }
    count = int(sys.argv[2]) if len(sys.argv) > 2 else default_counts.get(profile, 50)
    if profile == "student":
        run_student_profile(count)
    elif profile == "fast_crawler":
        run_fast_crawler_profile(count)
    elif profile == "link_checker":
        run_link_checker_profile(count)
    elif profile == "uptime_monitor":
        run_uptime_monitor_profile(count)
    else:
        run_guest_profile(count)
