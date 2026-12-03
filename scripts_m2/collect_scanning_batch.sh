#!/usr/bin/env bash
set -e

RUNNER="/opt/ta-m2/scripts/run_session.sh"
SCAN_SIM="/opt/ta-m2/scripts/sim_scanning.py"
MANIFEST="/opt/ta-m2/dataset/runs_manifest.csv"
TARGET_BASE="http://100.86.229.61"

BROWSER_UA_CHROME="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
BROWSER_UA_SAFARI="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"

SQLMAP_TARGETS=(
    "${TARGET_BASE}/courses?category=cybersecurity&access=free&page=1"
    "${TARGET_BASE}/courses?search=laravel&sort=latest&level=beginner"
    "${TARGET_BASE}/courses/2?tab=overview&section=1&preview=1"
)

# Bersihkan run scanning lama agar tidak duplikat jika diulang
rm -f /opt/ta-m2/dataset/raw/sqlmap-*.jsonl /opt/ta-m2/dataset/raw/sqlmap-*.access.jsonl
rm -f /opt/ta-m2/dataset/raw/nikto-*.jsonl /opt/ta-m2/dataset/raw/nikto-*.access.jsonl
rm -f /opt/ta-m2/dataset/raw/zap-*.jsonl /opt/ta-m2/dataset/raw/zap-*.access.jsonl
if [ -f "${MANIFEST}" ]; then
    grep -E "^(run_id|norm-)" "${MANIFEST}" > "${MANIFEST}.tmp" || true
    mv "${MANIFEST}.tmp" "${MANIFEST}"
fi

# 1. NIKTO (Real Nikto 2.6.1 dengan batas waktu wajar 45s / 60s)
for var in default ua slow ua_slow; do
    for i in $(seq -w 1 10); do
        run_id="nikto-${var}-${i}"
        case "${var}" in
            default)
                cmd="nikto -h ${TARGET_BASE} -maxtime 45s -nointeractive > /dev/null 2>&1"
                ;;
            ua)
                cmd="nikto -h ${TARGET_BASE} -maxtime 45s -nointeractive -useragent '${BROWSER_UA_CHROME}' > /dev/null 2>&1"
                ;;
            slow)
                cmd="nikto -h ${TARGET_BASE} -maxtime 60s -nointeractive -Pause 1 > /dev/null 2>&1"
                ;;
            ua_slow)
                cmd="nikto -h ${TARGET_BASE} -maxtime 60s -nointeractive -Pause 1 -useragent '${BROWSER_UA_SAFARI}' > /dev/null 2>&1"
                ;;
        esac
        "${RUNNER}" "${run_id}" scanning nikto "${var}" "${cmd}"
    done
done

# 2. SQLMAP (Real sqlmap 1.6.4 berjalan sampai selesai atau timeout wajar)
for var in default ua slow ua_slow; do
    for i in $(seq -w 1 10); do
        run_id="sqlmap-${var}-${i}"
        t_idx=$(( (10#${i} - 1) % ${#SQLMAP_TARGETS[@]} ))
        target_url="${SQLMAP_TARGETS[$t_idx]}"
        case "${var}" in
            default)
                cmd="timeout 75s sqlmap -u '${target_url}' --batch --level=1 --risk=1 --flush-session --disable-coloring > /dev/null 2>&1"
                ;;
            ua)
                cmd="timeout 75s sqlmap -u '${target_url}' --batch --level=1 --risk=1 --flush-session --disable-coloring -A '${BROWSER_UA_CHROME}' > /dev/null 2>&1"
                ;;
            slow)
                cmd="timeout 90s sqlmap -u '${target_url}' --batch --level=1 --risk=1 --flush-session --disable-coloring --delay=0.5 > /dev/null 2>&1"
                ;;
            ua_slow)
                cmd="timeout 90s sqlmap -u '${target_url}' --batch --level=1 --risk=1 --flush-session --disable-coloring --delay=0.5 -A '${BROWSER_UA_SAFARI}' > /dev/null 2>&1"
                ;;
        esac
        "${RUNNER}" "${run_id}" scanning sqlmap "${var}" "${cmd}"
    done
done

# 3. ZAP (Time-bounded Spider + Active/Stealth Recon 45s / 60s)
for var in default ua slow ua_slow; do
    for i in $(seq -w 1 10); do
        run_id="zap-${var}-${i}"
        if [ "$var" = "slow" ] || [ "$var" = "ua_slow" ]; then
            sec=60
        else
            sec=45
        fi
        "${RUNNER}" "${run_id}" scanning zap "${var}" "python3 ${SCAN_SIM} zap ${var} ${sec}"
    done
done

python3 /opt/ta-m2/scripts/parse_logs.py
