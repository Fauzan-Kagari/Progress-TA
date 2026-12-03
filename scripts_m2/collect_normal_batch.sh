#!/usr/bin/env bash
set -e

RUNNER="/opt/ta-m2/scripts/run_session.sh"
SIM="/opt/ta-m2/scripts/sim_normal.py"
MANIFEST="/opt/ta-m2/dataset/runs_manifest.csv"

# Bersihkan run normal lama agar tidak duplikat jika diulang
rm -f /opt/ta-m2/dataset/raw/norm-*.jsonl /opt/ta-m2/dataset/raw/norm-*.access.jsonl
if [ -f "${MANIFEST}" ]; then
    grep -v "^norm-" "${MANIFEST}" > "${MANIFEST}.tmp" || true
    mv "${MANIFEST}.tmp" "${MANIFEST}"
fi

# 10 run guest + 10 run student = 20 run pengguna manusia (lognormal + aset statis + 1-4% error wajar)
for i in $(seq -w 1 10); do
    "${RUNNER}" "norm-guest-${i}" normal user_sim guest "python3 ${SIM} guest 50"
    "${RUNNER}" "norm-student-${i}" normal user_sim student "python3 ${SIM} student 55"
done

# 15 run hard negatives (5 fast_crawler + 5 link_checker + 5 uptime_monitor)
for i in $(seq -w 1 5); do
    "${RUNNER}" "norm-crawler-${i}" normal benign_bot fast_crawler "python3 ${SIM} fast_crawler 70"
    "${RUNNER}" "norm-linkchk-${i}" normal benign_bot link_checker "python3 ${SIM} link_checker 70"
    "${RUNNER}" "norm-uptime-${i}" normal benign_bot uptime_monitor "python3 ${SIM} uptime_monitor 45"
done

python3 /opt/ta-m2/scripts/parse_logs.py
