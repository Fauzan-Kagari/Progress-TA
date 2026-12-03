#!/usr/bin/env bash
set -e

if [ "$#" -lt 5 ]; then
    echo "Usage: $0 <run_id> <label:normal|scanning> <tool> <variation> <command...>"
    exit 1
fi

RUN_ID="$1"
LABEL="$2"
TOOL="$3"
VARIATION="$4"
shift 4
CMD="$*"

RAW_DIR="/opt/ta-m2/dataset/raw"
MANIFEST="/opt/ta-m2/dataset/runs_manifest.csv"
OUT_LOG="${RAW_DIR}/${RUN_ID}.jsonl"
OUT_ACCESS_LOG="${RAW_DIR}/${RUN_ID}.access.jsonl"

mkdir -p "${RAW_DIR}"
if [ ! -f "${MANIFEST}" ]; then
    echo "run_id,label,tool,variation,start_time,end_time,total_requests,log_file" > "${MANIFEST}"
fi

echo "=================================================="
echo "[START] Run ID: ${RUN_ID} | Label: ${LABEL} | Tool: ${TOOL} (${VARIATION})"
sudo truncate -s 0 /var/log/modsec_audit.log
sudo truncate -s 0 /var/log/modsec_access.log
START_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

eval "${CMD}" || true

sleep 2
END_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
cp /var/log/modsec_audit.log "${OUT_LOG}"
cp /var/log/modsec_access.log "${OUT_ACCESS_LOG}"
TOTAL_REQ=$(wc -l < "${OUT_LOG}")

echo "${RUN_ID},${LABEL},${TOOL},${VARIATION},${START_TIME},${END_TIME},${TOTAL_REQ},${OUT_LOG}" >> "${MANIFEST}"
echo "[DONE]  Saved ${TOTAL_REQ} requests to ${OUT_LOG} (+ access msec log)"
echo "=================================================="
