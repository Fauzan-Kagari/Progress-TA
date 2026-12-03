#!/usr/bin/env bash
set -e

echo "=================================================="
echo "[M4 SETUP] Menyiapkan Direktori & Konfigurasi WAF"
echo "=================================================="

sudo mkdir -p /opt/ta-m4/models /opt/ta-m4/logs /opt/ta-m4/scripts
sudo chown -R fauzan:fauzan /opt/ta-m4

WAF_DIR="/opt/waf-rolepath"
BLOCKLIST_FILE="${WAF_DIR}/blocklist_ips.conf"
COMPOSE_FILE="${WAF_DIR}/docker-compose.yml"

# 1. Buat file blocklist_ips.conf dengan dukungan Real-IP (X-Forwarded-For) + daftar deny dinamis
cat << 'EOF' > "${BLOCKLIST_FILE}"
# Hybrid WAF M4 - Real-IP & Dynamic IP Blocklist (Loaded in Nginx http{} context)
set_real_ip_from 127.0.0.1;
set_real_ip_from 100.86.229.61;
real_ip_header X-Forwarded-For;
real_ip_recursive on;

# --- DYNAMIC BLOCKED IPS ---
EOF
chmod 666 "${BLOCKLIST_FILE}"

# 2. Update docker-compose.yml: aktifkan MODSEC_RULE_ENGINE=On & mount blocklist_ips.conf
cp "${COMPOSE_FILE}" "${COMPOSE_FILE}.m3.bak"
sed -i 's/MODSEC_RULE_ENGINE=DetectionOnly/MODSEC_RULE_ENGINE=On/g' "${COMPOSE_FILE}"

if ! grep -q "blocklist_ips.conf" "${COMPOSE_FILE}"; then
    echo "      - ./blocklist_ips.conf:/etc/nginx/conf.d/blocklist_ips.conf:ro" >> "${COMPOSE_FILE}"
fi

# 3. Recreate container rolepath-waf & pastikan log dapat diakses
cd "${WAF_DIR}"
docker compose up -d --force-recreate
sleep 3

sudo chmod 666 /var/log/modsec_audit.log /var/log/modsec_access.log 2>/dev/null || true
docker exec rolepath-waf nginx -t

echo "=================================================="
echo "[M4 SETUP DONE] Layer 1 CRS Blocking=ON & Dynamic Blocklist Ready!"
echo "=================================================="
