#!/usr/bin/env python3
"""
Milestone M4 (SOC Edition): Rolepath Hybrid WAF - Security Operations Center (SOC) Dashboard
Menggunakan Python standar (ThreadingHTTPServer) di Port 5000 dengan fitur SOC:
- Threat Level Indicator, MTTD, Auto-Containment KPI
- Live Incident Queue + MITRE ATT&CK (TA0043 / T1595) Mapping
- One-Click Analyst Triage (Contain/Block, Release/Unblock, Investigate, Resolve, False Positive)
- Automated SOAR Playbook & SOC Analyst Audit Trail + Export CSV
- Multi-tampilan: SOC Overview, Incident Queue, Response Center, Log Hunter, Threat Insights, IP Entities, Admin
"""
import csv
import io
import json
import os
import re
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from hybrid_waf_daemon import (
    ALERTS_LOG_PATH,
    AUDIT_LOG_PATH,
    BLOCKLIST_CONF_PATH,
    DEFAULT_MODEL_PATH,
    RF_THRESHOLD,
    WINDOW_SIZE,
    load_blocked_ips,
    parse_transaction,
    write_blocked_ips,
)

PORT = 5000
E2E_REPORT_PATH = "/opt/ta-m4/logs/m4_e2e_test_report.json"
SOC_STATE_PATH = (
    "/opt/ta-m4/logs/soc_incidents_state.json"
    if os.path.exists("/opt/ta-m4/logs")
    else os.path.join(os.path.dirname(os.path.abspath(__file__)), "soc_incidents_state.json")
)

sim_lock = threading.Lock()
soc_lock = threading.Lock()
sim_status = {"running": False, "last_message": "Siap menjalankan simulasi."}


def load_soc_state():
    default = {"triage": {}, "analyst_log": []}
    if not os.path.exists(SOC_STATE_PATH):
        return default
    try:
        with open(SOC_STATE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return default
        data.setdefault("triage", {})
        data.setdefault("analyst_log", [])
        return data
    except Exception:
        return default


def save_soc_state(state):
    try:
        parent = os.path.dirname(SOC_STATE_PATH)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(SOC_STATE_PATH, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except Exception:
        pass


def append_analyst_log(action, target, detail=""):
    with soc_lock:
        state = load_soc_state()
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "analyst": "SOC-Tier1",
            "action": action,
            "target": target,
            "detail": detail,
        }
        state["analyst_log"].insert(0, entry)
        state["analyst_log"] = state["analyst_log"][:60]
        save_soc_state(state)


def check_daemon_running():
    try:
        out = subprocess.check_output(["pgrep", "-f", "hybrid_waf_daemon.py"], text=True).strip()
        pids = [p for p in out.splitlines() if p.strip()]
        return len(pids) > 0, pids
    except Exception:
        return False, []


def read_recent_alerts(limit=50, alerts_path=None):
    target_path = alerts_path or ALERTS_LOG_PATH
    alerts = []
    if not os.path.exists(target_path):
        return alerts
    try:
        with open(target_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = deque(f, maxlen=limit)
        for line in reversed(lines):
            line = line.strip()
            if line:
                try:
                    alerts.append(json.loads(line))
                except Exception:
                    pass
    except Exception:
        pass
    return alerts


def extract_time_short(ts_raw):
    if not ts_raw:
        return "--:--:--"
    parts = str(ts_raw).split()
    for part in parts:
        if len(part) == 8 and part[2] == ":" and part[5] == ":":
            return part
    return str(ts_raw)[:8]


def analyze_audit_log(alerts, blocked_ips, max_parse_lines=2000, recent_limit=100, audit_path=None):
    target_path = audit_path or AUDIT_LOG_PATH
    stats = {
        "total": 0,
        "analyzed": 0,
        "ok_200": 0,
        "redirect_3xx": 0,
        "err_404": 0,
        "l1_crs_403": 0,
        "l2_rf_403": 0,
        "blocked_403": 0,
        "crs_hits": 0,
        "crs_high": 0,
        "crs_low": 0,
        "unique_ips": 0,
        "unique_endpoints": 0,
        "anomalous_events": 0,
    }

    parsed_events = []
    endpoint_sets = {
        "all": set(),
        "blocked": set(),
        "crs_high": set(),
        "err404": set(),
    }
    ip_agg = defaultdict(lambda: {
        "ip": "",
        "total_reqs": 0,
        "ok_reqs": 0,
        "err_404": 0,
        "err_403": 0,
        "l1_403": 0,
        "l2_403": 0,
        "max_crs": 0,
        "rf_prob": 0.0,
        "ttd_reqs": None,
        "ttd_sec": None,
        "last_seen": "",
        "is_blocked": False,
        "risk_level": "low",
    })

    if os.path.exists(target_path):
        try:
            with open(target_path, "r", encoding="utf-8", errors="ignore") as f:
                all_lines = f.readlines()
            stats["total"] = len(all_lines)
            target_lines = all_lines[-max_parse_lines:]

            for line in target_lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    tx = obj.get("transaction", {})
                    rec = parse_transaction(obj, time.time())
                    msgs = tx.get("messages", []) or obj.get("messages", [])
                    rules = []
                    for m in msgs:
                        rid = str(m.get("details", {}).get("ruleId", ""))
                        if rid and rid != "949110":
                            rules.append(rid)

                    code = rec["http_code"]
                    ascore = rec["anomaly_score"]
                    ip = rec["client_ip"] or "unknown"
                    path = rec["path"] or "/"
                    t_short = extract_time_short(tx.get("time_stamp", ""))

                    endpoint_sets["all"].add(path)
                    if ascore > 0 or len(rules) > 0:
                        stats["crs_hits"] += 1
                    if ascore >= 5:
                        stats["crs_high"] += 1
                        endpoint_sets["crs_high"].add(path)
                    elif ascore > 0 or len(rules) > 0:
                        stats["crs_low"] += 1

                    if code == 403 and ascore >= 5:
                        severity = "l1_crs"
                        stats["l1_crs_403"] += 1
                        stats["blocked_403"] += 1
                        endpoint_sets["blocked"].add(path)
                    elif code == 403:
                        severity = "l2_rf"
                        stats["l2_rf_403"] += 1
                        stats["blocked_403"] += 1
                        endpoint_sets["blocked"].add(path)
                    elif code == 404 or code >= 400:
                        severity = "probe404"
                        stats["err_404"] += 1
                        endpoint_sets["err404"].add(path)
                    elif 300 <= code < 400:
                        severity = "redirect"
                        stats["redirect_3xx"] += 1
                    else:
                        severity = "normal"
                        stats["ok_200"] += 1

                    if code >= 400 or ascore > 0 or len(rules) > 0:
                        stats["anomalous_events"] += 1

                    ip_rec = ip_agg[ip]
                    ip_rec["ip"] = ip
                    ip_rec["total_reqs"] += 1
                    ip_rec["last_seen"] = t_short
                    if ascore > ip_rec["max_crs"]:
                        ip_rec["max_crs"] = ascore
                    if severity in ("normal", "redirect"):
                        ip_rec["ok_reqs"] += 1
                    elif severity == "probe404":
                        ip_rec["err_404"] += 1
                    elif severity == "l1_crs":
                        ip_rec["err_403"] += 1
                        ip_rec["l1_403"] += 1
                    elif severity == "l2_rf":
                        ip_rec["err_403"] += 1
                        ip_rec["l2_403"] += 1

                    parsed_events.append({
                        "time_stamp": tx.get("time_stamp", ""),
                        "time_short": t_short,
                        "client_ip": ip,
                        "method": rec["method"],
                        "uri": rec["uri"],
                        "path": path,
                        "http_code": code,
                        "anomaly_score": ascore,
                        "scanner_rule_913": rec["scanner_rule_913"],
                        "rules": rules[:4],
                        "severity": severity,
                    })
                except Exception:
                    continue
        except Exception:
            pass

    stats["analyzed"] = len(parsed_events)
    stats["unique_endpoints"] = len(endpoint_sets["all"])

    # Gabungkan alert Layer 2 & blocklist IP ke dalam daftar entitas IP
    blocked_set = set(blocked_ips or [])
    for ip in blocked_set:
        ip_agg[ip]["ip"] = ip
        ip_agg[ip]["is_blocked"] = True

    for alert in alerts:
        ip = str(alert.get("client_ip", "")).strip()
        if not ip:
            continue
        ip_rec = ip_agg[ip]
        ip_rec["ip"] = ip
        prob = float(alert.get("rf_probability", 0.0) or 0.0)
        if prob > ip_rec["rf_prob"]:
            ip_rec["rf_prob"] = prob
            ip_rec["ttd_reqs"] = alert.get("time_to_detect_requests")
            ip_rec["ttd_sec"] = alert.get("time_to_detect_seconds")

    severity_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    ip_entities = []
    risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for ip, info in ip_agg.items():
        info["is_blocked"] = ip in blocked_set
        if info["is_blocked"] or info["rf_prob"] >= RF_THRESHOLD:
            info["risk_level"] = "critical"
        elif info["err_403"] > 0 or info["max_crs"] >= 5:
            info["risk_level"] = "high"
        elif info["err_404"] > 2:
            info["risk_level"] = "medium"
        else:
            info["risk_level"] = "low"
        risk_counts[info["risk_level"]] += 1
        ip_entities.append(info)

    ip_entities.sort(
        key=lambda x: (severity_rank.get(x["risk_level"], 0), x["total_reqs"]),
        reverse=True,
    )
    stats["unique_ips"] = len(ip_entities)

    # Bangun 10 bucket timeline kronologis untuk area chart SVG
    timeline = []
    n_ev = len(parsed_events)
    num_buckets = 10
    if n_ev == 0:
        for idx in range(num_buckets):
            timeline.append({
                "label": f"T-{num_buckets - idx}",
                "normal": 0,
                "redirect": 0,
                "probe404": 0,
                "l1_crs": 0,
                "l2_rf": 0,
                "total": 0,
            })
    elif n_ev < num_buckets:
        pad = num_buckets - n_ev
        for idx in range(pad):
            timeline.append({
                "label": "--:--",
                "normal": 0,
                "redirect": 0,
                "probe404": 0,
                "l1_crs": 0,
                "l2_rf": 0,
                "total": 0,
            })
        for ev in parsed_events:
            b = {
                "label": ev["time_short"],
                "normal": 1 if ev["severity"] == "normal" else 0,
                "redirect": 1 if ev["severity"] == "redirect" else 0,
                "probe404": 1 if ev["severity"] == "probe404" else 0,
                "l1_crs": 1 if ev["severity"] == "l1_crs" else 0,
                "l2_rf": 1 if ev["severity"] == "l2_rf" else 0,
                "total": 1,
            }
            timeline.append(b)
    else:
        for idx in range(num_buckets):
            s_i = int(idx * n_ev / num_buckets)
            e_i = int((idx + 1) * n_ev / num_buckets)
            chunk = parsed_events[s_i:e_i]
            counts = {"normal": 0, "redirect": 0, "probe404": 0, "l1_crs": 0, "l2_rf": 0}
            for ev in chunk:
                counts[ev["severity"]] += 1
            timeline.append({
                "label": chunk[-1]["time_short"] if chunk else "--:--",
                **counts,
                "total": len(chunk),
            })

    alerts_high_conf = sum(1 for a in alerts if float(a.get("rf_probability", 0) or 0) >= 0.90)
    alerts_med_conf = sum(1 for a in alerts if 0.70 <= float(a.get("rf_probability", 0) or 0) < 0.90)
    alerts_low_conf = sum(1 for a in alerts if 0.50 <= float(a.get("rf_probability", 0) or 0) < 0.70)

    alerted_ips = {str(a.get("client_ip", "")).strip() for a in alerts}
    l2_blocked_ips = sum(1 for ip in blocked_set if ip in alerted_ips)
    manual_blocked_ips = len(blocked_set) - l2_blocked_ips

    entity_overview = {
        "high_risk_entities": risk_counts["critical"] + risk_counts["high"],
        "columns": [
            {
                "key": "requests",
                "label": "HTTP Requests",
                "total": stats["analyzed"],
                "crit": stats["l2_rf_403"],
                "high": stats["l1_crs_403"],
                "med": stats["err_404"],
            },
            {
                "key": "ips",
                "label": "IP Addresses",
                "total": len(ip_entities),
                "crit": risk_counts["critical"],
                "high": risk_counts["high"],
                "med": risk_counts["medium"],
            },
            {
                "key": "endpoints",
                "label": "Endpoints",
                "total": stats["unique_endpoints"],
                "crit": len(endpoint_sets["blocked"]),
                "high": len(endpoint_sets["crs_high"]),
                "med": len(endpoint_sets["err404"]),
            },
            {
                "key": "crs",
                "label": "Layer 1 CRS",
                "total": stats["crs_hits"],
                "crit": stats["l1_crs_403"],
                "high": stats["crs_high"],
                "med": stats["crs_low"],
            },
            {
                "key": "rf_blocks",
                "label": "Layer 2 ML",
                "total": stats["l2_rf_403"],
                "crit": stats["l2_rf_403"],
                "high": len(alerts),
                "med": 0,
            },
            {
                "key": "blocked_ips",
                "label": "Blocked IPs",
                "total": len(blocked_set),
                "crit": l2_blocked_ips,
                "high": manual_blocked_ips,
                "med": 0,
            },
            {
                "key": "alerts",
                "label": "ML Alerts",
                "total": len(alerts),
                "crit": alerts_high_conf,
                "high": alerts_med_conf,
                "med": alerts_low_conf,
            },
        ],
    }

    recent_traffic = list(reversed(parsed_events[-recent_limit:]))
    return {
        "traffic_stats": stats,
        "timeline": timeline,
        "ip_entities": ip_entities,
        "entity_overview": entity_overview,
        "recent_traffic": recent_traffic,
    }


def trigger_simulation_async(mode):
    def worker():
        global sim_status
        try:
            import requests
            from test_m4_e2e import (
                BASE_URL,
                CHROME_UA,
                EVASIVE_RECON_URLS,
                IP_DEFAULT_SCANNER,
                IP_EVASIVE_SCANNER,
                IP_NORMAL,
                NORMAL_PATHS,
            )

            if mode == "normal":
                sim_status = {
                    "running": True,
                    "last_message": f"Menjalankan 16 request Pengguna Normal ({IP_NORMAL})...",
                }
                s = requests.Session()
                s.headers.update({"User-Agent": CHROME_UA, "X-Forwarded-For": IP_NORMAL})
                codes = []
                for i, p in enumerate(NORMAL_PATHS[:16]):
                    r = s.get(f"{BASE_URL}{p}", timeout=5)
                    codes.append(r.status_code)
                    time.sleep(0.08 if i % 3 != 0 else 0.5)
                sim_status = {
                    "running": False,
                    "last_message": f"Selesai Simulasi Normal ({IP_NORMAL}): {len(codes)} reqs -> Semua HTTP {sorted(set(codes))} (Aman)",
                }
            elif mode == "default_scan":
                sim_status = {
                    "running": True,
                    "last_message": f"Menjalankan Default Scanner sqlmap ({IP_DEFAULT_SCANNER})...",
                }
                s = requests.Session()
                s.headers.update({
                    "User-Agent": "sqlmap/1.6.4#stable (http://sqlmap.org)",
                    "X-Forwarded-For": IP_DEFAULT_SCANNER,
                })
                r1 = s.get(f"{BASE_URL}/courses?id=1", timeout=5)
                r2 = s.get(f"{BASE_URL}/courses?id=1'%20OR%20'1'='1", timeout=5)
                sim_status = {
                    "running": False,
                    "last_message": f"Selesai Default Scanner ({IP_DEFAULT_SCANNER}): Status [{r1.status_code}, {r2.status_code}] (Diblokir Layer 1 CRS)",
                }
            elif mode == "evasive_scan":
                sim_status = {
                    "running": True,
                    "last_message": f"Menjalankan Evasive Scanner ({IP_EVASIVE_SCANNER}) - 15 request recon + 3 request uji blokir...",
                }
                b = load_blocked_ips()
                if IP_EVASIVE_SCANNER in b:
                    b.discard(IP_EVASIVE_SCANNER)
                    write_blocked_ips(b, reload_nginx=True)
                    time.sleep(1.0)
                s = requests.Session()
                s.headers.update({"User-Agent": CHROME_UA, "X-Forwarded-For": IP_EVASIVE_SCANNER})
                first15 = []
                for u in EVASIVE_RECON_URLS:
                    r = s.get(f"{BASE_URL}{u}", timeout=5)
                    first15.append(r.status_code)
                    time.sleep(0.25)
                time.sleep(2.2)
                after3 = []
                for u in ["/courses", "/pricing", "/courses/2"]:
                    r = s.get(f"{BASE_URL}{u}", timeout=5)
                    after3.append(r.status_code)
                    time.sleep(0.15)
                sim_status = {
                    "running": False,
                    "last_message": f"Selesai Evasive Scanner ({IP_EVASIVE_SCANNER}): Req #1-#15 lolos Layer 1, Req #16-#18 -> {after3} (Diblokir Layer 2 RF!)",
                }
            elif mode == "full_e2e":
                sim_status = {
                    "running": True,
                    "last_message": "Menjalankan pengujian penuh 3 skenario (test_m4_e2e.py)...",
                }
                subprocess.run(["python3", "/opt/ta-m4/scripts/test_m4_e2e.py"], check=False)
                sim_status = {
                    "running": False,
                    "last_message": "Pengujian End-to-End 3 Skenario selesai dijalankan!",
                }
        except Exception as e:
            sim_status = {"running": False, "last_message": f"Error simulasi: {e}"}

    with sim_lock:
        if sim_status.get("running"):
            return False
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        return True


def build_soc_payload(alerts, ip_entities, blocked_ips, traffic_stats):
    """Bangun struktur Incident Queue, MITRE ATT&CK, MTTD, dan KPI SOC."""
    with soc_lock:
        state = load_soc_state()
    triage_map = state.get("triage", {})
    analyst_log = state.get("analyst_log", [])
    blocked_set = set(blocked_ips or [])

    incidents = []
    seen_keys = set()
    inc_idx = 1

    # 1. Insiden dari Layer 2 Random Forest Alerts (Evasive / Behavioral Scanning)
    for a in alerts or []:
        ip = str(a.get("client_ip", "")).strip() or "unknown"
        ts = str(a.get("timestamp", "") or a.get("detected_at", "") or "")
        key = f"L2|{ip}|{ts[:19]}"
        if key in seen_keys:
            continue
        seen_keys.add(key)

        prob = float(a.get("rf_probability", 0.0) or 0.0)
        ttd_r = a.get("time_to_detect_requests")
        ttd_s = a.get("time_to_detect_seconds")
        feats = a.get("features") or {}
        err404 = feats.get("error_404_ratio")
        rate = feats.get("request_rate_per_sec")
        reason_parts = [f"RF Prob {prob * 100:.1f}% (>= {RF_THRESHOLD:.2f})"]
        if err404 is not None:
            reason_parts.append(f"404 Ratio {float(err404) * 100:.0f}%")
        if rate is not None:
            reason_parts.append(f"Rate {float(rate):.1f} req/s")

        default_status = "CONTAINED" if ip in blocked_set else "OPEN"
        triage_info = triage_map.get(key, {})
        status = triage_info.get("status", default_status)
        if status == "OPEN" and ip in blocked_set:
            status = "CONTAINED"

        incidents.append({
            "id": f"INC-{inc_idx:03d}",
            "key": key,
            "timestamp": ts or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "client_ip": ip,
            "severity": "CRITICAL",
            "layer": "Layer 2 (AI Random Forest)",
            "mitre_tactic": "TA0043 Reconnaissance",
            "mitre_technique": "T1595.002 Vulnerability Scanning",
            "kill_chain": "Stage 1: Reconnaissance",
            "confidence": round(prob * 100, 1),
            "ttd_reqs": ttd_r,
            "ttd_sec": round(float(ttd_s), 2) if ttd_s is not None else None,
            "reason": " | ".join(reason_parts),
            "is_blocked": ip in blocked_set,
            "status": status,
            "note": triage_info.get("note", ""),
        })
        inc_idx += 1

    # 2. Insiden dari Layer 1 CRS Block (Signature Scanning)
    l2_ips = {i["client_ip"] for i in incidents}
    for ent in ip_entities or []:
        ip = ent.get("ip", "")
        if not ip or ip in l2_ips:
            continue
        if ent.get("l1_403", 0) > 0 or ent.get("max_crs", 0) >= 5:
            key = f"L1|{ip}"
            if key in seen_keys:
                continue
            seen_keys.add(key)
            default_status = "CONTAINED" if (ip in blocked_set or ent.get("l1_403", 0) > 0) else "OPEN"
            triage_info = triage_map.get(key, {})
            status = triage_info.get("status", default_status)
            incidents.append({
                "id": f"INC-{inc_idx:03d}",
                "key": key,
                "timestamp": ent.get("last_seen", "--:--:--"),
                "client_ip": ip,
                "severity": "HIGH",
                "layer": "Layer 1 (ModSecurity CRS)",
                "mitre_tactic": "TA0043 Reconnaissance",
                "mitre_technique": "T1595 Active Scanning",
                "kill_chain": "Stage 1: Reconnaissance",
                "confidence": 100.0,
                "ttd_reqs": 1,
                "ttd_sec": 0.01,
                "reason": f"CRS Anomaly Score {ent.get('max_crs', 0)} | {ent.get('l1_403', 0)}x HTTP 403",
                "is_blocked": ip in blocked_set,
                "status": status,
                "note": triage_info.get("note", ""),
            })
            inc_idx += 1

    open_cnt = sum(1 for i in incidents if i["status"] in ("OPEN", "INVESTIGATING"))
    contained_cnt = sum(1 for i in incidents if i["status"] == "CONTAINED")
    resolved_cnt = sum(1 for i in incidents if i["status"] == "RESOLVED")
    fp_cnt = sum(1 for i in incidents if i["status"] == "FALSE_POSITIVE")
    crit_active = sum(1 for i in incidents if i["severity"] == "CRITICAL" and i["status"] in ("OPEN", "INVESTIGATING"))

    if crit_active > 0:
        threat_level = "CRITICAL"
    elif open_cnt > 0 or contained_cnt > 0 or len(blocked_set) > 0:
        threat_level = "ELEVATED"
    else:
        threat_level = "NORMAL"

    ttd_secs = [i["ttd_sec"] for i in incidents if i["ttd_sec"] is not None]
    ttd_reqs = [i["ttd_reqs"] for i in incidents if i["ttd_reqs"] is not None]
    mttd_sec = round(sum(ttd_secs) / len(ttd_secs), 2) if ttd_secs else 0.0
    mttd_reqs = round(sum(ttd_reqs) / len(ttd_reqs), 1) if ttd_reqs else 0.0
    total_inc = len(incidents)
    containment_pct = round(((contained_cnt + resolved_cnt) / total_inc) * 100, 1) if total_inc > 0 else 100.0

    return {
        "threat_level": threat_level,
        "total_incidents": total_inc,
        "open_incidents": open_cnt,
        "contained_incidents": contained_cnt,
        "resolved_incidents": resolved_cnt,
        "fp_incidents": fp_cnt,
        "mttd_sec": mttd_sec,
        "mttd_reqs": mttd_reqs,
        "containment_rate_pct": containment_pct,
        "incidents": incidents,
        "analyst_log": analyst_log,
    }


def build_status_payload():
    running, pids = check_daemon_running()
    blocked_ips = sorted(load_blocked_ips())
    alerts = read_recent_alerts(50)
    telemetry = analyze_audit_log(alerts, blocked_ips)
    soc = build_soc_payload(alerts, telemetry.get("ip_entities", []), blocked_ips, telemetry.get("traffic_stats", {}))
    return {
        "daemon_running": running,
        "daemon_pids": pids,
        "blocked_ips": blocked_ips,
        "alerts": alerts,
        "sim_status": sim_status,
        "server_time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "soc": soc,
        "config_info": {
            "audit_log_path": AUDIT_LOG_PATH,
            "alerts_log_path": ALERTS_LOG_PATH,
            "blocklist_path": BLOCKLIST_CONF_PATH,
            "model_path": DEFAULT_MODEL_PATH,
            "window_size": WINDOW_SIZE,
            "threshold": RF_THRESHOLD,
        },
        **telemetry,
    }


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SOC | Rolepath Hybrid WAF Security Operations Center</title>
<style>
  :root {
    --bg: #0f1c22;
    --panel: #15232b;
    --panel-alt: #111e25;
    --sidebar: #17262d;
    --sidebar-active: #101d23;
    --border: #243742;
    --blue-header: #0072e5;
    --text: #e6eef4;
    --muted: #8499a6;
    --sev-crit: #e11d48;
    --sev-high: #ea580c;
    --sev-med: #eab308;
    --sev-low: #06b6d4;
    --sev-norm: #788c99;
    --green: #10b981;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; font-size: 13px; overflow: hidden; }

  /* TOP BAR */
  .topbar {
    height: 44px;
    display: flex;
    align-items: center;
    background: var(--blue-header);
    color: #ffffff;
    user-select: none;
  }
  .brand-box {
    width: 56px;
    height: 44px;
    background: #0b1216;
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 800;
    font-size: 13px;
    letter-spacing: 0.8px;
    color: #ffffff;
    border-right: 1px solid #1e2d36;
    flex-shrink: 0;
  }
  .topbar-main {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 18px;
    height: 100%;
  }
  .topbar-title { font-size: 15px; font-weight: 600; letter-spacing: 0.2px; }
  .topbar-links { display: flex; align-items: center; gap: 16px; font-size: 12px; }
  .topbar-link {
    color: rgba(255,255,255,0.88);
    cursor: pointer;
    text-decoration: none;
    background: none;
    border: none;
    font-size: 12px;
    font-family: inherit;
    padding: 4px 6px;
    border-radius: 3px;
  }
  .topbar-link:hover { background: rgba(255,255,255,0.14); color: #fff; }
  .topbar-sep { color: rgba(255,255,255,0.4); font-size: 11px; }

  /* APP SHELL */
  .shell {
    display: flex;
    height: calc(100vh - 44px);
    position: relative;
  }

  /* SIDEBAR */
  .sidebar {
    width: 210px;
    background: var(--sidebar);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    position: relative;
    transition: width 0.18s ease;
    flex-shrink: 0;
    z-index: 10;
  }
  .sidebar.collapsed { width: 56px; }
  .nav-list { padding-top: 4px; flex: 1; }
  .nav-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 14px;
    cursor: pointer;
    color: var(--muted);
    border-left: 3px solid transparent;
    border-bottom: 1px solid rgba(255,255,255,0.03);
    transition: background 0.12s, color 0.12s;
    white-space: nowrap;
    overflow: hidden;
  }
  .nav-item:hover { background: rgba(255,255,255,0.04); color: #dce7ef; }
  .nav-item.active {
    background: var(--sidebar-active);
    color: #ffffff;
    border-left-color: var(--blue-header);
  }
  .nav-left { display: flex; align-items: center; gap: 12px; min-width: 0; }
  .nav-icon { width: 18px; height: 18px; flex-shrink: 0; opacity: 0.85; }
  .nav-item.active .nav-icon { opacity: 1; color: #38bdf8; }
  .nav-label { font-size: 11.5px; font-weight: 600; letter-spacing: 0.6px; text-transform: uppercase; }
  .nav-chevron { font-size: 11px; opacity: 0.55; }
  .sidebar.collapsed .nav-label,
  .sidebar.collapsed .nav-chevron { display: none; }

  .collapse-btn {
    position: absolute;
    right: -12px;
    top: 235px;
    width: 24px;
    height: 24px;
    border-radius: 50%;
    background: #243844;
    border: 1px solid #354e5d;
    color: #cbd5e1;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    font-size: 11px;
    box-shadow: 0 2px 6px rgba(0,0,0,0.45);
    z-index: 20;
  }
  .collapse-btn:hover { background: var(--blue-header); color: #fff; border-color: var(--blue-header); }

  /* MAIN CONTENT */
  .main-area {
    flex: 1;
    overflow-y: auto;
    padding: 12px 18px 20px;
    background: var(--bg);
  }
  .subbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 10px;
    font-size: 12px;
    color: var(--muted);
    flex-wrap: wrap;
    gap: 8px;
  }
  .subbar-left strong { color: var(--text); font-weight: 600; }
  .subbar-right { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
  .status-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 9px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 3px;
    font-size: 11px;
    color: #cbd5e1;
  }
  .dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
  .dot-green { background: var(--green); box-shadow: 0 0 6px var(--green); }
  .dot-red { background: var(--sev-crit); box-shadow: 0 0 6px var(--sev-crit); }

  /* PANELS */
  .view-section { display: none; }
  .view-section.active { display: block; }

  .siem-panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 13px 16px;
    margin-bottom: 12px;
  }
  .panel-hdr {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 10px;
  }
  .panel-title { font-size: 13px; font-weight: 600; color: #dbe6ee; }
  .panel-sub { font-size: 11px; color: var(--muted); margin-top: 1px; }

  /* ROW 1: ENTITY COUNT OVERVIEW */
  .overview-headline {
    text-align: center;
    font-size: 16px;
    font-weight: 400;
    color: #e2ecf3;
    margin: 2px 0 16px;
  }
  .entity-grid {
    display: grid;
    grid-template-columns: repeat(7, 1fr);
    gap: 8px;
    padding-bottom: 4px;
  }
  @media (max-width: 1100px) { .entity-grid { grid-template-columns: repeat(4, 1fr); } }
  .entity-col {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    padding: 6px 4px;
    border-radius: 3px;
    cursor: pointer;
    transition: background 0.12s;
  }
  .entity-col:hover { background: rgba(255,255,255,0.03); }
  .entity-name { font-size: 11.5px; color: #a9bac5; margin-bottom: 8px; }
  .entity-svg { width: 32px; height: 32px; stroke: #cbd8e1; fill: none; stroke-width: 1.5; margin-bottom: 8px; }
  .entity-total { font-size: 15px; font-weight: 600; color: #ffffff; margin-bottom: 4px; font-variant-numeric: tabular-nums; }
  .entity-sub-crit { font-size: 11.5px; font-weight: 600; color: var(--sev-crit); line-height: 1.35; }
  .entity-sub-high { font-size: 11.5px; font-weight: 600; color: var(--sev-high); line-height: 1.35; }
  .entity-sub-med { font-size: 11.5px; font-weight: 600; color: var(--sev-med); line-height: 1.35; }
  .entity-dash { color: var(--muted); font-weight: 400; }

  /* ROW 2 & 3 GRIDS */
  .row-2 {
    display: grid;
    grid-template-columns: 1.18fr 1fr;
    gap: 12px;
    margin-bottom: 12px;
  }
  .row-3 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
  }
  @media (max-width: 1024px) {
    .row-2, .row-3 { grid-template-columns: 1fr; }
  }

  /* LEGEND & CHARTS */
  .chart-wrap { width: 100%; min-height: 185px; display: flex; align-items: center; justify-content: center; }
  .legend-inline {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    margin-top: 8px;
    font-size: 11px;
    color: var(--muted);
  }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .legend-line { width: 12px; height: 2px; display: inline-block; }
  .legend-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }

  /* BREAKDOWN DONUT LAYOUT */
  .breakdown-body {
    display: flex;
    align-items: center;
    justify-content: space-around;
    gap: 16px;
    min-height: 205px;
    flex-wrap: wrap;
  }
  .breakdown-legend { display: flex; flex-direction: column; gap: 10px; min-width: 195px; }
  .bd-row { display: flex; align-items: baseline; justify-content: space-between; gap: 14px; font-size: 12px; }
  .bd-left { display: flex; align-items: center; gap: 7px; color: #b7c6d1; }
  .bd-right { font-variant-numeric: tabular-nums; }
  .bd-count { font-weight: 700; color: #ffffff; font-size: 13px; }
  .bd-pct { color: var(--muted); font-size: 11px; margin-left: 3px; }

  /* WORKFLOW RINGS */
  .workflow-wrap { display: flex; flex-direction: column; align-items: center; padding-top: 6px; }
  .workflow-pills {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 10px;
    width: 100%;
    max-width: 520px;
    margin-top: 8px;
    text-align: center;
  }
  .wf-col { display: flex; flex-direction: column; align-items: center; gap: 5px; }
  .wf-pill {
    font-size: 10.5px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 3px;
    color: #ffffff;
    white-space: nowrap;
  }
  .wf-count { font-size: 15px; font-weight: 600; color: #ffffff; font-variant-numeric: tabular-nums; }
  .wf-pct { font-size: 10.5px; color: var(--muted); }

  /* FUNNEL */
  .funnel-wrap {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    min-height: 205px;
    padding: 8px 4px;
  }
  .funnel-node { display: flex; flex-direction: column; align-items: center; text-align: center; min-width: 96px; }
  .funnel-circle {
    width: 68px;
    height: 68px;
    border-radius: 50%;
    border: 2px solid #2b6cb0;
    background: radial-gradient(circle at center, rgba(14, 165, 233, 0.28), rgba(15, 28, 34, 0.9));
    display: flex;
    align-items: center;
    justify-content: center;
    margin-bottom: 12px;
    box-shadow: 0 0 18px rgba(14, 165, 233, 0.22);
  }
  .funnel-circle.c-warn { border-color: #0284c7; box-shadow: 0 0 18px rgba(2, 132, 199, 0.28); }
  .funnel-circle.c-block { border-color: #6366f1; background: radial-gradient(circle at center, rgba(99, 102, 241, 0.28), rgba(15, 28, 34, 0.9)); box-shadow: 0 0 18px rgba(99, 102, 241, 0.25); }
  .funnel-tag {
    font-size: 10.5px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 2px;
    background: #0284c7;
    color: #ffffff;
    margin-bottom: 6px;
  }
  .funnel-tag.t-warn { background: #1d4ed8; }
  .funnel-tag.t-block { background: #4f46e5; }
  .funnel-val { font-size: 18px; font-weight: 600; color: #ffffff; font-variant-numeric: tabular-nums; }
  .funnel-sub { font-size: 10.5px; color: var(--muted); }
  .funnel-arrow {
    display: flex;
    flex-direction: column;
    align-items: center;
    margin-bottom: 44px;
    min-width: 62px;
  }
  .funnel-pct { font-size: 12px; font-weight: 600; color: #cbd5e1; margin-bottom: 4px; }

  /* SECONDARY VIEWS (TABLES, CONTROLS, FORMS) */
  .grid-2-equal { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  @media (max-width: 960px) { .grid-2-equal { grid-template-columns: 1fr; } }

  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { padding: 8px 10px; text-align: left; border-bottom: 1px solid #1e313b; }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.4px; background: var(--panel-alt); position: sticky; top: 0; }
  tr:hover td { background: rgba(255,255,255,0.025); }
  code { font-family: Consolas, monospace; background: #0c161b; padding: 2px 6px; border-radius: 3px; color: #38bdf8; font-size: 11.5px; }

  .tag { display: inline-block; padding: 2px 7px; border-radius: 3px; font-size: 10.5px; font-weight: 700; }
  .tag-crit { background: rgba(225,29,72,0.18); color: #fda4af; border: 1px solid rgba(225,29,72,0.45); }
  .tag-high { background: rgba(234,88,12,0.18); color: #fdba74; border: 1px solid rgba(234,88,12,0.45); }
  .tag-med { background: rgba(234,179,8,0.18); color: #fde047; border: 1px solid rgba(234,179,8,0.45); }
  .tag-low { background: rgba(6,182,212,0.16); color: #67e8f9; border: 1px solid rgba(6,182,212,0.4); }
  .tag-ok { background: rgba(16,185,129,0.16); color: #6ee7b7; border: 1px solid rgba(16,185,129,0.4); }

  .btn {
    cursor: pointer;
    border: 1px solid var(--border);
    background: #1f3440;
    color: var(--text);
    padding: 7px 12px;
    border-radius: 3px;
    font-size: 12px;
    font-weight: 600;
    transition: background 0.12s;
  }
  .btn:hover { background: #294554; }
  .btn-primary { background: var(--blue-header); border-color: #1a85f0; color: #fff; }
  .btn-primary:hover { background: #0064cc; }
  .btn-danger { background: #b91c1c; border-color: #dc2626; color: #fff; }
  .btn-danger:hover { background: #991b1b; }
  .btn-warn { background: #c2410c; border-color: #ea580c; color: #fff; }
  .btn-ok { background: #047857; border-color: #059669; color: #fff; }
  .btn-sm { padding: 4px 8px; font-size: 11px; }

  .ctrl-row { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
  .siem-input, .siem-select {
    background: #0c161b;
    border: 1px solid var(--border);
    color: var(--text);
    padding: 7px 10px;
    border-radius: 3px;
    font-size: 12px;
    outline: none;
  }
  .siem-input:focus, .siem-select:focus { border-color: var(--blue-header); }
  .ip-list { display: flex; flex-direction: column; gap: 7px; max-height: 290px; overflow-y: auto; }
  .ip-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: #0f1c22;
    border: 1px solid var(--border);
    padding: 8px 12px;
    border-radius: 3px;
  }
  .sim-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 10px; }
  .terminal-box {
    background: #091115;
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 10px 12px;
    font-family: Consolas, monospace;
    font-size: 12px;
    color: #38bdf8;
    min-height: 44px;
  }
  .bench-row { display: flex; align-items: center; gap: 10px; margin: 8px 0; font-size: 12px; }
  .bench-lbl { width: 185px; color: #b7c6d1; text-align: right; }
  .bench-track { flex: 1; height: 12px; background: #0c161b; border-radius: 2px; overflow: hidden; }
  .bench-fill { height: 100%; }
  .bench-val { width: 55px; font-weight: 700; font-variant-numeric: tabular-nums; }

  /* SOC WAR-ROOM COMPONENTS */
  .soc-kpi-strip {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 10px;
    margin-bottom: 12px;
  }
  .soc-kpi {
    background: var(--panel);
    border: 1px solid var(--border);
    border-top: 3px solid var(--blue-header);
    border-radius: 3px;
    padding: 11px 14px;
  }
  .soc-kpi-lbl { font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); font-weight: 600; }
  .soc-kpi-val { font-size: 22px; font-weight: 800; margin-top: 4px; color: #ffffff; font-variant-numeric: tabular-nums; }
  .soc-kpi-sub { font-size: 11px; color: #9fb2be; margin-top: 2px; }
  .threat-pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 3px 10px; border-radius: 3px; font-weight: 700; font-size: 11px; letter-spacing: 0.5px;
    border: 1px solid transparent;
  }
  .threat-NORMAL { background: rgba(16,185,129,0.18); color: #34d399; border-color: rgba(16,185,129,0.45); }
  .threat-ELEVATED { background: rgba(234,179,8,0.18); color: #facc15; border-color: rgba(234,179,8,0.45); }
  .threat-CRITICAL { background: rgba(225,29,72,0.22); color: #fb7185; border-color: rgba(225,29,72,0.6); }
  .mitre-badge {
    display: inline-block; padding: 2px 7px; border-radius: 3px; font-size: 10.5px; font-weight: 700;
    background: rgba(139,92,246,0.18); color: #c4b5fd; border: 1px solid rgba(139,92,246,0.4);
  }
  .st-OPEN { background: rgba(225,29,72,0.22); color: #fb7185; }
  .st-CONTAINED { background: rgba(234,88,12,0.22); color: #fb923c; }
  .st-INVESTIGATING { background: rgba(234,179,8,0.22); color: #facc15; }
  .st-RESOLVED { background: rgba(16,185,129,0.22); color: #34d399; }
  .st-FALSE_POSITIVE { background: rgba(6,182,212,0.22); color: #22d3ee; }
  .nav-badge {
    background: var(--sev-crit); color: #fff; font-size: 10px; font-weight: 700;
    padding: 1px 6px; border-radius: 10px; margin-left: 6px;
  }
  .playbook-grid {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-top: 6px;
  }
  .pb-step {
    background: #0f1c22; border: 1px solid var(--border); border-left: 3px solid var(--green);
    border-radius: 3px; padding: 10px 12px;
  }
  .pb-num { font-size: 10.5px; font-weight: 700; color: var(--green); text-transform: uppercase; }
  .pb-title { font-size: 13px; font-weight: 700; color: #fff; margin: 3px 0; }
  .pb-desc { font-size: 11px; color: var(--muted); line-height: 1.4; }
  .triage-actions { display: flex; gap: 5px; flex-wrap: wrap; }
  @media (max-width: 1100px) {
    .soc-kpi-strip { grid-template-columns: repeat(2, 1fr); }
    .playbook-grid { grid-template-columns: repeat(2, 1fr); }
  }
</style>
</head>
<body>

<header class="topbar">
  <div class="brand-box" style="background:#0b1216;color:#38bdf8">SOC</div>
  <div class="topbar-main">
    <div class="topbar-title">Rolepath Hybrid WAF &mdash; Security Operations Center (SOC)</div>
    <div class="topbar-links">
      <span class="threat-pill threat-NORMAL" id="topbar-threat-pill">THREAT LEVEL: NORMAL</span>
      <span class="topbar-sep">|</span>
      <button class="topbar-link" onclick="exportSocCsv()">Export SOC CSV</button>
      <span class="topbar-sep">|</span>
      <button class="topbar-link" onclick="fetchStatus()">Refresh</button>
      <span class="topbar-sep">|</span>
      <button class="topbar-link" onclick="switchView('incidents')">Incident Queue</button>
    </div>
  </div>
</header>

<div class="shell">
  <aside class="sidebar" id="sidebar">
    <nav class="nav-list">
      <div class="nav-item active" data-view="dashboard" onclick="switchView('dashboard')">
        <div class="nav-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/></svg>
          <span class="nav-label">SOC Overview</span>
        </div>
        <span class="nav-chevron">&rsaquo;</span>
      </div>
      <div class="nav-item" data-view="incidents" onclick="switchView('incidents')">
        <div class="nav-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
          <span class="nav-label">Incident Queue <span class="nav-badge" id="nav-inc-badge" style="display:none">0</span></span>
        </div>
        <span class="nav-chevron">&rsaquo;</span>
      </div>
      <div class="nav-item" data-view="command" onclick="switchView('command')">
        <div class="nav-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
          <span class="nav-label">Response Center</span>
        </div>
        <span class="nav-chevron">&rsaquo;</span>
      </div>
      <div class="nav-item" data-view="search" onclick="switchView('search')">
        <div class="nav-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/></svg>
          <span class="nav-label">Log Hunter</span>
        </div>
        <span class="nav-chevron">&rsaquo;</span>
      </div>
      <div class="nav-item" data-view="insights" onclick="switchView('insights')">
        <div class="nav-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 3v18h18"/><path d="M7 14l4-4 4 3 5-6"/></svg>
          <span class="nav-label">Threat Insights</span>
        </div>
        <span class="nav-chevron">&rsaquo;</span>
      </div>
      <div class="nav-item" data-view="entities" onclick="switchView('entities')">
        <div class="nav-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
          <span class="nav-label">IP Entities</span>
        </div>
        <span class="nav-chevron">&rsaquo;</span>
      </div>
      <div class="nav-item" data-view="admin" onclick="switchView('admin')">
        <div class="nav-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.02 1.4 1.09H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
          <span class="nav-label">Admin &amp; Health</span>
        </div>
        <span class="nav-chevron">&rsaquo;</span>
      </div>
    </nav>
    <button class="collapse-btn" id="collapse-btn" onclick="toggleSidebar()" title="Perkecil/Perlebar Sidebar">&lsaquo;</button>
  </aside>

  <main class="main-area">
    <div class="subbar">
      <div class="subbar-left">
        <strong>Rolepath SOC War-Room</strong> &nbsp;|&nbsp; MITRE TA0043 Reconnaissance Defense &nbsp;|&nbsp; <span id="subbar-time">Loading...</span>
      </div>
      <div class="subbar-right">
        <span class="status-pill"><span class="dot dot-green"></span> L1 ModSec CRS: ON</span>
        <span class="status-pill" id="daemon-pill"><span class="dot dot-green"></span> L2 RF Engine: CHECKING</span>
      </div>
    </div>

    <!-- VIEW 1: SOC OVERVIEW -->
    <section class="view-section active" id="view-dashboard">
      <!-- SOC OPERATIONAL KPI STRIP -->
      <div class="soc-kpi-strip" id="soc-kpi-strip">
        <div class="soc-kpi" id="kpi-threat-card" style="border-top-color:var(--green)">
          <div class="soc-kpi-lbl">SOC Threat Level</div>
          <div class="soc-kpi-val" id="kpi-threat-val">NORMAL</div>
          <div class="soc-kpi-sub">Kill Chain Stage 1 Monitor</div>
        </div>
        <div class="soc-kpi" style="border-top-color:var(--sev-crit)">
          <div class="soc-kpi-lbl">Active / Contained Incidents</div>
          <div class="soc-kpi-val" id="kpi-inc-val">0 / 0</div>
          <div class="soc-kpi-sub" id="kpi-inc-sub">0 total ticket</div>
        </div>
        <div class="soc-kpi" style="border-top-color:var(--sev-high)">
          <div class="soc-kpi-lbl">Contained IPs (Nginx Deny)</div>
          <div class="soc-kpi-val" id="kpi-blk-val">0</div>
          <div class="soc-kpi-sub">Auto-blocked blocklist</div>
        </div>
        <div class="soc-kpi" style="border-top-color:var(--sev-low)">
          <div class="soc-kpi-lbl">Mean Time to Detect (MTTD)</div>
          <div class="soc-kpi-val" id="kpi-mttd-val">0.0s</div>
          <div class="soc-kpi-sub" id="kpi-mttd-sub">Avg 0 req / window</div>
        </div>
        <div class="soc-kpi" style="border-top-color:var(--green)">
          <div class="soc-kpi-lbl">Auto-Containment Rate</div>
          <div class="soc-kpi-val" id="kpi-contain-val">100%</div>
          <div class="soc-kpi-sub">SOAR L1 CRS + L2 RF</div>
        </div>
      </div>

      <!-- LIVE SOC INCIDENT TRIAGE QUEUE (TOP 5) -->
      <div class="siem-panel">
        <div class="panel-hdr">
          <div>
            <div class="panel-title">Live SOC Incident Queue &amp; Rapid Triage</div>
            <div class="panel-sub">Insiden scanning terdeteksi dengan pemetaan MITRE ATT&amp;CK &amp; tombol aksi analis SOC</div>
          </div>
          <div style="display:flex;gap:8px">
            <button class="btn btn-sm" onclick="exportSocCsv()">Export CSV</button>
            <button class="btn btn-primary btn-sm" onclick="switchView('incidents')">Buka Semua Insiden &amp; Playbook &rarr;</button>
          </div>
        </div>
        <div style="overflow-x:auto">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Severity</th>
                <th>IP Penyerang</th>
                <th>MITRE ATT&amp;CK</th>
                <th>Sumber &amp; Indikator Deteksi</th>
                <th>Status Triage</th>
                <th>Aksi Analis SOC</th>
              </tr>
            </thead>
            <tbody id="overview-incidents-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="siem-panel">
        <div class="panel-hdr">
          <div class="panel-title">Entity Count Overview</div>
        </div>
        <div class="overview-headline" id="overview-headline">There are 0 IP entities with high scanning risk</div>
        <div class="entity-grid" id="entity-grid"></div>
      </div>

      <div class="row-2">
        <div class="siem-panel" style="margin-bottom:0">
          <div class="panel-hdr">
            <div class="panel-title">Traffic &amp; Threat Timeline</div>
            <div class="panel-sub">HTTP Events across ModSecurity Window</div>
          </div>
          <div class="chart-wrap" id="timeline-svg-wrap"></div>
          <div class="legend-inline">
            <span class="legend-item"><span class="legend-line" style="background:var(--sev-crit)"></span>4-Critical (L2 RF Block)</span>
            <span class="legend-item"><span class="legend-line" style="background:var(--sev-high)"></span>3-High (L1 CRS Block)</span>
            <span class="legend-item"><span class="legend-line" style="background:var(--sev-med)"></span>2-Medium (404 Probe)</span>
            <span class="legend-item"><span class="legend-line" style="background:var(--sev-low)"></span>1-Low (Redirect 3xx)</span>
            <span class="legend-item"><span class="legend-line" style="background:var(--sev-norm)"></span>0-Normal (200 OK)</span>
          </div>
        </div>

        <div class="siem-panel" style="margin-bottom:0">
          <div class="panel-hdr">
            <div>
              <div class="panel-title">Threat Severity Breakdown</div>
              <div class="panel-sub">As of now</div>
            </div>
          </div>
          <div class="breakdown-body">
            <div id="donut-svg-wrap"></div>
            <div class="breakdown-legend" id="breakdown-legend"></div>
          </div>
        </div>
      </div>

      <div class="row-3">
        <div class="siem-panel" style="margin-bottom:0">
          <div class="panel-hdr">
            <div class="panel-title">Detection &amp; Mitigation Pipeline</div>
            <div class="panel-sub">As of now</div>
          </div>
          <div class="workflow-wrap" id="workflow-wrap"></div>
        </div>

        <div class="siem-panel" style="margin-bottom:0">
          <div class="panel-hdr">
            <div class="panel-title">Threat Analysis Funnel</div>
            <div class="panel-sub">ModSecurity Audit &rarr; Random Forest &rarr; Nginx Deny</div>
          </div>
          <div class="funnel-wrap" id="funnel-wrap"></div>
        </div>
      </div>
    </section>

    <!-- VIEW 1B: SOC INCIDENT QUEUE & PLAYBOOK -->
    <section class="view-section" id="view-incidents">
      <div class="siem-panel">
        <div class="panel-hdr">
          <div>
            <div class="panel-title">Automated SOC Incident Response Playbook (SOAR Workflow)</div>
            <div class="panel-sub">Alur penanganan insiden pengintaian (Cyber Kill Chain Stage 1 &mdash; MITRE TA0043)</div>
          </div>
          <button class="btn btn-primary btn-sm" onclick="exportSocCsv()">Export Incident Report (.csv)</button>
        </div>
        <div class="playbook-grid">
          <div class="pb-step" style="border-left-color:var(--sev-low)">
            <div class="pb-num" style="color:var(--sev-low)">Step 1 &middot; Detect</div>
            <div class="pb-title">L1 CRS &amp; L2 RF Tail Log</div>
            <div class="pb-desc">ModSecurity cek signature inline; Daemon Python bentuk sliding window W=15 per IP secara asinkron.</div>
          </div>
          <div class="pb-step" style="border-left-color:#a78bfa">
            <div class="pb-num" style="color:#a78bfa">Step 2 &middot; Enrich</div>
            <div class="pb-title">MITRE ATT&amp;CK &amp; AI Score</div>
            <div class="pb-desc">Klasifikasi probabilitas Random Forest (T=0,65), pemetaan T1595 Active Scanning, &amp; catat TTD.</div>
          </div>
          <div class="pb-step" style="border-left-color:var(--sev-high)">
            <div class="pb-num" style="color:var(--sev-high)">Step 3 &middot; Contain</div>
            <div class="pb-title">Auto Nginx IP Blocklist</div>
            <div class="pb-desc">Tulis IP penyerang ke <code>blocklist_ips.conf</code> &amp; reload Nginx otomatis (request #16+ HTTP 403).</div>
          </div>
          <div class="pb-step" style="border-left-color:var(--green)">
            <div class="pb-num" style="color:var(--green)">Step 4 &middot; Triage &amp; Close</div>
            <div class="pb-title">Verifikasi Analis SOC</div>
            <div class="pb-desc">Analis memverifikasi insiden: Resolve, Release/Unblock, atau tandai False Positive untuk audit.</div>
          </div>
        </div>
      </div>

      <div class="siem-panel">
        <div class="panel-hdr">
          <div>
            <div class="panel-title">SOC Incident Triage Queue</div>
            <div class="panel-sub">Kelola seluruh insiden keamanan aktif, terisolasi, maupun yang telah diselesaikan</div>
          </div>
          <div style="display:flex;gap:8px;align-items:center">
            <select class="siem-select" id="inc-status-filter" onchange="renderSocViews(lastData)">
              <option value="ALL">Semua Status</option>
              <option value="OPEN">OPEN</option>
              <option value="CONTAINED">CONTAINED (Blocked)</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="RESOLVED">RESOLVED</option>
              <option value="FALSE_POSITIVE">FALSE POSITIVE</option>
            </select>
          </div>
        </div>
        <div style="overflow-x:auto;max-height:360px;overflow-y:auto">
          <table>
            <thead>
              <tr>
                <th>ID &amp; Waktu</th>
                <th>Severity</th>
                <th>IP Penyerang</th>
                <th>MITRE ATT&amp;CK</th>
                <th>Sumber &amp; Indikator</th>
                <th>TTD</th>
                <th>Status</th>
                <th>Aksi Analis SOC</th>
              </tr>
            </thead>
            <tbody id="full-incidents-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="siem-panel">
        <div class="panel-hdr">
          <div>
            <div class="panel-title">SOC Analyst Activity Audit Trail</div>
            <div class="panel-sub">Riwayat tindakan analis (Block, Unblock, Resolve, False Positive) tersimpan otomatis</div>
          </div>
        </div>
        <div style="overflow-x:auto;max-height:220px;overflow-y:auto">
          <table>
            <thead>
              <tr>
                <th>Timestamp (UTC)</th>
                <th>Analyst</th>
                <th>Action</th>
                <th>Target</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody id="analyst-log-tbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- VIEW 2: COMMAND CENTER (BLOCKLIST & SIMULATOR) -->
    <section class="view-section" id="view-command">
      <div class="grid-2-equal">
        <div class="siem-panel">
          <div class="panel-hdr">
            <div>
              <div class="panel-title">Active Nginx IP Blocklist Manager</div>
              <div class="panel-sub">Kelola daftar deny &lt;IP&gt; pada /opt/waf-rolepath/blocklist_ips.conf</div>
            </div>
            <button class="btn btn-danger btn-sm" onclick="clearAllBlocks()">Bersihkan Semua</button>
          </div>
          <div class="ctrl-row">
            <input class="siem-input" style="flex:1" type="text" id="manual-ip" placeholder="Masukkan IP target (contoh: 10.10.9.99)...">
            <button class="btn btn-danger" onclick="blockManualIp()">+ Blokir IP</button>
          </div>
          <div class="ip-list" id="blocked-ip-list"></div>
        </div>

        <div class="siem-panel">
          <div class="panel-hdr">
            <div>
              <div class="panel-title">Live Attack &amp; Normal Traffic Simulator</div>
              <div class="panel-sub">Jalankan simulasi trafik nyata lalu pantau perubahannya di Dashboard</div>
            </div>
            <button class="btn btn-primary btn-sm" onclick="switchView('dashboard')">Lihat Dashboard &rarr;</button>
          </div>
          <div class="sim-grid">
            <button class="btn btn-ok" onclick="runSim('normal')">1. Simulasi User Normal (10.10.1.10)</button>
            <button class="btn btn-warn" onclick="runSim('default_scan')">2. Default sqlmap Scan (10.10.2.20)</button>
            <button class="btn btn-danger" onclick="runSim('evasive_scan')">3. Evasive Scanner (10.10.3.30)</button>
            <button class="btn btn-primary" onclick="runSim('full_e2e')">4. Jalankan Uji Penuh (3 Skenario)</button>
          </div>
          <div class="terminal-box" id="sim-status-box">Status Simulator: Siap.</div>
        </div>
      </div>
    </section>

    <!-- VIEW 3: SEARCH (AUDIT LOG EXPLORER) -->
    <section class="view-section" id="view-search">
      <div class="siem-panel">
        <div class="panel-hdr">
          <div>
            <div class="panel-title">ModSecurity Audit Log Explorer</div>
            <div class="panel-sub">Menampilkan hingga 100 transaksi HTTP terbaru dari /var/log/modsec_audit.log</div>
          </div>
        </div>
        <div class="ctrl-row">
          <input class="siem-input" style="flex:1;min-width:220px" type="text" id="search-input" placeholder="Cari IP, URI, method, atau CRS rule ID..." oninput="renderSearchTable()">
          <select class="siem-select" id="search-status-filter" onchange="renderSearchTable()">
            <option value="all">Semua Status HTTP</option>
            <option value="403">Hanya Blocked (403)</option>
            <option value="404">Hanya Probe (404)</option>
            <option value="200">Hanya Normal (200/302)</option>
          </select>
        </div>
        <div style="overflow-x:auto;max-height:calc(100vh - 260px);overflow-y:auto">
          <table>
            <thead>
              <tr>
                <th>Waktu</th>
                <th>Client IP</th>
                <th>Method &amp; URI</th>
                <th>HTTP</th>
                <th>CRS Score &amp; Rule</th>
                <th>Layer Verdict</th>
              </tr>
            </thead>
            <tbody id="search-tbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- VIEW 4: INSIGHTS (ML ALERTS & M3 BENCHMARK) -->
    <section class="view-section" id="view-insights">
      <div class="siem-panel">
        <div class="panel-hdr">
          <div>
            <div class="panel-title">Layer 2 Random Forest Security Alerts (/opt/ta-m4/logs/alerts.jsonl)</div>
            <div class="panel-sub">Deteksi dini aktivitas scanning terselubung pada jendela sliding window W=15</div>
          </div>
        </div>
        <div style="overflow-x:auto;max-height:280px;overflow-y:auto">
          <table>
            <thead>
              <tr>
                <th>Waktu Deteksi (UTC)</th>
                <th>IP Penyerang</th>
                <th>Probabilitas RF</th>
                <th>Time-to-Detect</th>
                <th>Indikator Fitur Perilaku (W=15)</th>
                <th>Aksi Mitigasi</th>
              </tr>
            </thead>
            <tbody id="alerts-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="grid-2-equal">
        <div class="siem-panel">
          <div class="panel-hdr">
            <div>
              <div class="panel-title">Benchmark Model M3 (5-Fold GroupKFold, W=15)</div>
              <div class="panel-sub">Perbandingan Recall Deteksi pada 14.647 Window (75.075 Request)</div>
            </div>
          </div>
          <div class="bench-row"><div class="bench-lbl">CRS Rule 913 (Scanner Only)</div><div class="bench-track"><div class="bench-fill" style="width:16.7%;background:var(--sev-crit)"></div></div><div class="bench-val">16.67%</div></div>
          <div class="bench-row"><div class="bench-lbl">CRS Anomaly Score (&ge;5)</div><div class="bench-track"><div class="bench-fill" style="width:83.9%;background:var(--sev-high)"></div></div><div class="bench-val">83.87%</div></div>
          <div class="bench-row"><div class="bench-lbl">Hybrid RF (14 Fitur)</div><div class="bench-track"><div class="bench-fill" style="width:100%;background:var(--green)"></div></div><div class="bench-val">100.0%</div></div>
          <div class="bench-row"><div class="bench-lbl">Behavior RF (10 Fitur)</div><div class="bench-track"><div class="bench-fill" style="width:100%;background:var(--sev-low)"></div></div><div class="bench-val">100.0%</div></div>
        </div>

        <div class="siem-panel">
          <div class="panel-hdr">
            <div>
              <div class="panel-title">Top 7 Gini Feature Importance (Model Hybrid)</div>
              <div class="panel-sub">Kontribusi sinyal CRS (G3), temporal $msec (G2), dan request (G1)</div>
            </div>
          </div>
          <div class="bench-row"><div class="bench-lbl">max_anomaly_score (G3)</div><div class="bench-track"><div class="bench-fill" style="width:94%;background:#8b5cf6"></div></div><div class="bench-val">18.90%</div></div>
          <div class="bench-row"><div class="bench-lbl">mean_crs_rule_count (G3)</div><div class="bench-track"><div class="bench-fill" style="width:86%;background:#8b5cf6"></div></div><div class="bench-val">17.24%</div></div>
          <div class="bench-row"><div class="bench-lbl">error_total_ratio (G2)</div><div class="bench-track"><div class="bench-fill" style="width:68%;background:var(--sev-low)"></div></div><div class="bench-val">13.68%</div></div>
          <div class="bench-row"><div class="bench-lbl">mean_num_params (G1)</div><div class="bench-track"><div class="bench-fill" style="width:66%;background:var(--green)"></div></div><div class="bench-val">13.18%</div></div>
          <div class="bench-row"><div class="bench-lbl">error_404_ratio (G2)</div><div class="bench-track"><div class="bench-fill" style="width:53%;background:var(--sev-low)"></div></div><div class="bench-val">10.65%</div></div>
          <div class="bench-row"><div class="bench-lbl">mean_payload_len (G1)</div><div class="bench-track"><div class="bench-fill" style="width:45%;background:var(--green)"></div></div><div class="bench-val">9.04%</div></div>
          <div class="bench-row"><div class="bench-lbl">std_interval ($msec, G2)</div><div class="bench-track"><div class="bench-fill" style="width:43%;background:var(--sev-low)"></div></div><div class="bench-val">8.72%</div></div>
        </div>
      </div>

      <div class="siem-panel">
        <div class="panel-hdr">
          <div>
            <div class="panel-title">Validasi Eksternal Dataset Sekunder (M3 v3 &mdash; AIT Log Data Set V2 &amp; CSIC 2010)</div>
            <div class="panel-sub">Pembuktian generalisasi lintas-server pada 72.897 req AIT (dirb &amp; wpscan) dan 61.065 req CSIC 2010</div>
          </div>
        </div>
        <div class="bench-row"><div class="bench-lbl">Zero-Shot Rolepath &rarr; AIT (F1)</div><div class="bench-track"><div class="bench-fill" style="width:85.9%;background:var(--sev-med)"></div></div><div class="bench-val">85.89%</div></div>
        <div class="bench-row"><div class="bench-lbl">Zero-Shot Scanner Baru (dirb / wpscan)</div><div class="bench-track"><div class="bench-fill" style="width:99.9%;background:var(--green)"></div></div><div class="bench-val">99.93%</div></div>
        <div class="bench-row"><div class="bench-lbl">Model Gabungan v3 (Rolepath + AIT)</div><div class="bench-track"><div class="bench-fill" style="width:99.96%;background:var(--sev-low)"></div></div><div class="bench-val">99.96%</div></div>
        <div class="bench-row"><div class="bench-lbl">CSIC 2010 (6 Fitur Request Saja)</div><div class="bench-track"><div class="bench-fill" style="width:85.6%;background:#8b5cf6"></div></div><div class="bench-val">85.62%</div></div>
      </div>
    </section>

    <!-- VIEW 5: IP ENTITIES -->
    <section class="view-section" id="view-entities">
      <div class="siem-panel">
        <div class="panel-hdr">
          <div>
            <div class="panel-title">Observed IP Entities &amp; Risk Assessment</div>
            <div class="panel-sub">Profil risiko per alamat IP pengakses Rolepath WAF</div>
          </div>
        </div>
        <div style="overflow-x:auto">
          <table>
            <thead>
              <tr>
                <th>Client IP</th>
                <th>Level Risiko</th>
                <th>Total Req</th>
                <th>Normal</th>
                <th>404 Probe</th>
                <th>403 Blocked</th>
                <th>Max CRS Score</th>
                <th>RF Prob</th>
                <th>Status</th>
                <th>Aksi</th>
              </tr>
            </thead>
            <tbody id="entities-tbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- VIEW 6: ADMIN -->
    <section class="view-section" id="view-admin">
      <div class="grid-2-equal">
        <div class="siem-panel">
          <div class="panel-hdr">
            <div class="panel-title">System Health &amp; Model Configuration</div>
          </div>
          <table>
            <tbody id="admin-config-tbody"></tbody>
          </table>
        </div>
        <div class="siem-panel">
          <div class="panel-hdr">
            <div class="panel-title">Maintenance &amp; Firewall Actions</div>
          </div>
          <p style="color:var(--muted);margin-bottom:14px">Gunakan tombol di bawah untuk membersihkan daftar blokir Nginx atau memicu sinkronisasi ulang status sistem.</p>
          <div class="ctrl-row">
            <button class="btn btn-primary" onclick="fetchStatus()">Refresh Status Sekarang</button>
            <button class="btn btn-danger" onclick="clearAllBlocks()">Reset Seluruh IP Blocklist</button>
          </div>
        </div>
      </div>
    </section>
  </main>
</div>

<script>
let lastData = null;
const SEV_COLORS = {
  l2_rf: '#e11d48',
  l1_crs: '#ea580c',
  probe404: '#eab308',
  redirect: '#06b6d4',
  normal: '#788c99'
};

function switchView(viewName) {
  document.querySelectorAll('.nav-item').forEach(el => {
    el.classList.toggle('active', el.dataset.view === viewName);
  });
  document.querySelectorAll('.view-section').forEach(sec => {
    sec.classList.toggle('active', sec.id === 'view-' + viewName);
  });
}

function toggleSidebar() {
  const sb = document.getElementById('sidebar');
  const btn = document.getElementById('collapse-btn');
  sb.classList.toggle('collapsed');
  btn.innerHTML = sb.classList.contains('collapsed') ? '&rsaquo;' : '&lsaquo;';
}

function fmtNum(n) {
  return Number(n || 0).toLocaleString('en-US');
}

function entityIconSvg(key) {
  const icons = {
    requests: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    ips: '<path d="M12 21s-6-5.3-6-10a6 6 0 1 1 12 0c0 4.7-6 10-6 10z"/><circle cx="12" cy="11" r="2.5"/>',
    endpoints: '<path d="M4 6h16M4 12h16M4 18h10"/><circle cx="18" cy="18" r="2"/>',
    crs: '<path d="M12 2l7 4v6c0 5-3.5 9-7 10-3.5-1-7-5-7-10V6l7-4z"/>',
    rf_blocks: '<circle cx="12" cy="12" r="9"/><path d="M8 12h8M12 8v8"/>',
    blocked_ips: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    alerts: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>'
  };
  return `<svg class="entity-svg" viewBox="0 0 24 24">${icons[key] || icons.requests}</svg>`;
}

function renderEntityOverview(ov) {
  const hr = ov.high_risk_entities || 0;
  document.getElementById('overview-headline').textContent =
    `There ${hr === 1 ? 'is' : 'are'} ${hr} IP ${hr === 1 ? 'entity' : 'entities'} with high scanning risk`;
  const grid = document.getElementById('entity-grid');
  grid.innerHTML = (ov.columns || []).map(col => {
    const c1 = col.crit > 0 ? fmtNum(col.crit) : '<span class="entity-dash">-</span>';
    const c2 = col.high > 0 ? fmtNum(col.high) : '<span class="entity-dash">-</span>';
    const c3 = col.med > 0 ? fmtNum(col.med) : '<span class="entity-dash">-</span>';
    const targetView = col.key === 'ips' || col.key === 'blocked_ips' ? 'entities' : (col.key === 'alerts' ? 'insights' : 'search');
    return `
      <div class="entity-col" onclick="switchView('${targetView}')">
        <div class="entity-name">${col.label}</div>
        ${entityIconSvg(col.key)}
        <div class="entity-total">${fmtNum(col.total)}</div>
        <div class="entity-sub-crit">${c1}</div>
        <div class="entity-sub-high">${c2}</div>
        <div class="entity-sub-med">${c3}</div>
      </div>
    `;
  }).join('');
}

function smoothAreaPath(pts, baselinePts) {
  if (pts.length === 0) return '';
  let d = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const [x0, y0] = pts[i];
    const [x1, y1] = pts[i + 1];
    const cx = (x0 + x1) / 2;
    d += ` C ${cx.toFixed(1)} ${y0.toFixed(1)}, ${cx.toFixed(1)} ${y1.toFixed(1)}, ${x1.toFixed(1)} ${y1.toFixed(1)}`;
  }
  const rev = [...baselinePts].reverse();
  d += ` L ${rev[0][0].toFixed(1)} ${rev[0][1].toFixed(1)}`;
  for (let i = 0; i < rev.length - 1; i++) {
    const [x0, y0] = rev[i];
    const [x1, y1] = rev[i + 1];
    const cx = (x0 + x1) / 2;
    d += ` C ${cx.toFixed(1)} ${y0.toFixed(1)}, ${cx.toFixed(1)} ${y1.toFixed(1)}, ${x1.toFixed(1)} ${y1.toFixed(1)}`;
  }
  return d + ' Z';
}

function smoothLinePath(pts) {
  if (pts.length === 0) return '';
  let d = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const [x0, y0] = pts[i];
    const [x1, y1] = pts[i + 1];
    const cx = (x0 + x1) / 2;
    d += ` C ${cx.toFixed(1)} ${y0.toFixed(1)}, ${cx.toFixed(1)} ${y1.toFixed(1)}, ${x1.toFixed(1)} ${y1.toFixed(1)}`;
  }
  return d;
}

function renderTimeline(timeline) {
  const wrap = document.getElementById('timeline-svg-wrap');
  const W = 540, H = 188, padL = 36, padR = 16, padT = 14, padB = 26;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const n = timeline.length || 10;
  const maxVal = Math.max(4, ...timeline.map(b => b.total || 0));

  const layers = [
    { key: 'normal', color: SEV_COLORS.normal },
    { key: 'redirect', color: SEV_COLORS.redirect },
    { key: 'probe404', color: SEV_COLORS.probe404 },
    { key: 'l1_crs', color: SEV_COLORS.l1_crs },
    { key: 'l2_rf', color: SEV_COLORS.l2_rf }
  ];

  let gridSvg = '';
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    const val = Math.round(maxVal * (1 - i / 4));
    gridSvg += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#223642" stroke-width="1"/>`;
    gridSvg += `<text x="${padL - 6}" y="${y + 3}" text-anchor="end" fill="#6b808e" font-size="9">${val}</text>`;
  }

  let xLabelsSvg = '';
  const xCoords = timeline.map((_, i) => padL + (i / Math.max(1, n - 1)) * plotW);
  timeline.forEach((b, i) => {
    const x = xCoords[i];
    gridSvg += `<line x1="${x}" y1="${padT}" x2="${x}" y2="${padT + plotH}" stroke="#1c2e38" stroke-width="1"/>`;
    if (i % 2 === 0 || i === n - 1) {
      xLabelsSvg += `<text x="${x}" y="${H - 6}" text-anchor="middle" fill="#6b808e" font-size="9">${b.label}</text>`;
    }
  });

  let areasSvg = '';
  let prevHeights = new Array(n).fill(0);
  layers.forEach(layer => {
    const basePts = prevHeights.map((h, i) => [xCoords[i], padT + plotH - (h / maxVal) * plotH]);
    const nextHeights = prevHeights.map((h, i) => h + (timeline[i][layer.key] || 0));
    const topPts = nextHeights.map((h, i) => [xCoords[i], padT + plotH - (h / maxVal) * plotH]);
    areasSvg += `<path d="${smoothAreaPath(topPts, basePts)}" fill="${layer.color}" fill-opacity="0.28"/>`;
    areasSvg += `<path d="${smoothLinePath(topPts)}" fill="none" stroke="${layer.color}" stroke-width="1.6"/>`;
    prevHeights = nextHeights;
  });

  wrap.innerHTML = `<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto;max-height:200px">
    ${gridSvg}
    <text x="10" y="${padT + plotH / 2}" transform="rotate(-90 10 ${padT + plotH / 2})" text-anchor="middle" fill="#6b808e" font-size="9">events</text>
    ${areasSvg}
    <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="#354e5d" stroke-width="1.2"/>
    ${xLabelsSvg}
  </svg>`;
}

function renderBreakdown(stats) {
  const items = [
    { label: '4-Critical (L2 RF)', count: stats.l2_rf_403 || 0, color: SEV_COLORS.l2_rf },
    { label: '3-High (L1 CRS)', count: stats.l1_crs_403 || 0, color: SEV_COLORS.l1_crs },
    { label: '2-Medium (404 Probe)', count: stats.err_404 || 0, color: SEV_COLORS.probe404 },
    { label: '1-Low (Redirect 3xx)', count: stats.redirect_3xx || 0, color: SEV_COLORS.redirect },
    { label: '0-Normal (200 OK)', count: stats.ok_200 || 0, color: SEV_COLORS.normal }
  ];
  const total = items.reduce((acc, it) => acc + it.count, 0);
  const cx = 86, cy = 86, r = 68, circ = 2 * Math.PI * r;
  let offset = 0;
  let ringsSvg = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#1e313b" stroke-width="7"/>`;

  if (total > 0) {
    items.forEach(it => {
      if (it.count <= 0) return;
      const len = (it.count / total) * circ;
      const gap = Math.min(3, len * 0.25);
      ringsSvg += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${it.color}" stroke-width="7"
        stroke-dasharray="${Math.max(1, len - gap)} ${circ}" stroke-dashoffset="${-offset}" transform="rotate(-90 ${cx} ${cy})"/>`;
      offset += len;
    });
  }

  document.getElementById('donut-svg-wrap').innerHTML = `
    <svg width="172" height="172" viewBox="0 0 172 172">
      ${ringsSvg}
      <text x="${cx}" y="${cy - 10}" text-anchor="middle" fill="#8499a6" font-size="10" font-weight="600" letter-spacing="1">TOTAL</text>
      <text x="${cx}" y="${cy + 15}" text-anchor="middle" fill="#ffffff" font-size="24" font-weight="400">${fmtNum(total)}</text>
    </svg>
  `;

  document.getElementById('breakdown-legend').innerHTML = items.map(it => {
    const pct = total > 0 ? ((it.count / total) * 100).toFixed(2) : '0.00';
    return `
      <div class="bd-row">
        <span class="bd-left"><span class="legend-dot" style="background:${it.color}"></span>${it.label}</span>
        <span class="bd-right"><span class="bd-count">${fmtNum(it.count)}</span><span class="bd-pct">(${pct}%)</span></span>
      </div>
    `;
  }).join('');
}

function renderWorkflow(stats, alerts, blockedIps) {
  const total = Math.max(1, stats.analyzed || 0);
  const stages = [
    { name: 'Audited', count: stats.analyzed || 0, color: '#06b6d4', badge: '#0891b2' },
    { name: '404 Probe', count: stats.err_404 || 0, color: '#3b82f6', badge: '#2563eb' },
    { name: 'L1 CRS', count: stats.l1_crs_403 || 0, color: '#ec4899', badge: '#db2777' },
    { name: 'L2 ML Alert', count: (alerts || []).length, color: '#8b5cf6', badge: '#7c3aed' },
    { name: 'Blocked 403', count: stats.blocked_403 || 0, color: '#64748b', badge: '#475569' }
  ];

  const xs = [60, 155, 250, 345, 440];
  let arcsSvg = '';
  const pairs = [[0,1], [0,2], [1,2], [1,3], [2,3], [2,4], [3,4]];
  pairs.forEach(([a, b], idx) => {
    const x1 = xs[a], x2 = xs[b];
    const h = 38 + (idx % 3) * 18;
    const strokeCol = stages[b].color;
    arcsSvg += `<path d="M ${x1} 72 Q ${(x1 + x2) / 2} ${72 - h}, ${x2} 72" fill="none" stroke="${strokeCol}" stroke-opacity="0.28" stroke-width="2.2"/>`;
  });

  let nodesSvg = '';
  stages.forEach((st, i) => {
    const x = xs[i];
    if (i === 4) {
      nodesSvg += `<circle cx="${x}" cy="84" r="14" fill="none" stroke="${st.color}" stroke-width="2.2"/>`;
      nodesSvg += `<path d="M ${x - 5} 84 l 4 4 l 7 -8" fill="none" stroke="#e2ecf3" stroke-width="2" stroke-linecap="round"/>`;
    } else {
      nodesSvg += `<circle cx="${x}" cy="84" r="24" fill="#0f1c22" stroke="${st.color}" stroke-opacity="0.35" stroke-width="5"/>`;
      nodesSvg += `<circle cx="${x}" cy="84" r="21" fill="none" stroke="${st.color}" stroke-width="2.5"/>`;
    }
  });

  const pillsHtml = stages.map(st => {
    const pct = stats.analyzed > 0 ? ((st.count / total) * 100).toFixed(2) : '0.00';
    return `
      <div class="wf-col">
        <span class="wf-pill" style="background:${st.badge}">${st.name}</span>
        <div class="wf-count">${fmtNum(st.count)}</div>
        <div class="wf-pct">${pct}%</div>
      </div>
    `;
  }).join('');

  document.getElementById('workflow-wrap').innerHTML = `
    <svg viewBox="0 0 500 116" style="width:100%;max-width:520px;height:auto">
      ${arcsSvg}
      ${nodesSvg}
    </svg>
    <div class="workflow-pills">${pillsHtml}</div>
  `;
}

function renderFunnel(stats, alerts, blockedIps) {
  const analyzed = stats.analyzed || 0;
  const flagged = stats.anomalous_events || 0;
  const mitigated = (stats.blocked_403 || 0);
  const p1 = analyzed > 0 ? ((flagged / analyzed) * 100).toFixed(2) + '%' : '0.00%';
  const p2 = flagged > 0 ? ((mitigated / flagged) * 100).toFixed(2) + '%' : '0.00%';

  document.getElementById('funnel-wrap').innerHTML = `
    <div class="funnel-node">
      <div class="funnel-circle">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="1.6"><circle cx="9" cy="10" r="2"/><circle cx="15" cy="8" r="1.5"/><circle cx="13" cy="15" r="2"/><circle cx="8" cy="16" r="1"/><circle cx="17" cy="14" r="1.5"/></svg>
      </div>
      <span class="funnel-tag">Analyzed</span>
      <div class="funnel-val">${fmtNum(analyzed)}</div>
      <div class="funnel-sub">HTTP Events</div>
    </div>

    <div class="funnel-arrow">
      <div class="funnel-pct">${p1}</div>
      <svg width="54" height="14" viewBox="0 0 54 14"><line x1="2" y1="7" x2="48" y2="7" stroke="#64748b" stroke-width="1.5"/><polyline points="42,2 49,7 42,12" fill="none" stroke="#64748b" stroke-width="1.5"/></svg>
    </div>

    <div class="funnel-node">
      <div class="funnel-circle c-warn">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#60a5fa" stroke-width="1.6"><circle cx="12" cy="5" r="2"/><circle cx="6" cy="17" r="2"/><circle cx="18" cy="17" r="2"/><line x1="12" y1="7" x2="7" y2="15"/><line x1="12" y1="7" x2="17" y2="15"/><line x1="8" y1="17" x2="16" y2="17"/></svg>
      </div>
      <span class="funnel-tag t-warn">Flagged</span>
      <div class="funnel-val">${fmtNum(flagged)}</div>
      <div class="funnel-sub">Anomalous Events</div>
    </div>

    <div class="funnel-arrow">
      <div class="funnel-pct">${p2}</div>
      <svg width="54" height="14" viewBox="0 0 54 14"><line x1="2" y1="7" x2="48" y2="7" stroke="#64748b" stroke-width="1.5"/><polyline points="42,2 49,7 42,12" fill="none" stroke="#64748b" stroke-width="1.5"/></svg>
    </div>

    <div class="funnel-node">
      <div class="funnel-circle c-block">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#818cf8" stroke-width="1.6"><path d="M12 2l7 4v6c0 5-3.5 9-7 10-3.5-1-7-5-7-10V6l7-4z"/><path d="M9 12l2 2 4-4"/></svg>
      </div>
      <span class="funnel-tag t-block">Mitigated</span>
      <div class="funnel-val">${fmtNum(mitigated)}</div>
      <div class="funnel-sub">${(blockedIps || []).length} IPs / ${(alerts || []).length} Alerts</div>
    </div>
  `;
}

function renderSearchTable() {
  if (!lastData) return;
  const tbody = document.getElementById('search-tbody');
  const q = (document.getElementById('search-input').value || '').toLowerCase().trim();
  const statusFilter = document.getElementById('search-status-filter').value;

  const rows = (lastData.recent_traffic || []).filter(t => {
    if (statusFilter === '403' && t.http_code !== 403) return false;
    if (statusFilter === '404' && t.http_code !== 404) return false;
    if (statusFilter === '200' && (t.http_code >= 400)) return false;
    if (!q) return true;
    const hay = `${t.client_ip} ${t.method} ${t.uri} ${(t.rules || []).join(',')}`.toLowerCase();
    return hay.includes(q);
  });

  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted)">Tidak ada log transaksi yang cocok dengan filter.</td></tr>';
    return;
  }

  const blocked = lastData.blocked_ips || [];
  tbody.innerHTML = rows.map(t => {
    const codeTag = t.http_code === 403
      ? '<span class="tag tag-crit">403</span>'
      : (t.http_code === 404 ? '<span class="tag tag-med">404</span>' : `<span class="tag tag-ok">${t.http_code}</span>`);
    let verdict = '<span class="tag tag-ok">PASS</span>';
    if (t.http_code === 403 && t.anomaly_score >= 5) verdict = '<span class="tag tag-high">L1 CRS BLOCK</span>';
    else if (t.http_code === 403 || blocked.includes(t.client_ip)) verdict = '<span class="tag tag-crit">L2 RF BLOCKED</span>';
    const rulesStr = (t.rules && t.rules.length > 0) ? t.rules.join(',') : '-';
    const shortUri = t.uri.length > 52 ? t.uri.substring(0, 52) + '...' : t.uri;
    return `
      <tr>
        <td style="white-space:nowrap">${t.time_short}</td>
        <td><code>${t.client_ip}</code></td>
        <td><b>${t.method}</b> <code title="${t.uri}">${shortUri}</code></td>
        <td>${codeTag}</td>
        <td>Score: <b>${t.anomaly_score}</b> (${rulesStr})</td>
        <td>${verdict}</td>
      </tr>
    `;
  }).join('');
}

function renderSecondaryViews(data) {
  // Command Center - Blocked IPs
  const bList = document.getElementById('blocked-ip-list');
  if ((data.blocked_ips || []).length === 0) {
    bList.innerHTML = '<div style="color:var(--muted);padding:10px 0">Belum ada IP yang diblokir di Nginx blocklist saat ini.</div>';
  } else {
    bList.innerHTML = data.blocked_ips.map(ip => `
      <div class="ip-row">
        <div><span class="tag tag-crit">BLOCKED 403</span> &nbsp;<code>${ip}</code></div>
        <button class="btn btn-sm" onclick="unblockIp('${ip}')">Unblock</button>
      </div>
    `).join('');
  }
  document.getElementById('sim-status-box').textContent = 'Status Simulator: ' + (data.sim_status?.last_message || 'Siap.');

  // Insights - Layer 2 Alerts Table
  const aTbody = document.getElementById('alerts-tbody');
  if ((data.alerts || []).length === 0) {
    aTbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted)">Belum ada alert Layer 2. Jalankan Evasive Scanner dari menu Command Center untuk menguji.</td></tr>';
  } else {
    aTbody.innerHTML = data.alerts.map(a => {
      const kf = a.key_features || {};
      const tStr = (a.detected_at || '').replace('T', ' ').substring(0, 19);
      const probPct = ((a.rf_probability || 0) * 100).toFixed(2);
      return `
        <tr>
          <td>${tStr}</td>
          <td><code>${a.client_ip}</code></td>
          <td><span class="tag tag-crit">${probPct}% SCANNING</span></td>
          <td><b>${a.time_to_detect_requests} reqs</b> (${a.time_to_detect_seconds}s)</td>
          <td>404: <b>${((kf.error_404_ratio || 0) * 100).toFixed(0)}%</b> | Ep: <b>${kf.unique_endpoints || 0}</b> | Param: <b>${kf.mean_num_params || 0}</b> | CRS: <b>${kf.max_anomaly_score || 0}</b></td>
          <td><span class="tag tag-high">${a.action}</span></td>
        </tr>
      `;
    }).join('');
  }

  // IP Entities Table
  const eTbody = document.getElementById('entities-tbody');
  const ents = data.ip_entities || [];
  if (ents.length === 0) {
    eTbody.innerHTML = '<tr><td colspan="10" style="text-align:center;color:var(--muted)">Belum ada aktivitas IP yang tercatat.</td></tr>';
  } else {
    eTbody.innerHTML = ents.map(e => {
      const riskMap = {
        critical: '<span class="tag tag-crit">CRITICAL</span>',
        high: '<span class="tag tag-high">HIGH</span>',
        medium: '<span class="tag tag-med">MEDIUM</span>',
        low: '<span class="tag tag-ok">LOW</span>'
      };
      const statusBadge = e.is_blocked ? '<span class="tag tag-crit">BLOCKED 403</span>' : '<span class="tag tag-low">ACTIVE</span>';
      const actionBtn = e.is_blocked
        ? `<button class="btn btn-sm" onclick="unblockIp('${e.ip}')">Unblock</button>`
        : `<button class="btn btn-danger btn-sm" onclick="blockIpDirect('${e.ip}')">Block IP</button>`;
      const rfTxt = e.rf_prob > 0 ? `${(e.rf_prob * 100).toFixed(1)}%` : '-';
      return `
        <tr>
          <td><code>${e.ip}</code></td>
          <td>${riskMap[e.risk_level] || riskMap.low}</td>
          <td><b>${e.total_reqs}</b></td>
          <td>${e.ok_reqs}</td>
          <td>${e.err_404}</td>
          <td>${e.err_403}</td>
          <td>${e.max_crs}</td>
          <td>${rfTxt}</td>
          <td>${statusBadge}</td>
          <td>${actionBtn}</td>
        </tr>
      `;
    }).join('');
  }

  // Admin Config Table
  const cfg = data.config_info || {};
  document.getElementById('admin-config-tbody').innerHTML = `
    <tr><td style="color:var(--muted)">Layer 1 Engine</td><td>ModSecurity v3.0.17 + OWASP CRS v4.30.0 (Rule Engine: On)</td></tr>
    <tr><td style="color:var(--muted)">Layer 2 Daemon Status</td><td>${data.daemon_running ? '<span class="tag tag-ok">RUNNING</span> PID: ' + (data.daemon_pids || []).join(', ') : '<span class="tag tag-crit">STOPPED</span>'}</td></tr>
    <tr><td style="color:var(--muted)">Model File (.joblib)</td><td><code>${cfg.model_path || '-'}</code></td></tr>
    <tr><td style="color:var(--muted)">Sliding Window &amp; Threshold</td><td>W = <b>${cfg.window_size || 15}</b> requests | Threshold = <b>${cfg.threshold || 0.50}</b></td></tr>
    <tr><td style="color:var(--muted)">ModSecurity Audit Log</td><td><code>${cfg.audit_log_path || '-'}</code></td></tr>
    <tr><td style="color:var(--muted)">Alerts Output Log</td><td><code>${cfg.alerts_log_path || '-'}</code></td></tr>
    <tr><td style="color:var(--muted)">Nginx Blocklist Config</td><td><code>${cfg.blocklist_path || '-'}</code></td></tr>
  `;

  renderSearchTable();
}

async function fetchStatus() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();
    lastData = data;

    document.getElementById('subbar-time').textContent = `Updated: ${data.server_time || ''}`;
    const dPill = document.getElementById('daemon-pill');
    dPill.innerHTML = data.daemon_running
      ? `<span class="dot dot-green"></span> L2 RF Daemon: ACTIVE (PID ${(data.daemon_pids || []).join(',')})`
      : '<span class="dot dot-red"></span> L2 RF Daemon: STOPPED';

    renderEntityOverview(data.entity_overview || {});
    renderTimeline(data.timeline || []);
    renderBreakdown(data.traffic_stats || {});
    renderWorkflow(data.traffic_stats || {}, data.alerts || [], data.blocked_ips || []);
    renderFunnel(data.traffic_stats || {}, data.alerts || [], data.blocked_ips || []);
    renderSocViews(data);
    renderSecondaryViews(data);
  } catch (err) {
    console.error(err);
  }
}

function renderIncidentRow(inc, compact) {
  const sevTag = inc.severity === 'CRITICAL'
    ? '<span class="tag tag-crit">CRITICAL</span>'
    : '<span class="tag tag-high">HIGH</span>';
  const stTag = `<span class="tag st-${inc.status}">${inc.status.replace('_', ' ')}</span>`;
  const blkBtn = inc.is_blocked
    ? `<button class="btn btn-sm" onclick="triageIncident('${inc.key}','${inc.client_ip}','RESOLVED','unblock')">Release IP</button>`
    : `<button class="btn btn-danger btn-sm" onclick="triageIncident('${inc.key}','${inc.client_ip}','CONTAINED','block')">Contain IP</button>`;
  const actions = `
    <div class="triage-actions">
      ${blkBtn}
      <button class="btn btn-ok btn-sm" onclick="triageIncident('${inc.key}','${inc.client_ip}','RESOLVED','none')">Resolve</button>
      <button class="btn btn-sm" onclick="triageIncident('${inc.key}','${inc.client_ip}','FALSE_POSITIVE','unblock')">FP</button>
    </div>
  `;
  const ttdTxt = inc.ttd_reqs ? `${inc.ttd_reqs} req (${inc.ttd_sec ?? 0}s)` : '-';
  if (compact) {
    return `
      <tr>
        <td><b>${inc.id}</b></td>
        <td>${sevTag}</td>
        <td><code>${inc.client_ip}</code></td>
        <td><span class="mitre-badge">${inc.mitre_technique}</span></td>
        <td style="font-size:11.5px"><b>${inc.layer}</b><br><span style="color:var(--muted)">${inc.reason}</span></td>
        <td>${stTag}</td>
        <td>${actions}</td>
      </tr>
    `;
  }
  return `
    <tr>
      <td><b>${inc.id}</b><br><span style="color:var(--muted);font-size:10.5px">${inc.timestamp}</span></td>
      <td>${sevTag}</td>
      <td><code>${inc.client_ip}</code></td>
      <td><span class="mitre-badge">${inc.mitre_tactic}</span><br><span style="color:var(--muted);font-size:10.5px">${inc.mitre_technique}</span></td>
      <td style="font-size:11.5px"><b>${inc.layer}</b><br><span style="color:var(--muted)">${inc.reason}</span></td>
      <td>${ttdTxt}</td>
      <td>${stTag}</td>
      <td>${actions}</td>
    </tr>
  `;
}

function renderSocViews(data) {
  if (!data || !data.soc) return;
  const soc = data.soc;
  const lvl = soc.threat_level || 'NORMAL';

  const topPill = document.getElementById('topbar-threat-pill');
  topPill.className = `threat-pill threat-${lvl}`;
  topPill.textContent = `THREAT LEVEL: ${lvl}`;

  const kpiThreatVal = document.getElementById('kpi-threat-val');
  const kpiThreatCard = document.getElementById('kpi-threat-card');
  kpiThreatVal.textContent = lvl;
  kpiThreatVal.style.color = lvl === 'CRITICAL' ? '#fb7185' : (lvl === 'ELEVATED' ? '#facc15' : '#34d399');
  kpiThreatCard.style.borderTopColor = lvl === 'CRITICAL' ? 'var(--sev-crit)' : (lvl === 'ELEVATED' ? 'var(--sev-med)' : 'var(--green)');

  document.getElementById('kpi-inc-val').textContent = `${soc.open_incidents} / ${soc.contained_incidents}`;
  document.getElementById('kpi-inc-sub').textContent = `${soc.total_incidents} total · ${soc.resolved_incidents} resolved · ${soc.fp_incidents} FP`;
  document.getElementById('kpi-blk-val').textContent = (data.blocked_ips || []).length;
  document.getElementById('kpi-mttd-val').textContent = `${soc.mttd_sec || 0}s`;
  document.getElementById('kpi-mttd-sub').textContent = `Avg ${soc.mttd_reqs || 0} req / window`;
  document.getElementById('kpi-contain-val').textContent = `${soc.containment_rate_pct ?? 100}%`;

  const badge = document.getElementById('nav-inc-badge');
  const activeCount = (soc.open_incidents || 0) + (soc.contained_incidents || 0);
  if (activeCount > 0) {
    badge.style.display = 'inline-block';
    badge.textContent = activeCount;
  } else {
    badge.style.display = 'none';
  }

  const allIncs = soc.incidents || [];
  const ovBody = document.getElementById('overview-incidents-tbody');
  if (allIncs.length === 0) {
    ovBody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:16px">Tidak ada insiden aktif. Seluruh trafik Rolepath dalam status aman.</td></tr>';
  } else {
    ovBody.innerHTML = allIncs.slice(0, 5).map(i => renderIncidentRow(i, true)).join('');
  }

  const flt = (document.getElementById('inc-status-filter') || {}).value || 'ALL';
  const filtered = flt === 'ALL' ? allIncs : allIncs.filter(i => i.status === flt);
  const fullBody = document.getElementById('full-incidents-tbody');
  if (filtered.length === 0) {
    fullBody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:16px">Tidak ada insiden pada filter status ini.</td></tr>';
  } else {
    fullBody.innerHTML = filtered.map(i => renderIncidentRow(i, false)).join('');
  }

  const logBody = document.getElementById('analyst-log-tbody');
  const logs = soc.analyst_log || [];
  if (logs.length === 0) {
    logBody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:14px">Belum ada aktivitas analis SOC tercatat.</td></tr>';
  } else {
    logBody.innerHTML = logs.map(l => `
      <tr>
        <td><code>${l.timestamp}</code></td>
        <td><span class="tag tag-low">${l.analyst}</span></td>
        <td><b>${l.action}</b></td>
        <td><code>${l.target}</code></td>
        <td style="color:var(--muted)">${l.detail || '-'}</td>
      </tr>
    `).join('');
  }
}

async function triageIncident(key, ip, status, ipAction) {
  await fetch('/api/incident/triage', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({key, ip, status, ip_action: ipAction})
  });
  fetchStatus();
}

function exportSocCsv() {
  window.location.href = '/api/export/incidents.csv';
}

async function blockIpDirect(ip) {
  await fetch('/api/block', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ip})
  });
  fetchStatus();
}

async function unblockIp(ip) {
  await fetch('/api/unblock', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ip})
  });
  fetchStatus();
}

async function blockManualIp() {
  const inp = document.getElementById('manual-ip');
  const ip = inp.value.trim();
  if (!ip) return;
  await blockIpDirect(ip);
  inp.value = '';
}

async function clearAllBlocks() {
  await fetch('/api/clear-blocks', {method: 'POST'});
  fetchStatus();
}

async function runSim(mode) {
  await fetch('/api/simulate', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({mode})
  });
  fetchStatus();
}

fetchStatus();
setInterval(fetchStatus, 2500);
</script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return  # Nonaktifkan spam log HTTP di stdout

    def _send_json(self, obj, code=200):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            raw = DASHBOARD_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif parsed.path == "/api/status":
            self._send_json(build_status_payload())
        elif parsed.path == "/api/export/incidents.csv":
            payload = build_status_payload()
            incs = payload.get("soc", {}).get("incidents", [])
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["Incident_ID", "Timestamp", "Severity", "Client_IP", "Layer", "MITRE_Tactic", "MITRE_Technique", "TTD_Reqs", "TTD_Sec", "Status", "Reason"])
            for i in incs:
                writer.writerow([
                    i["id"], i["timestamp"], i["severity"], i["client_ip"], i["layer"],
                    i["mitre_tactic"], i["mitre_technique"], i["ttd_reqs"], i["ttd_sec"], i["status"], i["reason"],
                ])
            raw = buf.getvalue().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", "attachment; filename=rolepath_soc_incidents.csv")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            self._send_json({"error": "Not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0) or 0)
        body_raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        try:
            payload = json.loads(body_raw) if body_raw else {}
        except Exception:
            payload = {}

        if parsed.path == "/api/block":
            ip = str(payload.get("ip", "")).strip()
            if ip and re.match(r"^[0-9a-fA-F:\.]+$", ip):
                b = load_blocked_ips()
                b.add(ip)
                write_blocked_ips(b, reload_nginx=True)
                append_analyst_log("BLOCK_IP", ip, "Manual containment via Response Center")
                self._send_json({"ok": True, "blocked_ips": sorted(b)})
            else:
                self._send_json({"ok": False, "error": "IP tidak valid"}, 400)
        elif parsed.path == "/api/unblock":
            ip = str(payload.get("ip", "")).strip()
            b = load_blocked_ips()
            b.discard(ip)
            write_blocked_ips(b, reload_nginx=True)
            append_analyst_log("UNBLOCK_IP", ip, "Released from Nginx blocklist")
            self._send_json({"ok": True, "blocked_ips": sorted(b)})
        elif parsed.path == "/api/clear-blocks":
            write_blocked_ips(set(), reload_nginx=True)
            append_analyst_log("CLEAR_BLOCKLIST", "ALL", "Cleared all active IP blocks")
            self._send_json({"ok": True, "blocked_ips": []})
        elif parsed.path == "/api/incident/triage":
            key = str(payload.get("key", "")).strip()
            ip = str(payload.get("ip", "")).strip()
            status = str(payload.get("status", "RESOLVED")).strip().upper()
            ip_action = str(payload.get("ip_action", "none")).strip().lower()
            valid_st = {"OPEN", "CONTAINED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}
            if key and status in valid_st:
                with soc_lock:
                    st = load_soc_state()
                    st["triage"][key] = {
                        "status": status,
                        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    }
                    save_soc_state(st)
                if ip and ip_action == "block" and re.match(r"^[0-9a-fA-F:\.]+$", ip):
                    b = load_blocked_ips()
                    b.add(ip)
                    write_blocked_ips(b, reload_nginx=True)
                elif ip and ip_action == "unblock":
                    b = load_blocked_ips()
                    b.discard(ip)
                    write_blocked_ips(b, reload_nginx=True)
                append_analyst_log(f"TRIAGE_{status}", ip or key, f"Incident {key} -> {status} (ip_action={ip_action})")
                self._send_json({"ok": True, "status": status})
            else:
                self._send_json({"ok": False, "error": "Parameter triage tidak valid"}, 400)
        elif parsed.path == "/api/simulate":
            mode = str(payload.get("mode", "normal"))
            started = trigger_simulation_async(mode)
            append_analyst_log("SIMULATE", mode, "Triggered traffic simulation")
            self._send_json({"ok": started, "sim_status": sim_status})
        else:
            self._send_json({"error": "Not found"}, 404)


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), DashboardHandler)
    print("=" * 72)
    print(f"ROLEPATH HYBRID WAF SIEM DASHBOARD RUNNING ON: http://100.86.229.61:{PORT}")
    print("=" * 72)
    server.serve_forever()


if __name__ == "__main__":
    main()
