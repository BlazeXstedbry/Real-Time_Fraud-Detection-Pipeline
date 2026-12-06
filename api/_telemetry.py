"""Shared telemetry aggregation and HTTP response helpers for Vercel API handlers."""

import csv
from datetime import datetime
import json
import os
from typing import Any, Dict, List


AUTHORIZED_ADMIN_EMAILS = {
    "avyukt.blazex@gmail.com",
    "tanay1453ag@gmail.com",
}
ADMIN_PASSWORD = os.environ.get("RISK_ADMIN_PASSWORD", "1234")


def set_cors_headers(req_handler: Any) -> None:
    """Attach standard CORS headers for browser requests."""
    req_handler.send_header("Access-Control-Allow-Origin", "*")
    req_handler.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    req_handler.send_header("Access-Control-Allow-Headers", "Content-Type, X-User-Email, X-Admin-Password, Authorization")


def send_json(req_handler: Any, status_code: int, payload: Dict[str, Any]) -> None:
    """Write a JSON HTTP response with no-store caching."""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_handler.send_response(status_code)
    set_cors_headers(req_handler)
    req_handler.send_header("Content-Type", "application/json; charset=utf-8")
    req_handler.send_header("Cache-Control", "no-store")
    req_handler.end_headers()
    req_handler.wfile.write(body)


def compute_stats_payload(txns_path: str, flags: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute hourly normal/fraud volume and amount-bracket rates from CSV + flags."""
    flagged_ids = {f.get("txn_id") for f in flags if f.get("txn_id")}
    hourly_normal = [0] * 24
    hourly_fraud = [0] * 24

    bracket_defs = [
        ("₹0–100", 0.0, 100.0),
        ("₹100–500", 100.0, 500.0),
        ("₹500–2k", 500.0, 2000.0),
        ("₹2k–10k", 2000.0, 10000.0),
        ("₹10k–50k", 10000.0, 50000.0),
        (">₹50k", 50000.0, float("inf")),
    ]
    bracket_totals = [0] * len(bracket_defs)
    bracket_flagged = [0] * len(bracket_defs)

    total_txns = 0
    if os.path.exists(txns_path):
        with open(txns_path, "r", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            for row in reader:
                total_txns += 1
                tid = (row.get("txn_id") or "").strip()
                is_flagged = tid in flagged_ids

                raw_ts = (row.get("timestamp") or "").strip()
                if raw_ts:
                    try:
                        norm_ts = raw_ts[:-1] + "+00:00" if raw_ts.endswith("Z") else raw_ts
                        hr = datetime.fromisoformat(norm_ts).hour
                        if 0 <= hr < 24:
                            if is_flagged:
                                hourly_fraud[hr] += 1
                            else:
                                hourly_normal[hr] += 1
                    except ValueError:
                        pass

                try:
                    amt = float(row.get("amount", ""))
                    if amt >= 0:
                        for idx, (_, low, high) in enumerate(bracket_defs):
                            if low <= amt < high:
                                bracket_totals[idx] += 1
                                if is_flagged:
                                    bracket_flagged[idx] += 1
                                break
                except (ValueError, TypeError):
                    pass

    if total_txns == 0 and flags:
        for fl in flags:
            raw_ts = (fl.get("timestamp") or "").strip()
            if raw_ts:
                try:
                    norm_ts = raw_ts[:-1] + "+00:00" if raw_ts.endswith("Z") else raw_ts
                    hr = datetime.fromisoformat(norm_ts).hour
                    if 0 <= hr < 24:
                        hourly_fraud[hr] += 1
                except ValueError:
                    pass

    amount_brackets = []
    for idx, (label, _, _) in enumerate(bracket_defs):
        tot = bracket_totals[idx]
        flg = bracket_flagged[idx]
        rate = round((flg / tot * 100), 2) if tot > 0 else 0.0
        amount_brackets.append({
            "label": label,
            "total": tot,
            "flagged": flg,
            "fraud_rate_pct": rate,
        })

    flagged_count = len(flags)
    normal_count = max(0, total_txns - flagged_count)
    flagged_volume = sum(float(f.get("amount", 0)) for f in flags)

    rule_counts = {"VELOCITY": 0, "CARD_TEST": 0, "HIGH_AMOUNT": 0}
    for fl in flags:
        for rule_id in fl.get("rules_hit", []):
            if rule_id in rule_counts:
                rule_counts[rule_id] += 1

    top_rule = max(rule_counts.items(), key=lambda x: x[1])[0] if flags else "None"

    return {
        "total_transactions": total_txns,
        "flagged_transactions": flagged_count,
        "normal_transactions": normal_count,
        "flagged_rate_pct": round((flagged_count / total_txns * 100), 2) if total_txns > 0 else 0,
        "flagged_volume": round(flagged_volume, 2),
        "rule_breakdown": rule_counts,
        "top_rule": top_rule,
        "pipeline_status": "Healthy (Deterministic Stream)",
        "hourly_normal": hourly_normal,
        "hourly_fraud": hourly_fraud,
        "amount_brackets": amount_brackets,
    }
