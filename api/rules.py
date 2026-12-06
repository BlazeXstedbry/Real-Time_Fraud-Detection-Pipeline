"""Vercel Serverless Function: POST /api/rules RBAC-protected rule calibration endpoint."""

from http.server import BaseHTTPRequestHandler
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from api._telemetry import (
    ADMIN_PASSWORD,
    AUTHORIZED_ADMIN_EMAILS,
    compute_stats_payload,
    send_json,
    set_cors_headers,
)
from fraud_engine import VALID_RULE_IDS, load_csv, process_transactions


def validate_rules_payload(data):
    """Validate incoming rule thresholds matching fraud_engine.load_rules contracts."""
    if not isinstance(data, list):
        raise ValueError("Invalid rules format: expected a list of rule configurations")

    validated = []
    seen = set()
    for r in data:
        if not isinstance(r, dict):
            raise ValueError("Invalid rule: configuration must be an object")

        rule_id = r.get("rule_id")
        if rule_id not in VALID_RULE_IDS:
            raise ValueError(f"Invalid rule_id: {rule_id}")
        if rule_id in seen:
            raise ValueError(f"Duplicate rule definition: {rule_id}")
        seen.add(rule_id)

        enabled = r.get("enabled")
        if not isinstance(enabled, bool):
            raise ValueError(f"Invalid rule {rule_id}: enabled must be true or false")

        rule_copy = {"rule_id": rule_id, "enabled": enabled}
        if rule_id in ("VELOCITY", "CARD_TEST"):
            window_minutes = r.get("window_minutes")
            if not isinstance(window_minutes, int) or isinstance(window_minutes, bool) or window_minutes < 1 or window_minutes > 1440:
                raise ValueError(f"Invalid rule {rule_id}: window_minutes must be 1–1440")
            max_count = r.get("max_count")
            if not isinstance(max_count, (int, float)) or isinstance(max_count, bool) or max_count <= 0:
                raise ValueError(f"Invalid rule {rule_id}: max_count must be > 0")
            rule_copy["window_minutes"] = window_minutes
            rule_copy["max_count"] = max_count
        elif rule_id == "HIGH_AMOUNT":
            limit = r.get("limit")
            if not isinstance(limit, (int, float)) or isinstance(limit, bool) or limit <= 0:
                raise ValueError(f"Invalid rule {rule_id}: limit must be > 0")
            rule_copy["limit"] = limit

        validated.append(rule_copy)

    return validated


class handler(BaseHTTPRequestHandler):
    """Validate Risk Admin RBAC and recompute fraud flags in-memory."""

    def do_OPTIONS(self):
        self.send_response(200)
        set_cors_headers(self)
        self.end_headers()

    def do_POST(self):
        user_email = (self.headers.get("X-User-Email") or "").strip().lower()
        admin_password = self.headers.get("X-Admin-Password") or ""
        if user_email not in AUTHORIZED_ADMIN_EMAILS or admin_password != ADMIN_PASSWORD:
            send_json(
                self,
                403,
                {
                    "status": "error",
                    "message": "Forbidden: Only authenticated Risk Admins can update rule thresholds.",
                },
            )
            return

        try:
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            raw_rules = json.loads(body)
            validated_rules = validate_rules_payload(raw_rules)

            txns_path = os.path.join(BASE_DIR, "data", "transactions.csv")
            transactions = load_csv(txns_path)
            flags = process_transactions(transactions, validated_rules, verbose=False)
            stats = compute_stats_payload(txns_path, flags)

            send_json(
                self,
                200,
                {
                    "status": "success",
                    "message": f"Rule thresholds applied: {len(flags)} transactions flagged",
                    "flags": flags,
                    "stats": stats,
                },
            )
        except Exception as e:
            send_json(self, 400, {"status": "error", "message": str(e)})
