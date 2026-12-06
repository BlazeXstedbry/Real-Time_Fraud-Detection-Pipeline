"""Vercel Serverless Function: GET /api/stats telemetry endpoint."""

from http.server import BaseHTTPRequestHandler
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from api._telemetry import compute_stats_payload, send_json, set_cors_headers


class handler(BaseHTTPRequestHandler):
    """Serve live pipeline metrics, hourly volume, and amount-bracket telemetry."""

    def do_OPTIONS(self):
        self.send_response(200)
        set_cors_headers(self)
        self.end_headers()

    def do_GET(self):
        try:
            txns_path = os.path.join(BASE_DIR, "data", "transactions.csv")
            flags_path = os.path.join(BASE_DIR, "output", "flags.json")

            flags = []
            if os.path.exists(flags_path):
                with open(flags_path, "r", encoding="utf-8") as f:
                    flags = json.load(f)

            payload = compute_stats_payload(txns_path, flags)
            send_json(self, 200, payload)
        except Exception as e:
            send_json(self, 500, {"error": str(e)})
