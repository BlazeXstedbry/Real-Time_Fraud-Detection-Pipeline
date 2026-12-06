"""
Real-Time Fraud Detection Pipeline (PST_AD_171)
Local Development & Telemetry API Server

Serves the frontend dashboard over HTTP and provides authenticated endpoints:
- POST /api/rules -> strictly requires verified Admin credentials, saves config/rules.json, and triggers engine re-run
- POST /api/run-pipeline -> runs fraud_engine.py on data/transactions.csv
- GET /api/stats -> returns live computed metrics derived from actual application data
"""

import csv
from datetime import datetime
import http.server
import json
import os
import subprocess
import sys


PORT = 8085
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

AUTHORIZED_ADMIN_EMAILS = [
    "avyukt.blazex@gmail.com",
    "tanay1453ag@gmail.com",
]
ADMIN_PASSWORD = os.environ.get("RISK_ADMIN_PASSWORD", "1234")


class FraudPipelineHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=BASE_DIR, **kwargs)

    def end_headers(self):
        # Enable CORS for local development
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-User-Email, X-Admin-Password, Authorization")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        if self.path == "/api/stats":
            # Compute actual statistics directly from data files
            try:
                txns_path = os.path.join(BASE_DIR, "data", "transactions.csv")
                flags_path = os.path.join(BASE_DIR, "output", "flags.json")
                labeled_path = os.path.join(BASE_DIR, "data", "labeled.csv")

                flags = []
                if os.path.exists(flags_path):
                    with open(flags_path, "r", encoding="utf-8") as f:
                        flags = json.load(f)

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

                # If transactions.csv wasn't present, still aggregate hourly_fraud from flags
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
                for f in flags:
                    for r in f.get("rules_hit", []):
                        if r in rule_counts:
                            rule_counts[r] += 1

                top_rule = max(rule_counts.items(), key=lambda x: x[1])[0] if flags else "None"

                payload = {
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

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode("utf-8"))
                return
            except Exception as e:
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
                return

        super().do_GET()

    def do_POST(self):
        if self.path == "/api/rules":
            # Security verification: Check X-User-Email and X-Admin-Password headers
            user_email = (self.headers.get("X-User-Email") or "").strip().lower()
            admin_password = self.headers.get("X-Admin-Password") or ""
            if user_email not in AUTHORIZED_ADMIN_EMAILS or admin_password != ADMIN_PASSWORD:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "status": "error",
                    "message": "Forbidden: Only authenticated Risk Admins can update rule thresholds."
                }).encode("utf-8"))
                return

            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                new_rules = json.loads(body)
                rules_path = os.path.join(BASE_DIR, "config", "rules.json")
                with open(rules_path, "w", encoding="utf-8") as f:
                    json.dump(new_rules, f, indent=2, ensure_ascii=False)

                # Automatically trigger engine re-run
                engine_script = os.path.join(BASE_DIR, "fraud_engine.py")
                txns_path = os.path.join(BASE_DIR, "data", "transactions.csv")
                out_path = os.path.join(BASE_DIR, "output", "flags.json")

                res = subprocess.run(
                    [sys.executable, engine_script, "run", "--input", txns_path, "--rules", rules_path, "--output", out_path],
                    capture_output=True,
                    text=True
                )

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "status": "success",
                    "message": "Rule thresholds updated and pipeline re-run completed successfully",
                    "cli_output": res.stdout.strip()
                }).encode("utf-8"))

            except Exception as e:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "error", "message": str(e)}).encode("utf-8"))
            return

        elif self.path == "/api/run-pipeline":
            try:
                engine_script = os.path.join(BASE_DIR, "fraud_engine.py")
                txns_path = os.path.join(BASE_DIR, "data", "transactions.csv")
                rules_path = os.path.join(BASE_DIR, "config", "rules.json")
                out_path = os.path.join(BASE_DIR, "output", "flags.json")

                res = subprocess.run(
                    [sys.executable, engine_script, "run", "--input", txns_path, "--rules", rules_path, "--output", out_path],
                    capture_output=True,
                    text=True
                )

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "status": "success",
                    "cli_output": res.stdout.strip()
                }).encode("utf-8"))

            except Exception as e:
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "error", "message": str(e)}).encode("utf-8"))
            return

        self.send_error(404, "Endpoint not found")


def start_server(port=PORT):
    server_address = ("", port)
    httpd = http.server.HTTPServer(server_address, FraudPipelineHandler)
    print(f"RiskShield Fraud Detection Dashboard serving at http://localhost:{port}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer shutting down gracefully.")
        httpd.server_close()


if __name__ == "__main__":
    p = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
    start_server(p)
