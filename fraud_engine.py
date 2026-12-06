"""
Real-Time Fraud Detection Pipeline (PST_AD_171)
Core Fraud Detection Engine & CLI

Implements sliding-window velocity rules, card-testing detection,
and high-amount anomaly detection in accordance with PRD specifications.
"""

import argparse
import collections
from datetime import datetime, timezone
import json
import os
import sys
from typing import Any, Dict, List, Optional, Set, Tuple


REQUIRED_COLUMNS = [
    "txn_id",
    "card_id",
    "timestamp",
    "amount",
    "merchant_category",
]

VALID_RULE_IDS = {"VELOCITY", "CARD_TEST", "HIGH_AMOUNT"}


def parse_iso_timestamp(ts_str: str) -> datetime:
    """Parse an ISO 8601 formatted timestamp string."""
    ts_str = ts_str.strip()
    # Normalize Z to +00:00 if present
    if ts_str.endswith("Z"):
        ts_str = ts_str[:-1] + "+00:00"
    return datetime.fromisoformat(ts_str)


def load_csv(path: str) -> List[Dict[str, Any]]:
    """
    Load transactions from a CSV file.
    Validates required columns and returns a list of raw transaction dicts.

    Raises:
        FileNotFoundError: If the file does not exist.
        ValueError: If a required column is missing ("Missing column: <col>").
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"File not found: {path}")

    import csv

    with open(path, mode="r", encoding="utf-8-sig") as f:
        reader = csv.reader(f)
        try:
            headers = next(reader)
        except StopIteration:
            # Completely empty file
            raise ValueError(f"Missing column: {REQUIRED_COLUMNS[0]}")

        header_map = [h.strip() for h in headers]
        header_set = set(header_map)

        for col in REQUIRED_COLUMNS:
            if col not in header_set:
                raise ValueError(f"Missing column: {col}")

        transactions = []
        for row in reader:
            if not row or all(cell.strip() == "" for cell in row):
                continue
            row_dict = {}
            for i, h in enumerate(header_map):
                row_dict[h] = row[i] if i < len(row) else ""
            transactions.append(row_dict)

    return transactions


def load_rules(path: str) -> List[Dict[str, Any]]:
    """
    Load and validate rule configurations from rules.json.

    Raises:
        FileNotFoundError: If path does not exist.
        ValueError: If rule config contains invalid fields or thresholds.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, dict) and "rules" in data:
        rules_list = data["rules"]
    elif isinstance(data, list):
        rules_list = data
    else:
        raise ValueError("Invalid rules format: expected a list of rule configurations")

    validated_rules = []
    seen_rules = set()

    for r in rules_list:
        if not isinstance(r, dict):
            raise ValueError("Invalid rule: configuration must be an object")

        rule_id = r.get("rule_id")
        if rule_id not in VALID_RULE_IDS:
            raise ValueError(f"Invalid rule_id: {rule_id}")

        if rule_id in seen_rules:
            raise ValueError(f"Duplicate rule definition: {rule_id}")
        seen_rules.add(rule_id)

        enabled = r.get("enabled")
        if not isinstance(enabled, bool):
            raise ValueError(f"Invalid rule {rule_id}: enabled must be true or false")

        rule_copy = {
            "rule_id": rule_id,
            "enabled": enabled,
        }

        if rule_id in ("VELOCITY", "CARD_TEST"):
            window_minutes = r.get("window_minutes")
            if not isinstance(window_minutes, int) or window_minutes < 1 or window_minutes > 1440:
                raise ValueError(f"Invalid rule {rule_id}: window_minutes must be 1–1440")
            rule_copy["window_minutes"] = window_minutes

            max_count = r.get("max_count")
            if not isinstance(max_count, (int, float)) or max_count <= 0:
                raise ValueError(f"Invalid rule {rule_id}: max_count must be > 0")
            rule_copy["max_count"] = max_count

        elif rule_id == "HIGH_AMOUNT":
            limit = r.get("limit")
            if not isinstance(limit, (int, float)) or limit <= 0:
                raise ValueError(f"Invalid rule {rule_id}: limit must be > 0")
            rule_copy["limit"] = limit

        validated_rules.append(rule_copy)

    return validated_rules


def filter_and_validate_transactions(
    raw_txns: List[Dict[str, Any]], verbose: bool = True
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Validate transaction fields according to BR-04.
    Rows with negative/zero/non-numeric amount or unparseable timestamps
    are skipped and reported.

    Returns:
        (valid_txns, skipped_count)
    """
    valid_txns = []
    skipped_count = 0

    for txn in raw_txns:
        txn_id = str(txn.get("txn_id", "")).strip() or "UNKNOWN"

        # Validate amount
        raw_amt = txn.get("amount", "")
        try:
            amt = float(raw_amt)
            if amt <= 0:
                if verbose:
                    print(f"Skipped {txn_id}: bad amount")
                skipped_count += 1
                continue
        except (ValueError, TypeError):
            if verbose:
                print(f"Skipped {txn_id}: bad amount")
            skipped_count += 1
            continue

        # Validate timestamp
        raw_ts = str(txn.get("timestamp", "")).strip()
        try:
            dt = parse_iso_timestamp(raw_ts)
        except Exception:
            if verbose:
                print(f"Skipped {txn_id}: bad timestamp")
            skipped_count += 1
            continue

        cleaned = dict(txn)
        cleaned["amount"] = amt
        cleaned["_dt"] = dt
        valid_txns.append(cleaned)

    return valid_txns, skipped_count


def process_transactions(
    transactions: List[Dict[str, Any]], rules: List[Dict[str, Any]], verbose: bool = True
) -> List[Dict[str, Any]]:
    """
    Execute fraud detection pipeline adhering to BR-01 through BR-06.

    BR-01: Sorted by timestamp ascending; identical-timestamp ties broken by txn_id.
    BR-02: Deque per card_id for sliding window counts.
    BR-03: Multi-rule deduplication with combined plain-English reasons.
    BR-04: Handled by filter_and_validate_transactions.
    BR-05: Disabled rules are completely ignored.
    BR-06: Deterministic output.
    """
    valid_txns, _ = filter_and_validate_transactions(transactions, verbose=verbose)

    # Sort deterministically by (timestamp, txn_id)
    valid_txns.sort(key=lambda t: (t["_dt"], str(t.get("txn_id", ""))))

    # Map active rules
    active_rules = {r["rule_id"]: r for r in rules if r.get("enabled", False)}

    # State for sliding windows
    velocity_deques: Dict[str, collections.deque] = collections.defaultdict(collections.deque)
    card_test_deques: Dict[str, collections.deque] = collections.defaultdict(collections.deque)

    flags = []

    for txn in valid_txns:
        txn_id = txn["txn_id"]
        card_id = txn["card_id"]
        dt = txn["_dt"]
        amount = txn["amount"]

        rules_hit = []
        reasons = []

        # 1. VELOCITY Rule: More than max_count transactions within window_minutes
        if "VELOCITY" in active_rules:
            v_rule = active_rules["VELOCITY"]
            v_window_sec = v_rule["window_minutes"] * 60
            v_max = v_rule["max_count"]

            q = velocity_deques[card_id]
            # Pop timestamps older than the window
            while q and (dt.timestamp() - q[0].timestamp() > v_window_sec):
                q.popleft()

            q.append(dt)
            curr_count = len(q)
            if curr_count > v_max:
                rules_hit.append("VELOCITY")
                reasons.append(
                    f"{curr_count} txns in {v_rule['window_minutes']} min (limit {v_max})"
                )

        # 2. CARD_TEST Rule: max_count or more transactions below ₹100 within window_minutes
        if "CARD_TEST" in active_rules:
            c_rule = active_rules["CARD_TEST"]
            c_window_sec = c_rule["window_minutes"] * 60
            c_max = c_rule["max_count"]

            # Only track if amount is strictly below 100
            if amount < 100.0:
                cq = card_test_deques[card_id]
                while cq and (dt.timestamp() - cq[0].timestamp() > c_window_sec):
                    cq.popleft()

                cq.append(dt)
                curr_c_count = len(cq)
                if curr_c_count >= c_max:
                    rules_hit.append("CARD_TEST")
                    reasons.append(
                        f"{curr_c_count} txns under ₹100 in {c_rule['window_minutes']} min (limit {c_max})"
                    )

        # 3. HIGH_AMOUNT Rule: Single transaction amount > limit
        if "HIGH_AMOUNT" in active_rules:
            h_rule = active_rules["HIGH_AMOUNT"]
            limit = h_rule["limit"]
            if amount > limit:
                rules_hit.append("HIGH_AMOUNT")
                amt_str = f"{amount:,.0f}" if amount == int(amount) else f"{amount:,.2f}"
                limit_str = f"{limit:,.0f}" if limit == int(limit) else f"{limit:,.2f}"
                reasons.append(f"Transaction amount ₹{amt_str} exceeds limit ₹{limit_str}")

        if rules_hit:
            amt_val = int(amount) if amount == int(amount) else amount
            flag_entry = {
                "txn_id": txn_id,
                "card_id": card_id,
                "timestamp": txn.get("timestamp", ""),
                "amount": amt_val,
                "merchant_category": txn.get("merchant_category", ""),
                "rules_hit": rules_hit,
                "reason": "; ".join(reasons),
            }
            flags.append(flag_entry)

    return flags


def run_pipeline(input_csv: str, rules_path: str, output_path: str) -> List[Dict[str, Any]]:
    """Execute run command workflow and write output/flags.json."""
    transactions = load_csv(input_csv)
    rules = load_rules(rules_path)

    flags = process_transactions(transactions, rules, verbose=True)

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(flags, f, indent=2, ensure_ascii=False)

    print(f"Flagged {len(flags)} transactions")
    return flags


def evaluate_pipeline(input_csv: str, rules_path: str) -> Tuple[Optional[float], Optional[float]]:
    """Evaluate pipeline precision and recall on labeled data."""
    if not os.path.exists(input_csv):
        print(f"File not found: {input_csv}")
        sys.exit(1)

    import csv

    with open(input_csv, mode="r", encoding="utf-8-sig") as f:
        reader = csv.reader(f)
        try:
            headers = next(reader)
        except StopIteration:
            print("Empty file")
            sys.exit(1)

        header_map = [h.strip() for h in headers]
        if "is_fraud" not in header_map:
            print("No is_fraud column")
            return None, None

    transactions = load_csv(input_csv)
    rules = load_rules(rules_path)

    # Collect ground-truth labels
    labels = {}
    for t in transactions:
        tid = t.get("txn_id")
        raw_label = str(t.get("is_fraud", "0")).strip()
        labels[tid] = 1 if raw_label in ("1", "true", "True") else 0

    flags = process_transactions(transactions, rules, verbose=False)
    flagged_ids = {f["txn_id"] for f in flags}

    tp = sum(1 for tid in flagged_ids if labels.get(tid) == 1)
    fp = sum(1 for tid in flagged_ids if labels.get(tid) == 0)
    fn = sum(1 for tid, is_f in labels.items() if is_f == 1 and tid not in flagged_ids)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

    print(f"Precision: {precision:.2f}")
    print(f"Recall: {recall:.2f}")
    return precision, recall


def main():
    parser = argparse.ArgumentParser(description="Real-Time Fraud Detection Engine (PST_AD_171)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # run command
    run_parser = subparsers.add_parser("run", help="Run fraud detection on a CSV")
    run_parser.add_argument("--input", required=True, help="Path to input transactions CSV")
    run_parser.add_argument(
        "--rules", default="config/rules.json", help="Path to rules.json config"
    )
    run_parser.add_argument(
        "--output", default="output/flags.json", help="Path to output flags.json"
    )

    # evaluate command
    eval_parser = subparsers.add_parser("evaluate", help="Evaluate precision and recall on labeled CSV")
    eval_parser.add_argument("--input", required=True, help="Path to labeled CSV")
    eval_parser.add_argument(
        "--rules", default="config/rules.json", help="Path to rules.json config"
    )

    args = parser.parse_args()

    try:
        if args.command == "run":
            run_pipeline(args.input, args.rules, args.output)
        elif args.command == "evaluate":
            evaluate_pipeline(args.input, args.rules)
    except Exception as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
