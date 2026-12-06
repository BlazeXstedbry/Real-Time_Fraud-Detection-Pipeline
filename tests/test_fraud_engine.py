"""
Comprehensive Test Suite for Real-Time Fraud Detection Pipeline (PST_AD_171)
Covers all PRD requirements, Business Rules (BR-01 to BR-06), and edge cases.
"""

import copy
import json
import os
import random
import tempfile
import time
import pytest

from fraud_engine import (
    load_csv,
    load_rules,
    process_transactions,
    filter_and_validate_transactions,
    run_pipeline,
    evaluate_pipeline,
)


@pytest.fixture
def default_rules():
    return [
        {
            "rule_id": "VELOCITY",
            "enabled": True,
            "window_minutes": 10,
            "max_count": 5,
        },
        {
            "rule_id": "CARD_TEST",
            "enabled": True,
            "window_minutes": 5,
            "max_count": 3,
        },
        {
            "rule_id": "HIGH_AMOUNT",
            "enabled": True,
            "limit": 50000,
        },
    ]


# 1. Test VELOCITY rule: 6 txns within 10 min -> 6th flagged; 11 min apart -> not flagged
def test_velocity_rule(default_rules):
    # 6 txns within 10 min on CARD_0001
    txns = [
        {"txn_id": f"T{i}", "card_id": "CARD_0001", "timestamp": f"2026-10-01T10:0{i}:00", "amount": 500, "merchant_category": "retail"}
        for i in range(6)
    ]
    flags = process_transactions(txns, default_rules)
    assert len(flags) == 1
    assert flags[0]["txn_id"] == "T5"
    assert "VELOCITY" in flags[0]["rules_hit"]
    assert "6 txns in 10 min (limit 5)" in flags[0]["reason"]

    # 6 txns 11 minutes apart -> not flagged
    spaced_txns = [
        {"txn_id": f"TS{i}", "card_id": "CARD_0002", "timestamp": f"2026-10-01T10:{i*11:02d}:00", "amount": 500, "merchant_category": "retail"}
        for i in range(5)
    ]
    flags_spaced = process_transactions(spaced_txns, default_rules)
    assert len(flags_spaced) == 0


# 2. Test CARD_TEST rule: 3 or more txns below 100 within 5 min
def test_card_test_rule(default_rules):
    # 3 txns of ₹49 in 5 min -> 3rd flagged (FR-04)
    txns = [
        {"txn_id": "T1", "card_id": "CARD_0042", "timestamp": "2026-10-01T10:00:00", "amount": 49, "merchant_category": "digital"},
        {"txn_id": "T2", "card_id": "CARD_0042", "timestamp": "2026-10-01T10:01:30", "amount": 49, "merchant_category": "digital"},
        {"txn_id": "T3", "card_id": "CARD_0042", "timestamp": "2026-10-01T10:03:00", "amount": 49, "merchant_category": "digital"},
    ]
    flags = process_transactions(txns, default_rules)
    assert len(flags) == 1
    assert flags[0]["txn_id"] == "T3"
    assert "CARD_TEST" in flags[0]["rules_hit"]
    assert "3 txns under ₹100 in 5 min (limit 3)" in flags[0]["reason"]

    # Txns of ₹100 or more should not count toward CARD_TEST
    txns_above = [
        {"txn_id": "T4", "card_id": "CARD_0043", "timestamp": "2026-10-01T10:00:00", "amount": 100, "merchant_category": "digital"},
        {"txn_id": "T5", "card_id": "CARD_0043", "timestamp": "2026-10-01T10:01:00", "amount": 150, "merchant_category": "digital"},
        {"txn_id": "T6", "card_id": "CARD_0043", "timestamp": "2026-10-01T10:02:00", "amount": 200, "merchant_category": "digital"},
    ]
    flags_above = process_transactions(txns_above, default_rules)
    assert len(flags_above) == 0


# 3. Test HIGH_AMOUNT rule: single txn above limit
def test_high_amount_rule(default_rules):
    # ₹60,000 txn with limit ₹50,000 -> flagged (FR-05)
    txns = [
        {"txn_id": "T10", "card_id": "CARD_0099", "timestamp": "2026-10-01T12:00:00", "amount": 60000, "merchant_category": "electronics"},
        {"txn_id": "T11", "card_id": "CARD_0099", "timestamp": "2026-10-01T12:05:00", "amount": 50000, "merchant_category": "electronics"},
    ]
    flags = process_transactions(txns, default_rules)
    assert len(flags) == 1
    assert flags[0]["txn_id"] == "T10"
    assert "HIGH_AMOUNT" in flags[0]["rules_hit"]
    assert "exceeds limit" in flags[0]["reason"]


# 4. Test Determinism & Shuffled Input (BR-01, FR-02, BR-06)
def test_shuffled_input_determinism(default_rules):
    txns = [
        {"txn_id": f"T{i}", "card_id": f"CARD_{(i%3):04d}", "timestamp": f"2026-10-01T10:{(i*2)%60:02d}:00", "amount": 45 if i % 2 == 0 else 60000, "merchant_category": "digital"}
        for i in range(30)
    ]
    flags_original = process_transactions(txns, default_rules)

    # Shuffle the input order
    shuffled = copy.deepcopy(txns)
    random.seed(12345)
    random.shuffle(shuffled)
    flags_shuffled = process_transactions(shuffled, default_rules)

    assert flags_original == flags_shuffled


# 5. Test Identical-timestamp tie-breaking (BR-01, PRD Section 12)
def test_identical_timestamp_tie_breaking(default_rules):
    # Two txns with identical timestamp on same card: both counted, ordered by txn_id
    txns = [
        {"txn_id": "T_B", "card_id": "CARD_TIE", "timestamp": "2026-10-01T10:00:00", "amount": 50, "merchant_category": "digital"},
        {"txn_id": "T_A", "card_id": "CARD_TIE", "timestamp": "2026-10-01T10:00:00", "amount": 50, "merchant_category": "digital"},
        {"txn_id": "T_C", "card_id": "CARD_TIE", "timestamp": "2026-10-01T10:01:00", "amount": 50, "merchant_category": "digital"},
    ]
    flags = process_transactions(txns, default_rules)
    assert len(flags) == 1
    assert flags[0]["txn_id"] == "T_C"
    assert flags[0]["rules_hit"] == ["CARD_TEST"]


# 6. Test Multi-rule deduplication (BR-03)
def test_multi_rule_deduplication(default_rules):
    # 6th transaction within 10 min that also exceeds ₹50,000
    txns = [
        {"txn_id": f"T{i}", "card_id": "CARD_MULTI", "timestamp": f"2026-10-01T10:0{i}:00", "amount": 1000, "merchant_category": "tech"}
        for i in range(5)
    ]
    # 6th txn has amount 75,000
    txns.append(
        {"txn_id": "T5", "card_id": "CARD_MULTI", "timestamp": "2026-10-01T10:05:00", "amount": 75000, "merchant_category": "tech"}
    )
    flags = process_transactions(txns, default_rules)
    assert len(flags) == 1
    flag = flags[0]
    assert flag["txn_id"] == "T5"
    assert flag["rules_hit"] == ["VELOCITY", "HIGH_AMOUNT"]
    assert "VELOCITY" in flag["rules_hit"] and "HIGH_AMOUNT" in flag["rules_hit"]
    assert "6 txns in 10 min (limit 5)" in flag["reason"]
    assert "exceeds limit" in flag["reason"]


# 7. Test Disabled Rules (BR-05)
def test_disabled_rules():
    rules = [
        {
            "rule_id": "VELOCITY",
            "enabled": False,
            "window_minutes": 10,
            "max_count": 5,
        },
        {
            "rule_id": "HIGH_AMOUNT",
            "enabled": True,
            "limit": 50000,
        },
    ]
    # 7 txns on one card, but VELOCITY is disabled
    txns = [
        {"txn_id": f"T{i}", "card_id": "CARD_DIS", "timestamp": f"2026-10-01T10:0{i}:00", "amount": 1000, "merchant_category": "tech"}
        for i in range(7)
    ]
    flags = process_transactions(txns, rules)
    assert len(flags) == 0


# 8. Test CSV Missing Required Column (FR-01, Section 12)
def test_missing_column_error(tmp_path):
    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("txn_id,timestamp,amount,merchant_category\nT1,2026-10-01T10:00:00,100,digital\n")
    with pytest.raises(ValueError) as excinfo:
        load_csv(str(bad_csv))
    assert "Missing column: card_id" in str(excinfo.value)


# 9. Test Row Skipping for Bad Amount and Bad Timestamp (BR-04, Section 12)
def test_bad_rows_skipped(capsys):
    raw_txns = [
        {"txn_id": "T2051", "card_id": "CARD_BAD", "timestamp": "2026-10-01T10:00:00", "amount": "-50", "merchant_category": "digital"},
        {"txn_id": "T2052", "card_id": "CARD_BAD", "timestamp": "2026-10-01T10:01:00", "amount": "abc", "merchant_category": "digital"},
        {"txn_id": "T2053", "card_id": "CARD_BAD", "timestamp": "NOT_AN_ISO_DATE", "amount": "100", "merchant_category": "digital"},
        {"txn_id": "T2054", "card_id": "CARD_OK", "timestamp": "2026-10-01T10:03:00", "amount": "500", "merchant_category": "digital"},
    ]
    valid_txns, skipped = filter_and_validate_transactions(raw_txns, verbose=True)
    captured = capsys.readouterr()
    assert skipped == 3
    assert len(valid_txns) == 1
    assert "Skipped T2051: bad amount" in captured.out
    assert "Skipped T2052: bad amount" in captured.out
    assert "Skipped T2053: bad timestamp" in captured.out


# 10. Test Invalid rules.json configuration (Section 12)
def test_invalid_rules_config(tmp_path):
    # window_minutes = 0
    bad_rules = tmp_path / "rules_zero.json"
    bad_rules.write_text(json.dumps([
        {"rule_id": "VELOCITY", "enabled": True, "window_minutes": 0, "max_count": 5}
    ]))
    with pytest.raises(ValueError) as excinfo:
        load_rules(str(bad_rules))
    assert "Invalid rule VELOCITY: window_minutes must be 1–1440" in str(excinfo.value)

    # limit <= 0
    bad_limit = tmp_path / "rules_limit.json"
    bad_limit.write_text(json.dumps([
        {"rule_id": "HIGH_AMOUNT", "enabled": True, "limit": -10}
    ]))
    with pytest.raises(ValueError) as excinfo:
        load_rules(str(bad_limit))
    assert "Invalid rule HIGH_AMOUNT: limit must be > 0" in str(excinfo.value)


# 11. Test Empty CSV (Header Only)
def test_empty_header_only_csv(tmp_path, default_rules):
    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("txn_id,card_id,timestamp,amount,merchant_category\n")
    txns = load_csv(str(empty_csv))
    assert len(txns) == 0
    flags = process_transactions(txns, default_rules)
    assert flags == []


# 12. Test evaluate command recall & precision + missing is_fraud
def test_evaluate_command(tmp_path, default_rules, capsys):
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps(default_rules))

    # CSV without is_fraud
    no_label_csv = tmp_path / "no_label.csv"
    no_label_csv.write_text("txn_id,card_id,timestamp,amount,merchant_category\nT1,C1,2026-10-01T10:00:00,100,digital\n")
    prec, rec = evaluate_pipeline(str(no_label_csv), str(rules_file))
    captured = capsys.readouterr()
    assert prec is None and rec is None
    assert "No is_fraud column" in captured.out

    # CSV with labels
    labeled_csv = tmp_path / "labeled.csv"
    labeled_csv.write_text(
        "txn_id,card_id,timestamp,amount,merchant_category,is_fraud\n"
        "T1,C1,2026-10-01T10:00:00,60000,digital,1\n"
        "T2,C2,2026-10-01T10:05:00,200,digital,0\n"
    )
    prec, rec = evaluate_pipeline(str(labeled_csv), str(rules_file))
    assert prec == 1.0
    assert rec == 1.0


# 13. Test Benchmark throughput (< 10s for 10,000 rows)
def test_benchmark_10k_throughput(default_rules):
    # Create 10,000 in-memory transactions
    txns = [
        {
            "txn_id": f"T{i}",
            "card_id": f"CARD_{(i%1500):04d}",
            "timestamp": f"2026-10-01T{(i//3600)%24:02d}:{(i//60)%60:02d}:{i%60:02d}",
            "amount": 250 + (i % 500),
            "merchant_category": "digital",
        }
        for i in range(10000)
    ]
    start = time.perf_counter()
    flags = process_transactions(txns, default_rules, verbose=False)
    elapsed = time.perf_counter() - start
    print(f"10,000 rows processed in {elapsed:.4f} seconds")
    assert elapsed < 10.0
