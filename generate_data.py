"""
Real-Time Fraud Synthetic Transaction Data Generator

Generates 10,000 transaction rows with ~2% realistic fraud patterns:
- Rapid Card-Testing bursts (< ₹100 micro-transactions within 5 minutes)
- Velocity bursts (> 5 transactions within 10 minutes)
- High-amount single anomalies (> ₹50,000)
Outputs:
- data/transactions.csv (unlabeled stream)
- data/labeled.csv (with is_fraud ground truth for evaluation)
"""

import csv
from datetime import datetime, timedelta
import os
import random


CATEGORIES = ["grocery", "electronics", "travel", "food", "digital", "other"]


def generate_dataset(
    total_rows: int = 10000,
    fraud_rate: float = 0.02,
    seed: int = 42,
    output_dir: str = "data",
):
    random.seed(seed)
    os.makedirs(output_dir, exist_ok=True)

    start_time = datetime(2026, 10, 1, 0, 0, 0)
    current_time = start_time

    target_fraud_count = int(total_rows * fraud_rate)  # 200 rows
    normal_cards = [f"CARD_{i:04d}" for i in range(1, 2501)]
    fraud_cards = [f"CARD_{i:04d}" for i in range(9000, 9150)]

    # We will generate:
    # 1. High amount fraud (approx 70 rows)
    # 2. Card test sequences (approx 65 rows)
    # 3. Velocity attack sequences (approx 65 rows)
    # Total = 200 fraud rows

    high_amt_target = 70
    card_test_target = 65
    velocity_target = 65

    fraud_txns = []

    # 1. High amount fraud
    for i in range(high_amt_target):
        card = fraud_cards[i % len(fraud_cards)]
        # timestamp spread over 48 hours
        offset_sec = random.randint(60, 48 * 3600)
        t = start_time + timedelta(seconds=offset_sec)
        amount = round(random.uniform(52000.0, 99500.0), 2)
        if random.random() < 0.5:
            amount = int(amount)
        fraud_txns.append({
            "card_id": card,
            "timestamp": t,
            "amount": amount,
            "merchant_category": random.choice(["electronics", "travel", "other"]),
            "is_fraud": 1,
        })

    # 2. Card test sequences
    # A card testing attack consists of 2 precursor probe attempts, followed by 3-4 flagged card test transactions
    card_test_card_idx = 0
    generated_ct_fraud = 0
    while generated_ct_fraud < card_test_target:
        card = fraud_cards[70 + (card_test_card_idx % 40)]
        card_test_card_idx += 1
        base_time = start_time + timedelta(seconds=random.randint(120, 46 * 3600))

        # 2 precursor transactions (amounts < 100 within 2 minutes)
        for p in range(2):
            p_time = base_time + timedelta(seconds=p * 35)
            fraud_txns.append({
                "card_id": card,
                "timestamp": p_time,
                "amount": round(random.uniform(19.0, 89.0), 2),
                "merchant_category": "digital",
                "is_fraud": 0,  # precursor below limit
            })

        # Next transactions reach limit 3 and above, flagged as CARD_TEST fraud
        num_fraud = min(random.randint(2, 4), card_test_target - generated_ct_fraud)
        for f_idx in range(num_fraud):
            f_time = base_time + timedelta(seconds=(2 + f_idx) * 35)
            fraud_txns.append({
                "card_id": card,
                "timestamp": f_time,
                "amount": round(random.uniform(25.0, 95.0), 2),
                "merchant_category": "digital",
                "is_fraud": 1,
            })
            generated_ct_fraud += 1

    # 3. Velocity attack sequences
    # A velocity attack has 5 precursor transactions within 5 minutes, followed by 2-4 transactions exceeding limit 5
    vel_card_idx = 0
    generated_vel_fraud = 0
    while generated_vel_fraud < velocity_target:
        card = fraud_cards[110 + (vel_card_idx % 35)]
        vel_card_idx += 1
        base_time = start_time + timedelta(seconds=random.randint(120, 46 * 3600))

        # 5 precursor transactions within 5 minutes (amounts 500 to 10000)
        for p in range(5):
            p_time = base_time + timedelta(seconds=p * 45)
            fraud_txns.append({
                "card_id": card,
                "timestamp": p_time,
                "amount": round(random.uniform(500.0, 8500.0), 2),
                "merchant_category": random.choice(["electronics", "travel", "digital"]),
                "is_fraud": 0,  # precursor within limit 5
            })

        # Next transactions exceed limit 5 (6th, 7th...), flagged as VELOCITY fraud
        num_fraud = min(random.randint(2, 3), velocity_target - generated_vel_fraud)
        for f_idx in range(num_fraud):
            f_time = base_time + timedelta(seconds=(5 + f_idx) * 45)
            fraud_txns.append({
                "card_id": card,
                "timestamp": f_time,
                "amount": round(random.uniform(1200.0, 9500.0), 2),
                "merchant_category": random.choice(["electronics", "travel", "digital"]),
                "is_fraud": 1,
            })
            generated_vel_fraud += 1

    # Normal transactions to reach exactly 10,000 total
    normal_needed = total_rows - len(fraud_txns)
    normal_txns = []
    card_last_seen = {}

    current_time = start_time
    for _ in range(normal_needed):
        delta_sec = random.randint(10, 40)
        current_time += timedelta(seconds=delta_sec)

        card_id = random.choice(normal_cards)
        if card_id in card_last_seen:
            if (current_time - card_last_seen[card_id]).total_seconds() < 900:
                card_id = f"CARD_{random.randint(3000, 8999):04d}"
        card_last_seen[card_id] = current_time

        # Amounts between 120 and 42000
        amount = round(random.choice([
            random.uniform(150, 850),
            random.uniform(850, 4500),
            random.uniform(4500, 18500),
            random.uniform(18500, 42000),
        ]), 2)
        if random.random() < 0.6:
            amount = int(amount)

        normal_txns.append({
            "card_id": card_id,
            "timestamp": current_time,
            "amount": amount,
            "merchant_category": random.choice(CATEGORIES),
            "is_fraud": 0,
        })

    all_txns = normal_txns + fraud_txns
    all_txns.sort(key=lambda x: x["timestamp"])

    formatted_txns = []
    for i, t in enumerate(all_txns):
        tid = f"T{1001 + i}"
        formatted_txns.append({
            "txn_id": tid,
            "card_id": t["card_id"],
            "timestamp": t["timestamp"].strftime("%Y-%m-%dT%H:%M:%S"),
            "amount": t["amount"],
            "merchant_category": t["merchant_category"],
            "is_fraud": t["is_fraud"],
        })

    # Write data/labeled.csv
    labeled_path = os.path.join(output_dir, "labeled.csv")
    with open(labeled_path, "w", newline="", encoding="utf-8") as f:
        fieldnames = ["txn_id", "card_id", "timestamp", "amount", "merchant_category", "is_fraud"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(formatted_txns)

    # Write data/transactions.csv
    txns_path = os.path.join(output_dir, "transactions.csv")
    with open(txns_path, "w", newline="", encoding="utf-8") as f:
        fieldnames = ["txn_id", "card_id", "timestamp", "amount", "merchant_category"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for t in formatted_txns:
            row = {k: t[k] for k in fieldnames}
            writer.writerow(row)

    fraud_total = sum(1 for t in formatted_txns if t["is_fraud"] == 1)
    print(f"Generated {len(formatted_txns)} transactions ({output_dir}/transactions.csv, {output_dir}/labeled.csv)")
    print(f"Total labeled fraud: {fraud_total} ({fraud_total / len(formatted_txns):.2%})")


if __name__ == "__main__":
    generate_dataset()
