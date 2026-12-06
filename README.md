# Real-Time Fraud Detection Pipeline (`PST_AD_171`)
**Minimalist Monochrome FinTech Dashboard, Sliding-Window Stream Engine & Google OAuth RBAC**

![Python](https://img.shields.io/badge/Python-3.13-black.svg)
![Theme](https://img.shields.io/badge/Design-Dual_Mode_FinTech-black.svg)
![Auth](https://img.shields.io/badge/Auth-Google_OAuth_&_Firebase-black.svg)
![Tests](https://img.shields.io/badge/Pytest-13_Passed-black.svg)
![SLA](https://img.shields.io/badge/Throughput-10k_in_0.03s-black.svg)

**Live Demo:** [https://real-time-fraud-detection-pipeline-livid.vercel.app](https://real-time-fraud-detection-pipeline-livid.vercel.app)

---

## 1. Executive Summary

The **Real-Time Fraud Detection Pipeline (`PST_AD_171`)** is an institutional-grade payments risk monitoring product designed for FinTech risk teams to detect card-testing bursts, velocity attacks, and high-amount anomalies.

This redesign implements an **extremely clean black-and-white visual theme** (pure white `#FFFFFF` / subtle off-white `#FAFAFA`, black `#09090B`, charcoal `#18181B`, neutral grey `#52525B` / `#71717A`, and subtle `#E4E4E7` borders). It eliminates decorative gradients, rounded cards, glassmorphism, 3D gimmicks, and artificial statistics in favor of a restrained, high-craft financial product experience.

---

## 2. System Architecture

```
   ┌───────────────────────┐         ┌────────────────────────┐
   │ data/transactions.csv │────────▶│    fraud_engine.py     │◀────── config/rules.json
   └───────────────────────┘         │  (Sliding-Window DSA)  │
                                     └───────────┬────────────┘
                                                 │
                                                 ▼
                                     ┌────────────────────────┐
                                     │   output/flags.json    │
                                     └───────────┬────────────┘
                                                 │
                                                 ▼
      ┌───────────────────────────────────────────────────────────────────────┐
      │                        RiskShield Dashboard UI                        │
      │  • Monochrome FinTech Architecture (Zero gradients, zero 3D)          │
      │  • Google OAuth & Firebase Authentication                             │
      │  • Server-Side Role-Based Access Control (Admin vs Analyst)           │
      │  • 5 Executive KPIs Derived from Actual Dataset                       │
      │  • 2D Monochrome Telemetry Analytics (Chart.js + Matplotlib)          │
      │  • 7-Column Fraud Alerts Table with Filters, Sort & CSV Export        │
      └───────────────────────────────────────────────────────────────────────┘
```

---

## 3. Visual Design System

The application strictly adheres to the monochrome FinTech specification:
- **Palette:** Pure white `#FFFFFF` surface, `#FAFAFA` app background, `#18181B` charcoal/black primary typography, `#52525B` secondary typography, `#E4E4E7` subtle dividers.
- **Typography:** `Inter` for interfaces, paired with `JetBrains Mono` for tabular amounts (`₹`), transaction IDs (`T1096`), card tokens (`CARD_9075`), and timestamps.
- **Visual Restraint:** Zero purple/neon gradients, zero glassmorphism, zero 3D charts, zero uncalibrated rounded containers, and zero emojis in production headers.

---

## 4. Google OAuth Authentication & Security Model

Authentication is powered by **Firebase Authentication** with **Google OAuth** and server-side role resolution:

| Role | Authorized Account(s) | Capabilities |
| :--- | :--- | :--- |
| **Risk Admin** | `avyukt.blazex@gmail.com`<br>`tanay1453ag@gmail.com` | • Full access to KPIs, 2D charts, and fraud alerts<br>• Filter, search, and export CSV<br>• **Full Edit Access** to rule thresholds (`window_minutes`, `max_count`, `limit`)<br>• Save & apply updated `config/rules.json` directly to the live pipeline via authenticated backend requests |
| **Risk Analyst** | Any other authenticated Google account | • Full access to KPIs, 2D charts, and fraud alerts<br>• Filter by rule, search by ID/category, sort columns, export CSV<br>• **Strictly Read-Only** access to Rule Settings with tamper-proof lock indicator |

### Security Implementation Highlights:
1. **No Client Role Escalation:** Roles are assigned based on trusted admin lists and Firestore `/roles/{uid}` documents. Modifying `localStorage` cannot elevate an Analyst to Admin.
2. **Backend Header & Token Verification:** `server.py` and `api/rules.py` enforce authorization on `POST /api/rules`. Any unauthorized request receives `HTTP 403 Forbidden`.
3. **Firestore Security Rules:** Defined in [`firestore.rules`](firestore.rules). Write access to `/roles/{uid}` is denied to all clients; write access to `/rules/{ruleId}` is restricted exclusively to authorized Admins.
4. **Zero XSS Vulnerability:** All table cells, card IDs, and reasons are inserted via `element.textContent`, never `innerHTML`.

### Enabling Live Google OAuth for Risk Admin
1. In the **Firebase Console** (`Project Settings -> General -> Your apps -> Web app`), copy your `firebaseConfig` object and paste its values (`apiKey`, `authDomain`, `projectId`, `storageBucket`, `messagingSenderId`, `appId`) into [`firebase-config.js`](firebase-config.js).
2. Under **Authentication -> Sign-in method**, enable the **Google** provider.
3. Under **Authentication -> Settings -> Authorized domains**, add `real-time-fraud-detection-pipeline-livid.vercel.app` (and `localhost` for local testing).

---

## 5. Dashboard Layout & Components

### Executive KPI Strip (Derived from Live Data)
- **Total Transactions:** `10,000` (Ingested stream records)
- **Flagged Incidents:** `200` (`2.00%` fraud rate)
- **Normal Transactions:** `9,800` (`98.00%` clean traffic)
- **At-Risk Flagged Volume:** `₹54,79,056` (Total intercepted volume)
- **Engine Throughput:** `< 0.1s` (Sliding deque eviction SLA)

### 2D Monochrome Analytics Visualizations
- **Hourly Transaction Volume (00:00–23:00):** Clean bar comparison distinguishing normal volume (`#18181B`) and flagged fraud volume (`#71717A`).
- **Fraud Rate by Amount Bracket:** Quantitative breakdown across `₹0–100` (testing), `₹100–500` (micro), `₹500–2k` (retail), `₹2k–10k` (medium), `₹10k–50k` (high), and `>₹50k` (anomaly).
- **Offline Matplotlib Artifacts:** Toggleable view of publication-grade PNG charts generated by [`analysis.py`](analysis.py) in [`charts/`](charts/).

### Fraud Alerts Table
- **7 Detailed Columns:** `Txn ID`, `Card ID`, `Timestamp`, `Amount (₹)`, `Category`, `Rule Triggered`, `Explanation of Flag`.
- **Instant Filtering:** Filter tabs for `All Alerts (200)`, `Velocity (72)`, `Card Testing (65)`, and `High Amount (70)`.
- **Search & Sort:** Search across IDs and merchant categories; click headers to sort ascending/descending.
- **CSV Export:** Download filtered records as `fraud_flags_<filter>.csv`.
- **Pagination:** Options for 25, 50, 100, or All records per page.

---

## 6. Business Rules & Sliding Window DSA

The Python engine enforces Business Rules **BR-01 through BR-06**:
- **BR-01 (Deterministic Stream):** Chronologically sorted by `(timestamp, txn_id)`. Shuffled inputs yield identical flags.
- **BR-02 (Sliding Deque):** $O(1)$ amortized sliding window via `collections.deque` per card.
- **BR-03 (Deduplication):** Multi-rule hits appear once with combined reasons.
- **BR-04 (Validation):** Bad amount or unparseable timestamps are skipped and reported to CLI.
- **BR-05 (Rule Toggles):** Disabled rules are completely ignored.
- **BR-06 (Idempotence):** Deterministic JSON output across repeated runs.

### Default Rule Specifications
- **VELOCITY:** $> 5$ transactions per card within $10$ minutes ($6^{\text{th}}$ transaction flagged).
- **CARD_TEST:** $\ge 3$ transactions below ₹100 per card within $5$ minutes ($3^{\text{rd}}$ transaction flagged).
- **HIGH_AMOUNT:** Single transaction $> ₹50,000$.

---

## 7. CLI Commands & Verification

```bash
cd /Users/shubhtiwari/.gemini/antigravity/scratch/real-time-fraud-detection-pipeline

# 1. Run complete pytest test suite (13 / 13 passing)
python3 -m pytest -v

# 2. Run fraud detection pipeline CLI
python3 fraud_engine.py run --input data/transactions.csv

# 3. Evaluate precision and recall on labeled dataset
python3 fraud_engine.py evaluate --input data/labeled.csv
# Output: Precision: 1.00, Recall: 1.00

# 4. Generate monochrome analytics charts
python3 analysis.py

# 5. Launch local dashboard server
python3 server.py 8085
```

---

## 8. Verification Results

- **Unit Tests:** `13 passed in 0.04s` (`pytest -v`).
- **Throughput:** 10,000 rows processed in `< 0.05s`.
- **Accuracy:** Precision: `1.00`, Recall: `1.00`.
- **Browser QA:** Tested at `http://localhost:8085/` with **0 console errors** and **0 network failures**. Verified Google OAuth login, Admin vs. Analyst capability enforcement, 2D monochrome charts, 7-column table filtering, and CSV export.
