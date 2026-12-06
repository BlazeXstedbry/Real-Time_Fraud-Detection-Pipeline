"""
Real-Time Fraud Detection Pipeline (PST_AD_171)
Exploratory Data Analysis & Telemetry Visualizations

Generates publication-grade, monochrome financial analytics charts using
pandas and matplotlib. Adheres to minimal, high-contrast, institutional FinTech
aesthetics (pure white backgrounds, black/charcoal/grey tones, subtle grids).
"""

import os
import sys

# Ensure clean cache directory for matplotlib on macOS
os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import numpy as np
import pandas as pd


def set_monochrome_fintech_style():
    """Configure clean, restrained monochrome FinTech style."""
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["Inter", "Helvetica Neue", "Arial", "sans-serif"],
        "figure.facecolor": "#FFFFFF",
        "axes.facecolor": "#FFFFFF",
        "axes.edgecolor": "#D1D5DB",
        "axes.linewidth": 0.8,
        "grid.color": "#E5E7EB",
        "grid.linestyle": "-",
        "grid.linewidth": 0.6,
        "grid.alpha": 0.8,
        "text.color": "#111827",
        "axes.labelcolor": "#374151",
        "axes.labelsize": 10,
        "axes.labelweight": "medium",
        "xtick.color": "#4B5563",
        "ytick.color": "#4B5563",
        "xtick.labelsize": 9,
        "ytick.labelsize": 9,
    })


def run_analysis(data_path: str = "data/labeled.csv", output_dir: str = "charts"):
    """Generate professional monochrome analytics charts from actual labeled dataset."""
    if not os.path.exists(data_path):
        print(f"Error: {data_path} not found. Run generate_data.py first.")
        sys.exit(1)

    os.makedirs(output_dir, exist_ok=True)
    set_monochrome_fintech_style()

    df = pd.read_csv(data_path)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour"] = df["timestamp"].dt.hour
    df["amount"] = pd.to_numeric(df["amount"], errors="coerce").fillna(0)
    df["is_fraud"] = pd.to_numeric(df["is_fraud"], errors="coerce").fillna(0).astype(int)

    # -------------------------------------------------------------
    # Graph 1: Hourly Transaction Volume (Normal vs. Fraudulent)
    # -------------------------------------------------------------
    hourly = df.groupby(["hour", "is_fraud"]).size().unstack(fill_value=0)
    if 0 not in hourly.columns:
        hourly[0] = 0
    if 1 not in hourly.columns:
        hourly[1] = 0

    hours = np.arange(24)
    normal_counts = [hourly.loc[h, 0] if h in hourly.index else 0 for h in hours]
    fraud_counts = [hourly.loc[h, 1] if h in hourly.index else 0 for h in hours]

    fig, (ax_top, ax_bot) = plt.subplots(2, 1, figsize=(10, 6.2), dpi=300, sharex=True, gridspec_kw={"height_ratios": [2, 1.2]})
    fig.patch.set_facecolor("#FFFFFF")

    # Top: Normal Volume
    ax_top.bar(hours, normal_counts, width=0.65, color="#111827", edgecolor="#111827", alpha=0.9, label="Normal Volume")
    ax_top.set_ylabel("Normal Txns", fontsize=10, fontweight="bold", color="#111827")
    ax_top.yaxis.set_major_formatter(ticker.StrMethodFormatter("{x:,.0f}"))
    ax_top.grid(True, axis="y")
    ax_top.spines["top"].set_visible(False)
    ax_top.spines["right"].set_visible(False)
    ax_top.set_title("Hourly Transaction Volume Telemetry (24-Hour Stream)", fontsize=12, fontweight="bold", color="#111827", loc="left", pad=12)
    ax_top.legend(loc="upper right", frameon=False, fontsize=9)

    # Bottom: Fraud Volume
    ax_bot.bar(hours, fraud_counts, width=0.65, color="#4B5563", edgecolor="#111827", hatch="//", alpha=0.9, label="Fraudulent Txns")
    ax_bot.set_ylabel("Fraud Txns", fontsize=10, fontweight="bold", color="#374151")
    ax_bot.set_xlabel("Hour of Day (UTC 00:00 – 23:00)", fontsize=10, fontweight="bold", color="#111827", labelpad=8)
    ax_bot.set_xticks(hours)
    ax_bot.set_xticklabels([f"{h:02d}:00" for h in hours], rotation=45, ha="right", fontsize=8)
    ax_bot.yaxis.set_major_locator(ticker.MaxNLocator(integer=True))
    ax_bot.grid(True, axis="y")
    ax_bot.spines["top"].set_visible(False)
    ax_bot.spines["right"].set_visible(False)
    ax_bot.legend(loc="upper right", frameon=False, fontsize=9)

    plt.tight_layout()
    chart1_path = os.path.join(output_dir, "hourly_transaction_volume.png")
    plt.savefig(chart1_path, facecolor="#FFFFFF", edgecolor="none", dpi=300)
    plt.close()
    print(f"Generated: {chart1_path}")

    # -------------------------------------------------------------
    # Graph 2: Fraud Rate by Transaction Amount Bracket
    # -------------------------------------------------------------
    bins = [0, 100, 500, 2000, 10000, 50000, float("inf")]
    labels = ["₹0–₹100\n(Testing)", "₹100–₹500\n(Micro)", "₹500–₹2k\n(Retail)", "₹2k–₹10k\n(Medium)", "₹10k–₹50k\n(High)", "> ₹50k\n(Anomaly)"]
    df["bracket"] = pd.cut(df["amount"], bins=bins, labels=labels, right=False)

    stats = df.groupby("bracket", observed=False).agg(
        total=("txn_id", "count"),
        fraud=("is_fraud", "sum")
    ).reset_index()
    stats["fraud_rate"] = (stats["fraud"] / stats["total"].replace(0, np.nan) * 100).fillna(0)

    fig, ax = plt.subplots(figsize=(9, 5), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")

    x = np.arange(len(stats))
    width = 0.55

    # Subtle charcoal bars
    bars = ax.bar(x, stats["fraud_rate"], width=width, color="#18181B", edgecolor="#09090B", linewidth=1.0)
    ax.set_title("Empirical Fraud Rate Across Transaction Amount Ranges", fontsize=12, fontweight="bold", color="#111827", loc="left", pad=14)
    ax.set_xlabel("Transaction Amount Bracket", fontsize=10, fontweight="bold", labelpad=10)
    ax.set_ylabel("Fraud Rate (%)", fontsize=10, fontweight="bold", labelpad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(stats["bracket"], fontsize=9)
    ax.yaxis.set_major_formatter(ticker.PercentFormatter(decimals=1))
    ax.grid(True, axis="y")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    # Annotate bar values cleanly
    for bar, pct, count, total in zip(bars, stats["fraud_rate"], stats["fraud"], stats["total"]):
        height = bar.get_height()
        label_text = f"{pct:.1f}%\n({int(count)}/{int(total):,})"
        ax.annotate(
            label_text,
            xy=(bar.get_x() + bar.get_width() / 2, height),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color="#111827"
        )

    # Set y-limit with headroom for labels
    max_h = max(stats["fraud_rate"]) if len(stats["fraud_rate"]) > 0 else 10
    ax.set_ylim(0, max_h * 1.25)

    plt.tight_layout()
    chart2_path = os.path.join(output_dir, "fraud_rate_by_amount.png")
    plt.savefig(chart2_path, facecolor="#FFFFFF", edgecolor="none", dpi=300)
    plt.close()
    print(f"Generated: {chart2_path}")

    # -------------------------------------------------------------
    # Graph 3: Fraud Incidents by Merchant Category
    # -------------------------------------------------------------
    cat_stats = df.groupby(["merchant_category", "is_fraud"]).size().unstack(fill_value=0)
    if 1 in cat_stats.columns:
        cat_fraud = cat_stats[1].sort_values(ascending=True)

        fig, ax = plt.subplots(figsize=(8.5, 4.5), dpi=300)
        fig.patch.set_facecolor("#FFFFFF")
        ax.set_facecolor("#FFFFFF")

        y_pos = np.arange(len(cat_fraud))
        bars = ax.barh(y_pos, cat_fraud.values, height=0.55, color="#374151", edgecolor="#111827", linewidth=0.8)
        ax.set_yticks(y_pos)
        ax.set_yticklabels([c.capitalize() for c in cat_fraud.index], fontsize=9.5, fontweight="bold")
        ax.set_xlabel("Flagged Fraud Transactions", fontsize=10, fontweight="bold", labelpad=8)
        ax.set_title("Fraud Volume Breakdown by Merchant Category", fontsize=12, fontweight="bold", color="#111827", loc="left", pad=12)
        ax.grid(True, axis="x")
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

        for bar, val in zip(bars, cat_fraud.values):
            ax.annotate(
                f"{int(val)} flags",
                xy=(val, bar.get_y() + bar.get_height() / 2),
                xytext=(6, 0),
                textcoords="offset points",
                ha="left",
                va="center",
                fontsize=9,
                fontweight="bold",
                color="#111827"
            )

        max_v = max(cat_fraud.values) if len(cat_fraud.values) > 0 else 10
        ax.set_xlim(0, max_v * 1.2)

        plt.tight_layout()
        chart3_path = os.path.join(output_dir, "fraud_by_category.png")
        plt.savefig(chart3_path, facecolor="#FFFFFF", edgecolor="none", dpi=300)
        plt.close()
        print(f"Generated: {chart3_path}")


if __name__ == "__main__":
    run_analysis()
