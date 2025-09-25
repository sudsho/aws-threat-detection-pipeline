"""Streamlit dashboard. Run with:

    streamlit run analyst_dashboard/app.py

Reads the threat-findings DynamoDB table directly. AWS creds come from the
usual chain (env, ~/.aws/credentials, IAM role on EC2/EKS).
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta
from typing import Any, Dict, List

import boto3
import pandas as pd
import streamlit as st

from analyst_dashboard.queries import scan_recent_findings, get_finding_detail


st.set_page_config(page_title="Threat findings", layout="wide")


def main() -> None:
    st.title("Threat detection pipeline")
    st.caption("All GuardDuty findings the pipeline has handled, plus what it did about them.")

    table_name = os.environ.get("DYNAMODB_TABLE") or st.sidebar.text_input(
        "DynamoDB table", value="threat-detection-findings"
    )
    region = os.environ.get("AWS_REGION") or st.sidebar.selectbox(
        "Region", ["us-east-1", "us-west-2", "eu-west-1"], index=0
    )
    days = st.sidebar.slider("Look-back days", 1, 30, 7)
    severity_min = st.sidebar.slider("Min severity", 0.0, 10.0, 4.0, step=0.5)

    if not table_name:
        st.warning("set DYNAMODB_TABLE in the sidebar to start")
        return

    ddb = boto3.resource("dynamodb", region_name=region)
    items = scan_recent_findings(ddb.Table(table_name), days=days, min_severity=severity_min)

    if not items:
        st.info("No findings in the selected window.")
        return

    df = pd.DataFrame(items)
    df["severity"] = df["severity"].astype(float)
    df = df.sort_values("ts", ascending=False)

    cols = st.columns(4)
    cols[0].metric("Total", len(df))
    cols[1].metric("High severity", int((df["severity"] >= 7).sum()))
    cols[2].metric(
        "Auto-remediated",
        int(df.get("auto_remediate", pd.Series([False] * len(df))).fillna(False).astype(bool).sum()),
    )
    cols[3].metric(
        "Awaiting human",
        int((df.get("stage", pd.Series([""] * len(df))) == "received").sum()),
    )

    st.subheader("Findings by type")
    by_type = df.groupby("finding_type").size().reset_index(name="count").sort_values("count", ascending=False)
    st.bar_chart(by_type.set_index("finding_type"))

    st.subheader("Recent findings")
    show_cols = [c for c in ["ts", "finding_type", "severity", "region", "account_id", "stage"] if c in df.columns]
    st.dataframe(df[show_cols], use_container_width=True)

    selected = st.selectbox(
        "Inspect a finding",
        options=[""] + df["finding_id"].tolist(),
    )
    if selected:
        item = get_finding_detail(ddb.Table(table_name), selected)
        st.json(item)


if __name__ == "__main__":
    main()
