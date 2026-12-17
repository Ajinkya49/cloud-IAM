"""Interactive Streamlit dashboard for Cloud & IAM Security Assessment."""

from __future__ import annotations

import html
import json

import altair as alt
import pandas as pd
import streamlit as st

from checks import SEVERITY_ORDER, SEVERITY_PENALTY
from scanner import (
    READ_ONLY_IAM_POLICY,
    ScanResult,
    compute_scan_diff,
    findings_to_csv,
    generate_markdown_report,
    list_scan_history,
    result_to_json,
    save_scan_to_history,
    scan_aws,
    scan_custom_json,
    scan_lab,
)

SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
}

AWS_REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-central-1",
    "ap-south-1",
    "ap-southeast-1",
]

st.set_page_config(
    page_title="Cloud & IAM Assessment",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0b1420;
        color: #e2e8f0;
    }
    section[data-testid="stSidebar"] {
        background-color: #0f1b2b;
        border-right: 1px solid #1e334a;
    }
    .hero-card {
        background: linear-gradient(135deg, #102033 0%, #0e1a29 100%);
        border: 1px solid #2dd4bf55;
        border-top: 5px solid #4ec9b0;
        border-radius: 14px;
        padding: 1.25rem 1.5rem;
        margin-bottom: 1rem;
    }
    .hero-top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.75rem;
    }
    .hero-title {
        font-size: 1.65rem;
        font-weight: 700;
        color: #f8fafc;
        margin: 0;
    }
    .hero-sub {
        color: #94a3b8;
        font-size: 0.92rem;
        margin-top: 0.3rem;
    }
    .hero-badge {
        background-color: #4ec9b0;
        color: #07201c;
        font-weight: 700;
        font-size: 0.78rem;
        padding: 0.3rem 0.75rem;
        border-radius: 999px;
        letter-spacing: 0.04em;
        text-transform: uppercase;
    }
    .kpi-card {
        background-color: #112031;
        border: 1px solid #1f364d;
        border-radius: 12px;
        padding: 0.95rem 1.1rem;
        height: 100%;
    }
    .kpi-label {
        color: #8ba3bc;
        font-size: 0.76rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        margin-bottom: 0.35rem;
    }
    .kpi-value {
        font-size: 1.7rem;
        font-weight: 700;
        color: #f1f5f9;
        line-height: 1.15;
    }
    .kpi-foot {
        color: #64748b;
        font-size: 0.78rem;
        margin-top: 0.25rem;
    }
    .sev-pill {
        display: inline-block;
        padding: 0.14rem 0.55rem;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        color: #0b1420;
        margin-right: 0.45rem;
    }
    .meta-line {
        color: #94a3b8;
        font-size: 0.85rem;
        margin: 0.2rem 0 0.65rem 0;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def _grade_color(grade: str) -> str:
    return {
        "A": "#22c55e",
        "B": "#4ec9b0",
        "C": "#eab308",
        "D": "#f97316",
        "F": "#ef4444",
    }.get(grade, "#e2e8f0")


def _load_initial_lab() -> ScanResult:
    if "scan_result" not in st.session_state:
        st.session_state["scan_result"] = scan_lab()
    return st.session_state["scan_result"]


def _render_kpi(label: str, value: str, foot: str, accent: str = "#f1f5f9") -> None:
    st.markdown(
        f"""
        <div class="kpi-card">
            <div class="kpi-label">{html.escape(label)}</div>
            <div class="kpi-value" style="color: {html.escape(accent)};">{html.escape(value)}</div>
            <div class="kpi-foot">{html.escape(foot)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _build_severity_chart(df: pd.DataFrame) -> alt.Chart:
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    counts = (
        df["severity"].value_counts().reindex(order, fill_value=0).reset_index()
    )
    counts.columns = ["Severity", "Count"]
    return (
        alt.Chart(counts)
        .mark_bar(cornerRadiusTopRight=6, cornerRadiusBottomRight=6)
        .encode(
            x=alt.X("Count:Q", title="Findings", axis=alt.Axis(tickMinStep=1)),
            y=alt.Y("Severity:N", sort=order, title=None),
            color=alt.Color(
                "Severity:N",
                scale=alt.Scale(domain=order, range=[SEVERITY_COLORS[s] for s in order]),
                legend=None,
            ),
            tooltip=["Severity", "Count"],
        )
        .properties(height=230, background="transparent")
        .configure_axis(labelColor="#cbd5e1", titleColor="#94a3b8", gridColor="#1e334a")
        .configure_view(strokeOpacity=0)
    )


def _build_service_chart(df: pd.DataFrame) -> alt.Chart:
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    grouped = df.groupby(["service", "severity"]).size().reset_index(name="Count")
    return (
        alt.Chart(grouped)
        .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
        .encode(
            x=alt.X("service:N", title="Cloud Service", axis=alt.Axis(labelAngle=0)),
            y=alt.Y("Count:Q", title="Findings", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color(
                "severity:N",
                scale=alt.Scale(domain=order, range=[SEVERITY_COLORS[s] for s in order]),
                title="Severity",
            ),
            order=alt.Order("severity:N", sort="ascending"),
            tooltip=["service", "severity", "Count"],
        )
        .properties(height=230, background="transparent")
        .configure_axis(labelColor="#cbd5e1", titleColor="#94a3b8", gridColor="#1e334a")
        .configure_legend(labelColor="#cbd5e1", titleColor="#94a3b8")
        .configure_view(strokeOpacity=0)
    )


def main() -> None:
    result = _load_initial_lab()

    # Sidebar — Source selection & filters
    with st.sidebar:
        st.markdown("### Assessment Target")
        source_mode = st.radio(
            "Choose environment",
            options=[
                "Vulnerable Cloud Lab",
                "Upload JSON Snapshot",
                "Live AWS (Read-Only)",
            ],
            index=0,
        )

        if source_mode == "Vulnerable Cloud Lab":
            st.caption("Uses the built-in simulated AWS account (`lab_environment.json`) with zero credentials.")
            if st.button("Load / Reset Lab Scan", width="stretch"):
                st.session_state["scan_result"] = scan_lab()
                result = st.session_state["scan_result"]

        elif source_mode == "Upload JSON Snapshot":
            st.caption("Upload any JSON snapshot matching the `lab_environment.json` schema.")
            uploaded = st.file_uploader("Snapshot JSON file", type=["json"])
            if uploaded is not None and st.button("Scan Uploaded Snapshot", width="stretch"):
                try:
                    data = json.loads(uploaded.getvalue().decode("utf-8"))
                    st.session_state["scan_result"] = scan_custom_json(
                        data, source=f"Uploaded JSON ({uploaded.name})"
                    )
                    result = st.session_state["scan_result"]
                    st.success("Snapshot scanned successfully.")
                except Exception as exc:
                    st.error(f"Failed to scan JSON: {exc}")

        else:
            st.caption("Runs read-only `boto3` checks against your AWS account.")
            aws_profile = st.text_input("AWS Profile (optional)", placeholder="default / env vars")
            aws_region = st.selectbox("Primary Region (CloudTrail / SGs)", options=AWS_REGIONS, index=0)
            include_ec2 = st.checkbox("Include EC2 Security Groups", value=True)
            all_regions = st.checkbox("Scan SGs in all enabled regions", value=False, disabled=not include_ec2)
            st.caption("Dashboard is bound to `127.0.0.1` (localhost only) via `.streamlit/config.toml`.")
            if st.button("Run Live AWS Scan", type="primary", width="stretch"):
                with st.spinner("Collecting read-only IAM, S3, CloudTrail, and EC2 metadata..."):
                    try:
                        st.session_state["scan_result"] = scan_aws(
                            profile_name=aws_profile or None,
                            region_name=aws_region,
                            include_ec2=include_ec2,
                            all_regions=all_regions if include_ec2 else False,
                        )
                        result = st.session_state["scan_result"]
                        st.success("Live AWS scan complete.")
                    except Exception as exc:
                        st.error(str(exc))

            with st.expander("Required Read-Only IAM Policy"):
                st.code(json.dumps(READ_ONLY_IAM_POLICY, indent=2), language="json")

        st.divider()
        st.markdown("### Filter Findings")
        all_services = sorted({f.service for f in result.findings}) or ["IAM", "S3", "EC2"]
        selected_severities = st.multiselect(
            "Severity",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        )
        selected_services = st.multiselect(
            "Service",
            options=all_services,
            default=all_services,
        )
        search_query = st.text_input("Search", placeholder="Role, bucket, rule, port...")

    # Header card
    meta = result.metadata
    summ = result.summary
    counts = meta.resource_counts
    total_resources = sum(counts.values())

    st.markdown(
        f"""
        <div class="hero-card">
            <div class="hero-top">
                <div>
                    <p class="hero-title">Cloud &amp; IAM Assessment</p>
                    <p class="hero-sub">
                        Account: <strong>{html.escape(meta.account_alias)}</strong>
                        ({html.escape(meta.account_id)}) &nbsp;•&nbsp;
                        Region: <strong>{html.escape(meta.region)}</strong> &nbsp;•&nbsp;
                        Scanned: {html.escape(meta.scanned_at)}
                    </p>
                </div>
                <span class="hero-badge">{html.escape(meta.source)}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if meta.warnings:
        with st.expander(f"Scan warnings ({len(meta.warnings)}) — some AWS checks were skipped", expanded=False):
            for warning in meta.warnings:
                st.warning(warning)

    # KPI Row
    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        _render_kpi(
            "Security Score",
            f"{summ['security_score']}/100",
            f"Grade {summ['grade']} • {summ.get('weighted_risk_points', 0)} risk pts",
            accent=_grade_color(summ["grade"]),
        )
    with col2:
        _render_kpi(
            "Check Pass Rate",
            f"{summ['pass_rate']}%",
            f"{summ['total_passed']} of {summ['total_evaluated']} controls passed",
            accent="#4ec9b0",
        )
    with col3:
        _render_kpi(
            "Critical Findings",
            str(summ["by_severity"]["CRITICAL"]),
            "Immediate remediation priority",
            accent=SEVERITY_COLORS["CRITICAL"],
        )
    with col4:
        _render_kpi(
            "High Findings",
            str(summ["by_severity"]["HIGH"]),
            "High blast-radius exposure",
            accent=SEVERITY_COLORS["HIGH"],
        )
    with col5:
        _render_kpi(
            "Resources Scanned",
            str(total_resources),
            f"{counts.get('iam_groups', 0)} groups · {counts.get('iam_roles', 0)} roles · "
            f"{counts.get('iam_users', 0)} users · {counts.get('s3_buckets', 0)} S3 · "
            f"{counts.get('security_groups', 0)} SGs · {counts.get('cloudtrail_trails', 0)} trails",
        )

    st.caption(f"Score formula: `{summ['penalty_formula']}`")

    # Apply filters
    query = search_query.strip().lower()
    filtered_findings = [
        f
        for f in result.findings
        if f.severity in selected_severities
        and f.service in selected_services
        and (
            not query
            or query in f.title.lower()
            or query in f.resource_name.lower()
            or query in f.rule_id.lower()
            or query in f.description.lower()
            or query in f.category.lower()
        )
    ]

    filtered_df = pd.DataFrame([f.to_dict() for f in filtered_findings])

    tab_overview, tab_findings, tab_passed, tab_inventory, tab_history, tab_export = st.tabs(
        [
            "Overview",
            f"Findings & Remediation ({len(filtered_findings)})",
            f"Passed Controls ({len(result.passed_checks)})",
            "Environment Inventory",
            "History & Drift",
            "Export Report",
        ]
    )

    with tab_overview:
        if filtered_df.empty:
            st.info("No findings match the current filter selection.")
        else:
            c_left, c_right = st.columns(2)
            with c_left:
                st.markdown("#### Findings by Severity")
                st.altair_chart(_build_severity_chart(filtered_df), width="stretch")
            with c_right:
                st.markdown("#### Findings by Cloud Service")
                st.altair_chart(_build_service_chart(filtered_df), width="stretch")

            st.markdown("#### Top Risky Resources")
            risk_rows = []
            for resource_name, grp in filtered_df.groupby("resource_name"):
                risk_score = int(
                    sum(SEVERITY_PENALTY.get(sev, 0) for sev in grp["severity"])
                )
                top_sev = min(
                    grp["severity"].tolist(),
                    key=lambda s: SEVERITY_ORDER.get(s, 99),
                )
                risk_rows.append(
                    {
                        "Resource": resource_name,
                        "Type": grp["resource_type"].iloc[0],
                        "Service": grp["service"].iloc[0],
                        "Highest Severity": top_sev,
                        "Findings": int(len(grp)),
                        "Risk Score": risk_score,
                    }
                )
            risk_df = pd.DataFrame(risk_rows).sort_values(
                by=["Risk Score", "Findings"], ascending=False
            )
            st.dataframe(risk_df, hide_index=True, width="stretch")

    with tab_findings:
        if not filtered_findings:
            st.success("No findings match your active filters.")
        else:
            st.markdown("#### Summary Table")
            table_df = filtered_df[
                [
                    "finding_id",
                    "severity",
                    "service",
                    "resource_type",
                    "resource_name",
                    "title",
                    "region",
                ]
            ].rename(
                columns={
                    "finding_id": "ID",
                    "severity": "Severity",
                    "service": "Service",
                    "resource_type": "Resource Type",
                    "resource_name": "Resource",
                    "title": "Finding",
                    "region": "Region",
                }
            )
            st.dataframe(table_df, hide_index=True, width="stretch")

            st.markdown("#### Detailed Findings & Remediation Playbooks")
            for finding in filtered_findings:
                label = f"[{finding.severity}] {finding.finding_id} — {finding.title} ({finding.resource_name})"
                with st.expander(label, expanded=(finding.severity == "CRITICAL" and finding.finding_id.endswith("001"))):
                    color = SEVERITY_COLORS.get(finding.severity, "#cbd5e1")
                    st.markdown(
                        f'<span class="sev-pill" style="background-color:{color};">{html.escape(finding.severity)}</span>'
                        f'<strong>{html.escape(finding.rule_id)}</strong> &nbsp;•&nbsp; '
                        f'{html.escape(finding.category)}',
                        unsafe_allow_html=True,
                    )
                    st.markdown(
                        f'<div class="meta-line">Resource: <code>{html.escape(finding.resource_arn)}</code> '
                        f'&nbsp;|&nbsp; Region: <code>{html.escape(finding.region)}</code></div>',
                        unsafe_allow_html=True,
                    )
                    st.write(finding.description)

                    st.markdown("**Offending Evidence**")
                    st.code(finding.evidence, language="json")

                    st.markdown("**Remediation Steps**")
                    st.info(finding.remediation_summary)

                    remedy_tabs = ["AWS CLI"]
                    if finding.remediation_policy:
                        remedy_tabs.append("Least-Privilege JSON")
                    if finding.remediation_terraform:
                        remedy_tabs.append("Terraform (HCL)")

                    created_tabs = st.tabs(remedy_tabs)
                    tab_idx = 0
                    with created_tabs[tab_idx]:
                        st.code(finding.remediation_cli, language="bash")
                    tab_idx += 1
                    if finding.remediation_policy:
                        with created_tabs[tab_idx]:
                            st.code(finding.remediation_policy, language="json")
                        tab_idx += 1
                    if finding.remediation_terraform:
                        with created_tabs[tab_idx]:
                            st.code(finding.remediation_terraform, language="hcl")

    with tab_passed:
        if not result.passed_checks:
            st.info("No passed baseline controls recorded for this scan.")
        else:
            st.caption(
                "These resources passed individual security checks, confirming the scanner "
                "distinguishes compliant configurations from misconfigured ones."
            )
            passed_df = pd.DataFrame([p.to_dict() for p in result.passed_checks])[
                ["service", "rule_id", "resource_type", "resource_name", "detail"]
            ].rename(
                columns={
                    "service": "Service",
                    "rule_id": "Rule",
                    "resource_type": "Type",
                    "resource_name": "Resource",
                    "detail": "Verification Detail",
                }
            )
            st.dataframe(passed_df, hide_index=True, width="stretch")

    with tab_inventory:
        env = result.environment
        groups = env.get("iam_groups", [])
        roles = env.get("iam_roles", [])
        users = env.get("iam_users", [])
        buckets = env.get("s3_buckets", [])
        sgs = env.get("security_groups", [])
        trails = env.get("cloudtrail_trails", [])

        st.markdown(f"#### IAM Groups ({len(groups)})")
        if groups:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Group Name": g["group_name"],
                            "Attached Policies": len(g.get("attached_policies", [])),
                            "Inline Policies": len(g.get("inline_policies", [])),
                            "ARN": g.get("arn", ""),
                        }
                        for g in groups
                    ]
                ),
                hide_index=True,
                width="stretch",
            )

        st.markdown(f"#### IAM Roles ({len(roles)})")
        if roles:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Role Name": r["role_name"],
                            "Attached Policies": len(r.get("attached_policies", [])),
                            "Inline Policies": len(r.get("inline_policies", [])),
                            "Boundary": "Yes" if r.get("permissions_boundary_arn") else "—",
                            "Last Used (days)": r.get("last_used_days") if r.get("last_used_days") is not None else "—",
                            "ARN": r.get("arn", ""),
                        }
                        for r in roles
                    ]
                ),
                hide_index=True,
                width="stretch",
            )

        st.markdown(f"#### IAM Users ({len(users)})")
        if users:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "User Name": u["user_name"],
                            "Console Access": u.get("has_console_access", False),
                            "MFA Enabled": u.get("mfa_enabled", False),
                            "Groups": ", ".join(u.get("groups", [])) or "—",
                            "Active Keys": sum(
                                1
                                for k in u.get("access_keys", [])
                                if str(k.get("status", "")).lower() == "active"
                            ),
                            "Direct Policies": len(u.get("attached_policies", []))
                            + len(u.get("inline_policies", [])),
                        }
                        for u in users
                    ]
                ),
                hide_index=True,
                width="stretch",
            )

        st.markdown(f"#### S3 Buckets ({len(buckets)})")
        if buckets:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Bucket Name": b["name"],
                            "Region": b.get("region", ""),
                            "PAB Complete": isinstance(b.get("public_access_block"), dict)
                            and all(
                                b["public_access_block"].get(k, False)
                                for k in (
                                    "BlockPublicAcls",
                                    "IgnorePublicAcls",
                                    "BlockPublicPolicy",
                                    "RestrictPublicBuckets",
                                )
                            ),
                            "Encrypted": b.get("encryption_enabled", False),
                            "Versioning": b.get("versioning_enabled", False),
                            "Logging": b.get("logging_enabled", False),
                        }
                        for b in buckets
                    ]
                ),
                hide_index=True,
                width="stretch",
            )

        st.markdown(f"#### EC2 Security Groups ({len(sgs)})")
        if sgs:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Group ID": s["group_id"],
                            "Name": s.get("group_name", ""),
                            "Region": s.get("region", ""),
                            "Attached ENIs": s.get("attached_eni_count") if s.get("attached_eni_count") is not None else "—",
                            "Public IP": s.get("public_ip_attached") if s.get("public_ip_attached") is not None else "—",
                            "Ingress Rules": len(s.get("ingress_rules", [])),
                        }
                        for s in sgs
                    ]
                ),
                hide_index=True,
                width="stretch",
            )

        st.markdown(f"#### CloudTrail Trails ({len(trails)})")
        if trails:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Trail Name": t.get("name", ""),
                            "Home Region": t.get("home_region", ""),
                            "Multi-Region": t.get("is_multi_region", False),
                            "Logging": t.get("is_logging", False),
                            "Log Validation": t.get("log_file_validation_enabled", False),
                        }
                        for t in trails
                    ]
                ),
                hide_index=True,
                width="stretch",
            )

        with st.expander("Raw Environment Snapshot (JSON)"):
            st.code(json.dumps(env, indent=2), language="json")

    with tab_history:
        st.markdown("#### SQLite Scan History & Drift Tracking")
        st.caption(
            "Save scans locally (`scan_history.db`) to track posture score trends and compare "
            "new vs. resolved findings across assessments."
        )
        if st.button("Save Current Scan to History", type="primary"):
            scan_id = save_scan_to_history(result)
            st.success(f"Saved scan #{scan_id} ({meta.account_alias} — score {summ['security_score']}/100).")

        history_rows = list_scan_history(account_id=meta.account_id, limit=30)
        if not history_rows:
            st.info("No saved scans for this account yet. Click **Save Current Scan to History** above.")
        else:
            hist_df = pd.DataFrame(history_rows)[
                ["id", "scanned_at", "source", "security_score", "grade", "weighted_risk_points", "total_findings", "critical", "high", "medium", "low"]
            ].rename(
                columns={
                    "id": "Scan #",
                    "scanned_at": "Scanned At",
                    "source": "Source",
                    "security_score": "Score",
                    "grade": "Grade",
                    "weighted_risk_points": "Risk Pts",
                    "total_findings": "Findings",
                    "critical": "Crit",
                    "high": "High",
                    "medium": "Med",
                    "low": "Low",
                }
            )
            st.dataframe(hist_df, hide_index=True, width="stretch")

            if len(history_rows) >= 2:
                chart_df = pd.DataFrame(list(reversed(history_rows)))
                chart_df["ScanLabel"] = chart_df["id"].apply(lambda x: f"#{x}")
                trend = (
                    alt.Chart(chart_df)
                    .mark_line(point=True, color="#4ec9b0")
                    .encode(
                        x=alt.X("ScanLabel:N", title="Scan", sort=None),
                        y=alt.Y("security_score:Q", title="Security Score", scale=alt.Scale(domain=[0, 100])),
                        tooltip=["id", "scanned_at", "security_score", "total_findings"],
                    )
                    .properties(height=210, background="transparent")
                    .configure_axis(labelColor="#cbd5e1", titleColor="#94a3b8", gridColor="#1e334a")
                    .configure_view(strokeOpacity=0)
                )
                st.altair_chart(trend, width="stretch")

            st.markdown("#### Compare Current Scan vs. Saved Baseline")
            options = {
                f"Scan #{r['id']} — {r['scanned_at']} (Score {r['security_score']}/100, {r['total_findings']} findings)": r
                for r in history_rows
            }
            selected_label = st.selectbox("Baseline scan", list(options.keys()))
            diff = compute_scan_diff(result, options[selected_label])
            d1, d2, d3, d4 = st.columns(4)
            d1.metric("Score Delta", f"{diff['score_delta']:+d}")
            d2.metric("New Findings", len(diff["new_findings"]))
            d3.metric("Resolved Findings", len(diff["resolved_findings"]))
            d4.metric("Unchanged", diff["unchanged_count"])

            if diff["new_findings"]:
                st.markdown("**New Findings**")
                st.dataframe(pd.DataFrame(diff["new_findings"]), hide_index=True, width="stretch")
            if diff["resolved_findings"]:
                st.markdown("**Resolved Findings**")
                st.dataframe(pd.DataFrame(diff["resolved_findings"]), hide_index=True, width="stretch")

    with tab_export:
        st.markdown("#### Download Assessment Artifacts")
        md_report = generate_markdown_report(result)
        json_report = result_to_json(result)
        csv_report = findings_to_csv(result)

        dl1, dl2, dl3 = st.columns(3)
        with dl1:
            st.download_button(
                "Download Markdown Report (.md)",
                data=md_report,
                file_name=f"cloud-iam-assessment-{meta.account_id}.md",
                mime="text/markdown",
                width="stretch",
            )
        with dl2:
            st.download_button(
                "Download Findings JSON (.json)",
                data=json_report,
                file_name=f"cloud-iam-assessment-{meta.account_id}.json",
                mime="application/json",
                width="stretch",
            )
        with dl3:
            st.download_button(
                "Download Findings CSV (.csv)",
                data=csv_report,
                file_name=f"cloud-iam-assessment-{meta.account_id}.csv",
                mime="text/csv",
                width="stretch",
            )

        st.markdown("#### Markdown Report Preview")
        st.markdown(md_report)


if __name__ == "__main__":
    main()
