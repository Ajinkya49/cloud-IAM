# Cloud & IAM Assessment

A Python cloud security assessment tool and Streamlit dashboard that audits AWS IAM (root, groups, roles, users), S3 (account-level and bucket-level), CloudTrail, and EC2 security groups — then generates rollback-safe CLI commands, least-privilege IAM/S3 policies, Terraform snippets, drift tracking, and exportable reports.

Supports **three modes**: built-in vulnerable lab (`lab_environment.json`), uploaded JSON snapshots, and optional **read-only live AWS scanning** via `boto3`.

## Project Structure

```text
cloud-iam-assessment/
├── .streamlit/
│   └── config.toml         # Locks Streamlit strictly to 127.0.0.1:8501
├── .venv/                  # Python virtual environment
├── app.py                  # Interactive Streamlit dashboard
├── scanner.py              # Lab, JSON, live AWS (read-only) scanner + SQLite history + CLI
├── checks.py               # Security checks, normalized scoring, and remediation guidance
├── lab_environment.json    # Simulated misconfigured AWS lab snapshot
├── test_assessment.py      # Unit & Streamlit smoke test suite
├── requirements.txt        # Python dependencies
├── .gitignore
└── README.md
```

## Quick Start

```powershell
cd cloud-iam-assessment
.\.venv\Scripts\streamlit.exe run app.py
```

By default, `.streamlit/config.toml` binds the server strictly to **`http://127.0.0.1:8501`** (localhost only) so scan findings and cloud inventory are never exposed on your local network.

### CLI Scanner

```powershell
# Scan the built-in vulnerable lab
.\.venv\Scripts\python.exe scanner.py --mode lab --save-history

# Export a Markdown assessment report
.\.venv\Scripts\python.exe scanner.py --mode lab --format markdown --output report.md

# Scan a custom JSON snapshot
.\.venv\Scripts\python.exe scanner.py --mode json --file my_snapshot.json --format json

# Scan a live AWS account (read-only, all enabled regions for EC2 SGs)
.\.venv\Scripts\python.exe scanner.py --mode aws --profile my-readonly-profile --region us-east-1 --all-regions --save-history
```

### Run Tests

```powershell
.\.venv\Scripts\python.exe -m unittest test_assessment.py -v
```

## Key Security Hardening Features

- **IAM Effective Access:** Evaluates IAM groups, roles, and users — detects `Action: "*"` / `"*:*"`, `NotAction`, `NotResource`, cross-policy `iam:PassRole` escalation (including group-inherited actions), permissions boundary context, and last-used key/role metadata.
- **S3 Precision:** Checks account-level S3 Public Access Block (downgrading bucket-level PAB alerts when account-level protection is active), cross-account bucket policies, `NotPrincipal`, and strict CIDR validation (`ipaddress` prefix length: IPv4 `/24+`, IPv6 `/64+`).
- **Audit & Detection:** Checks CloudTrail for active multi-region trails and SHA-256 log file validation.
- **EC2 Reachability Triage:** Supports multi-region SG scans and ENI attachment / public IP context (downgrading unattached SGs and non-public ENIs to reduce alert fatigue).
- **Normalized Risk Score & Drift Tracking:** Exponential score (`round(100 * exp(-weighted_risk / 80))`) prevents early saturation at `0/100`; local SQLite (`scan_history.db`) tracks trends and computes new vs. resolved findings between scans.

## Safety & Read-Only AWS Policy

Live AWS scanning uses strictly **read-only** APIs with adaptive retry backoff and never modifies cloud resources. The minimal IAM policy is embedded in `READ_ONLY_IAM_POLICY` ([scanner.py](scanner.py)) and visible inside the dashboard sidebar under **Live AWS (Read-Only)**.

All CLI remediations include backup steps and `# Review before running in production` notices.
