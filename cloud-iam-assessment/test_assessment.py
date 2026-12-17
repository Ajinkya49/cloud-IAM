"""Automated unit and smoke tests for Cloud & IAM Assessment."""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from checks import compute_summary, evaluate_environment
from scanner import (
    compute_scan_diff,
    findings_to_csv,
    generate_markdown_report,
    list_scan_history,
    result_to_json,
    save_scan_to_history,
    scan_lab,
)


def _base_env() -> dict:
    return {
        "account_id": "111122223333",
        "account_alias": "unit-test",
        "region": "us-east-1",
        "root_account": {"mfa_enabled": True, "access_keys_present": False},
        "iam_groups": [],
        "iam_roles": [],
        "iam_users": [],
        "s3_buckets": [],
        "security_groups": [],
    }


class TestCloudIAMAssessment(unittest.TestCase):
    def test_lab_baselines_and_new_rules(self) -> None:
        res = scan_lab()
        flagged = {f.resource_name for f in res.findings}
        for clean in (
            "ci-read-only-role",
            "carol.sec",
            "SecurityAuditors",
            "Operations",
            "acme-terraform-state-staging",
            "public-alb-web-sg (sg-0a1b2c3d4e5f00004)",
        ):
            self.assertNotIn(clean, flagged, f"Compliant baseline flagged: {clean}")

        rules = {f.rule_id for f in res.findings}
        self.assertIn("IAM_NOTACTION_ALLOW", rules)
        self.assertIn("IAM_USER_INHERITED_ADMIN_GROUP", rules)
        self.assertIn("S3_ACCOUNT_PAB_DISABLED", rules)
        self.assertIn("CLOUDTRAIL_NO_MULTI_REGION", rules)

        # SG reachability triage verification
        sg_sev = {f.resource_name: f.severity for f in res.findings if f.service == "EC2"}
        self.assertEqual(sg_sev["bastion-ssh-legacy (sg-0a1b2c3d4e5f00001)"], "CRITICAL")
        self.assertEqual(sg_sev["staging-db-sg (sg-0a1b2c3d4e5f00002)"], "HIGH")
        self.assertEqual(sg_sev["wide-open-dev-sg (sg-0a1b2c3d4e5f00003)"], "MEDIUM")

        # Sequential per-service IDs
        iam_ids = [f.finding_id for f in res.findings if f.service == "IAM"]
        self.assertEqual(iam_ids[0], "IAM-001")
        self.assertEqual(iam_ids[-1], f"IAM-{len(iam_ids):03d}")

    def test_colon_wildcard_and_notaction_and_notresource(self) -> None:
        env = _base_env()
        env["iam_roles"] = [
            {
                "role_name": "weird-admin",
                "assume_role_policy": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
                },
                "attached_policies": [],
                "inline_policies": [
                    {
                        "policy_name": "ColonStar",
                        "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*:*", "Resource": "*"}]},
                    },
                    {
                        "policy_name": "NotResPolicy",
                        "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::blocked/*"}]},
                    },
                    {
                        "policy_name": "NotActPolicy",
                        "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "NotAction": "iam:DeleteAccount", "Resource": "*"}]},
                    },
                ],
            }
        ]
        findings, _ = evaluate_environment(env)
        rules = {f.rule_id for f in findings}
        self.assertIn("IAM_WILDCARD_ADMIN", rules)
        self.assertIn("IAM_NOTRESOURCE_ALLOW", rules)
        self.assertIn("IAM_NOTACTION_ALLOW", rules)

    def test_cross_policy_passrole_via_group_inheritance(self) -> None:
        env = _base_env()
        env["iam_groups"] = [
            {
                "group_name": "LambdaBuilders",
                "attached_policies": [
                    {
                        "policy_name": "LambdaCreateOnly",
                        "arn": "arn:aws:iam::111122223333:policy/LambdaCreateOnly",
                        "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "lambda:CreateFunction", "Resource": "*"}]},
                    }
                ],
                "inline_policies": [],
            }
        ]
        env["iam_users"] = [
            {
                "user_name": "split-privesc-user",
                "has_console_access": True,
                "mfa_enabled": True,
                "groups": ["LambdaBuilders"],
                "access_keys": [],
                "attached_policies": [],
                "inline_policies": [
                    {
                        "policy_name": "PassRoleOnly",
                        "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]},
                    }
                ],
            }
        ]
        findings, _ = evaluate_environment(env)
        rules = {f.rule_id for f in findings}
        self.assertIn("IAM_CROSS_POLICY_PASSROLE_ESCALATION", rules)

    def test_permissions_boundary_downgrades_severity(self) -> None:
        env = _base_env()
        env["iam_roles"] = [
            {
                "role_name": "bounded-role",
                "permissions_boundary_arn": "arn:aws:iam::111122223333:policy/DevBoundary",
                "assume_role_policy": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
                },
                "attached_policies": [
                    {
                        "policy_name": "AdministratorAccess",
                        "arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                        "document": None,
                    }
                ],
                "inline_policies": [],
            }
        ]
        findings, _ = evaluate_environment(env)
        admin = [f for f in findings if f.rule_id == "IAM_WILDCARD_ADMIN"][0]
        self.assertEqual(admin.severity, "HIGH")
        self.assertIn("permissions boundary", admin.description.lower())

    def test_s3_cidr_validation_and_notprincipal_and_account_pab(self) -> None:
        env = _base_env()
        env["account_s3_public_access_block"] = {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
        env["s3_buckets"] = [
            {
                "name": "half-internet-cidr",
                "public_access_block": {"BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
                "acl_grants": [],
                "bucket_policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::half-internet-cidr/*",
                            "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/1"}},
                        }
                    ],
                },
                "encryption_enabled": True,
                "versioning_enabled": True,
                "logging_enabled": True,
            },
            {
                "name": "narrow-office-ip",
                "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                "acl_grants": [],
                "bucket_policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::narrow-office-ip/*",
                            "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.10/32"}},
                        }
                    ],
                },
                "encryption_enabled": True,
                "versioning_enabled": True,
                "logging_enabled": True,
            },
            {
                "name": "cross-acct-open",
                "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                "acl_grants": [],
                "bucket_policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::999888777666:root"},
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::cross-acct-open/*",
                        }
                    ],
                },
                "encryption_enabled": True,
                "versioning_enabled": True,
                "logging_enabled": True,
            },
            {
                "name": "not-principal-open",
                "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                "acl_grants": [],
                "bucket_policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"},
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::not-principal-open/*",
                        }
                    ],
                },
                "encryption_enabled": True,
                "versioning_enabled": True,
                "logging_enabled": True,
            },
        ]
        findings, _ = evaluate_environment(env)
        by_res_rule = {(f.resource_name, f.rule_id): f for f in findings}
        # Account PAB downgrades per-bucket PAB to LOW
        self.assertEqual(by_res_rule[("half-internet-cidr", "S3_PUBLIC_ACCESS_BLOCK_DISABLED")].severity, "LOW")
        # 0.0.0.0/1 must NOT bypass public policy check
        self.assertIn(("half-internet-cidr", "S3_PUBLIC_BUCKET_POLICY"), by_res_rule)
        # /32 IP must pass cleanly
        self.assertNotIn(("narrow-office-ip", "S3_PUBLIC_BUCKET_POLICY"), by_res_rule)
        # Cross-account & NotPrincipal must be caught
        self.assertIn(("cross-acct-open", "S3_CROSS_ACCOUNT_BUCKET_POLICY"), by_res_rule)
        self.assertIn(("not-principal-open", "S3_PUBLIC_BUCKET_POLICY"), by_res_rule)

    def test_cloudtrail_log_validation_and_pass(self) -> None:
        env = _base_env()
        env["cloudtrail_trails"] = [
            {"name": "org-trail", "is_logging": True, "is_multi_region": True, "log_file_validation_enabled": False}
        ]
        findings, _ = evaluate_environment(env)
        self.assertEqual([f.rule_id for f in findings], ["CLOUDTRAIL_NO_LOG_VALIDATION"])

        env["cloudtrail_trails"][0]["log_file_validation_enabled"] = True
        findings2, passed2 = evaluate_environment(env)
        self.assertEqual(findings2, [])
        self.assertTrue(any(p.rule_id == "CLOUDTRAIL_NO_LOG_VALIDATION" for p in passed2))

    def test_normalized_score_does_not_saturate_at_zero(self) -> None:
        def make_crits(n: int):
            from checks import Finding
            return [
                Finding("IAM-001", "R", "T", "CRITICAL", "IAM", "C", "R", f"res-{i}", "arn", "global", "d", "e", "s", "c")
                for i in range(n)
            ]

        s9 = compute_summary(make_crits(9), [])["security_score"]
        s20 = compute_summary(make_crits(20), [])["security_score"]
        self.assertGreater(s9, s20)
        self.assertGreater(s20, 0)
        self.assertEqual(compute_summary([], [])["security_score"], 100)

    def test_sqlite_history_and_drift_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "history.db"
            res = scan_lab()
            scan_id = save_scan_to_history(res, db_path=db)
            self.assertEqual(scan_id, 1)
            rows = list_scan_history(db_path=db, account_id=res.metadata.account_id)
            self.assertEqual(len(rows), 1)

            # Simulate fixing 1 finding
            modified = res
            orig_first = res.findings[0]
            from dataclasses import replace
            smaller = replace(res, findings=res.findings[1:])
            diff = compute_scan_diff(smaller, rows[0])
            self.assertEqual(len(diff["resolved_findings"]), 1)
            self.assertEqual(diff["resolved_findings"][0]["rule_id"], orig_first.rule_id)
            self.assertEqual(len(diff["new_findings"]), 0)
            self.assertEqual(diff["unchanged_count"], len(res.findings) - 1)

    def test_exports_and_streamlit_apptest(self) -> None:
        res = scan_lab()
        self.assertEqual(len(json.loads(result_to_json(res))["findings"]), len(res.findings))
        self.assertIn("# Cloud & IAM Security Assessment Report", generate_markdown_report(res))
        csv_rows = list(csv.reader(io.StringIO(findings_to_csv(res))))
        self.assertEqual(len(csv_rows), len(res.findings) + 1)

        from streamlit.testing.v1 import AppTest
        at = AppTest.from_file("app.py", default_timeout=25).run()
        self.assertFalse(at.exception, f"AppTest exceptions: {at.exception}")
        self.assertEqual(list(at.error), [])
        self.assertEqual(list(at.warning), [])


if __name__ == "__main__":
    unittest.main()
