"""Cloud & IAM environment scanner with lab, JSON, live AWS (read-only), and SQLite history."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sqlite3
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from checks import CheckResult, Finding, compute_summary, evaluate_environment

DEFAULT_LAB_PATH = Path(__file__).resolve().parent / "lab_environment.json"
DEFAULT_HISTORY_DB = Path(__file__).resolve().parent / "scan_history.db"

READ_ONLY_IAM_POLICY: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudIAMAssessmentReadOnly",
            "Effect": "Allow",
            "Action": [
                "sts:GetCallerIdentity",
                "iam:GetAccountSummary",
                "iam:ListAccountAliases",
                "iam:ListGroups",
                "iam:ListAttachedGroupPolicies",
                "iam:ListGroupPolicies",
                "iam:GetGroupPolicy",
                "iam:ListRoles",
                "iam:GetRole",
                "iam:ListAttachedRolePolicies",
                "iam:ListRolePolicies",
                "iam:GetRolePolicy",
                "iam:ListUsers",
                "iam:GetLoginProfile",
                "iam:ListMFADevices",
                "iam:ListAccessKeys",
                "iam:GetAccessKeyLastUsed",
                "iam:ListAttachedUserPolicies",
                "iam:ListUserPolicies",
                "iam:GetUserPolicy",
                "iam:ListGroupsForUser",
                "iam:GetPolicy",
                "iam:GetPolicyVersion",
                "s3:GetAccountPublicAccessBlock",
                "s3:ListAllMyBuckets",
                "s3:GetBucketLocation",
                "s3:GetBucketPublicAccessBlock",
                "s3:GetBucketAcl",
                "s3:GetBucketPolicy",
                "s3:GetEncryptionConfiguration",
                "s3:GetBucketVersioning",
                "s3:GetBucketLogging",
                "cloudtrail:DescribeTrails",
                "cloudtrail:GetTrailStatus",
                "ec2:DescribeRegions",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeNetworkInterfaces",
            ],
            "Resource": "*",
        }
    ],
}


@dataclass
class ScanMetadata:
    source: str
    account_id: str
    account_alias: str
    region: str
    scanned_at: str
    resource_counts: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    metadata: ScanMetadata
    summary: dict[str, Any]
    findings: list[Finding]
    passed_checks: list[CheckResult]
    environment: dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self, include_environment: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "metadata": asdict(self.metadata),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "passed_checks": [p.to_dict() for p in self.passed_checks],
        }
        if include_environment:
            payload["environment"] = self.environment
        return payload


def load_lab_environment(lab_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(lab_path) if lab_path else DEFAULT_LAB_PATH
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _resource_counts(env: dict[str, Any]) -> dict[str, int]:
    return {
        "iam_groups": len(env.get("iam_groups", [])),
        "iam_roles": len(env.get("iam_roles", [])),
        "iam_users": len(env.get("iam_users", [])),
        "s3_buckets": len(env.get("s3_buckets", [])),
        "security_groups": len(env.get("security_groups", [])),
        "cloudtrail_trails": len(env.get("cloudtrail_trails", [])),
    }


def run_assessment(
    environment: dict[str, Any],
    source: str = "lab",
    warnings: list[str] | None = None,
) -> ScanResult:
    findings, passed_checks = evaluate_environment(environment)
    summary = compute_summary(findings, passed_checks)
    metadata = ScanMetadata(
        source=source,
        account_id=str(environment.get("account_id", "unknown")),
        account_alias=str(environment.get("account_alias", "unnamed-account")),
        region=str(environment.get("region", "us-east-1")),
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        resource_counts=_resource_counts(environment),
        warnings=list(warnings or []),
    )
    return ScanResult(
        metadata=metadata,
        summary=summary,
        findings=findings,
        passed_checks=passed_checks,
        environment=environment,
    )


def scan_lab(lab_path: str | Path | None = None) -> ScanResult:
    env = load_lab_environment(lab_path)
    return run_assessment(env, source="Vulnerable Cloud Lab (Local)")


def scan_custom_json(data: dict[str, Any], source: str = "Uploaded JSON Snapshot") -> ScanResult:
    if not isinstance(data, dict):
        raise ValueError("Uploaded snapshot must be a JSON object.")
    return run_assessment(data, source=source)


def _error_code(exc: Exception) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        return str(resp.get("Error", {}).get("Code", ""))
    return ""


def _age_in_days(dt: Any) -> int | None:
    if not isinstance(dt, datetime):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - dt).days)


def _iso_or_none(dt: Any) -> str | None:
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat().replace("+00:00", "Z")
    return None


def collect_aws_environment(
    profile_name: str | None = None,
    region_name: str = "us-east-1",
    include_ec2: bool = True,
    all_regions: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Collect a normalized read-only snapshot from a live AWS account via boto3."""
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

    warnings: list[str] = []
    client_cfg = Config(retries={"max_attempts": 5, "mode": "adaptive"})
    session = boto3.Session(
        profile_name=profile_name.strip() if profile_name and profile_name.strip() else None,
        region_name=region_name.strip() if region_name else "us-east-1",
    )

    try:
        sts = session.client("sts", config=client_cfg)
        account_id = sts.get_caller_identity()["Account"]
    except NoCredentialsError as exc:
        raise RuntimeError(
            "No AWS credentials found. Configure AWS CLI (`aws configure`), set "
            "AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY, or choose a named profile."
        ) from exc
    except (ClientError, BotoCoreError) as exc:
        raise RuntimeError(f"Failed to authenticate to AWS via STS: {exc}") from exc

    iam = session.client("iam", config=client_cfg)
    s3 = session.client("s3", config=client_cfg)
    s3control = session.client("s3control", region_name=region_name, config=client_cfg)
    cloudtrail = session.client("cloudtrail", region_name=region_name, config=client_cfg)

    account_alias = account_id
    try:
        aliases = iam.list_account_aliases().get("AccountAliases", [])
        if aliases:
            account_alias = aliases[0]
    except (ClientError, BotoCoreError) as exc:
        warnings.append(f"Could not read IAM account alias: {exc}")

    root_account: dict[str, Any] = {}
    try:
        summary_map = iam.get_account_summary().get("SummaryMap", {})
        root_account = {
            "mfa_enabled": bool(summary_map.get("AccountMFAEnabled", 0)),
            "access_keys_present": bool(summary_map.get("AccountAccessKeysPresent", 0)),
        }
    except (ClientError, BotoCoreError) as exc:
        warnings.append(f"Could not read IAM account summary (root checks skipped): {exc}")

    policy_doc_cache: dict[str, dict[str, Any] | None] = {}

    def fetch_managed_policy_doc(policy_arn: str) -> dict[str, Any] | None:
        if policy_arn.endswith(":policy/AdministratorAccess"):
            return None
        if policy_arn in policy_doc_cache:
            return policy_doc_cache[policy_arn]
        try:
            pol_meta = iam.get_policy(PolicyArn=policy_arn)["Policy"]
            doc = iam.get_policy_version(
                PolicyArn=policy_arn, VersionId=pol_meta["DefaultVersionId"]
            )["PolicyVersion"]["Document"]
            policy_doc_cache[policy_arn] = doc
            return doc
        except (ClientError, BotoCoreError) as exc:
            warnings.append(f"Could not fetch policy document for {policy_arn}: {exc}")
            policy_doc_cache[policy_arn] = None
            return None

    # IAM Groups
    iam_groups: list[dict[str, Any]] = []
    try:
        for page in iam.get_paginator("list_groups").paginate():
            for group in page.get("Groups", []):
                gname = group["GroupName"]
                attached_g: list[dict[str, Any]] = []
                inline_g: list[dict[str, Any]] = []
                try:
                    for ap in iam.list_attached_group_policies(GroupName=gname).get("AttachedPolicies", []):
                        attached_g.append(
                            {
                                "policy_name": ap["PolicyName"],
                                "arn": ap["PolicyArn"],
                                "document": fetch_managed_policy_doc(ap["PolicyArn"]),
                            }
                        )
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"Group {gname}: failed to list attached policies: {exc}")
                try:
                    for pname in iam.list_group_policies(GroupName=gname).get("PolicyNames", []):
                        doc = iam.get_group_policy(GroupName=gname, PolicyName=pname)["PolicyDocument"]
                        inline_g.append({"policy_name": pname, "document": doc})
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"Group {gname}: failed to read inline policies: {exc}")
                iam_groups.append(
                    {
                        "group_name": gname,
                        "arn": group["Arn"],
                        "attached_policies": attached_g,
                        "inline_policies": inline_g,
                    }
                )
    except (ClientError, BotoCoreError) as exc:
        warnings.append(f"Could not list IAM groups: {exc}")

    # IAM Roles
    iam_roles: list[dict[str, Any]] = []
    try:
        for page in iam.get_paginator("list_roles").paginate():
            for role in page.get("Roles", []):
                role_name = role["RoleName"]
                if role.get("Path", "").startswith("/aws-service-role/"):
                    continue
                boundary_arn = ""
                last_used_days: int | None = None
                try:
                    role_detail = iam.get_role(RoleName=role_name)["Role"]
                    boundary_arn = (
                        role_detail.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn", "")
                    )
                    last_used_days = _age_in_days(
                        role_detail.get("RoleLastUsed", {}).get("LastUsedDate")
                    )
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"Role {role_name}: get_role details unavailable: {exc}")

                attached: list[dict[str, Any]] = []
                inline: list[dict[str, Any]] = []
                try:
                    for ap in iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", []):
                        attached.append(
                            {
                                "policy_name": ap["PolicyName"],
                                "arn": ap["PolicyArn"],
                                "document": fetch_managed_policy_doc(ap["PolicyArn"]),
                            }
                        )
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"Role {role_name}: failed to list attached policies: {exc}")

                try:
                    for pname in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
                        doc = iam.get_role_policy(RoleName=role_name, PolicyName=pname)["PolicyDocument"]
                        inline.append({"policy_name": pname, "document": doc})
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"Role {role_name}: failed to read inline policies: {exc}")

                iam_roles.append(
                    {
                        "role_name": role_name,
                        "arn": role["Arn"],
                        "create_date": _iso_or_none(role.get("CreateDate")),
                        "last_used_days": last_used_days,
                        "permissions_boundary_arn": boundary_arn,
                        "assume_role_policy": role.get("AssumeRolePolicyDocument"),
                        "attached_policies": attached,
                        "inline_policies": inline,
                    }
                )
    except (ClientError, BotoCoreError) as exc:
        warnings.append(f"Could not list IAM roles: {exc}")

    # IAM Users
    iam_users: list[dict[str, Any]] = []
    try:
        for page in iam.get_paginator("list_users").paginate():
            for user in page.get("Users", []):
                user_name = user["UserName"]
                has_console = False
                try:
                    iam.get_login_profile(UserName=user_name)
                    has_console = True
                except ClientError as exc:
                    if _error_code(exc) != "NoSuchEntity":
                        warnings.append(f"User {user_name}: login profile check failed: {exc}")

                mfa_enabled = False
                try:
                    mfa_enabled = bool(iam.list_mfa_devices(UserName=user_name).get("MFADevices", []))
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"User {user_name}: MFA check failed: {exc}")

                access_keys: list[dict[str, Any]] = []
                try:
                    for key in iam.list_access_keys(UserName=user_name).get("AccessKeyMetadata", []):
                        last_used_days: int | None = None
                        try:
                            lu = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]).get(
                                "AccessKeyLastUsed", {}
                            )
                            last_used_days = _age_in_days(lu.get("LastUsedDate"))
                        except (ClientError, BotoCoreError) as exc:
                            warnings.append(f"Key {key['AccessKeyId']}: last-used lookup failed: {exc}")
                        access_keys.append(
                            {
                                "access_key_id": key["AccessKeyId"],
                                "status": key["Status"],
                                "age_days": _age_in_days(key.get("CreateDate")) or 0,
                                "last_used_days": last_used_days,
                                "create_date": _iso_or_none(key.get("CreateDate")),
                            }
                        )
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"User {user_name}: access key check failed: {exc}")

                groups: list[str] = []
                try:
                    groups = [
                        g["GroupName"]
                        for g in iam.list_groups_for_user(UserName=user_name).get("Groups", [])
                    ]
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"User {user_name}: group lookup failed: {exc}")

                attached_user: list[dict[str, Any]] = []
                try:
                    for ap in iam.list_attached_user_policies(UserName=user_name).get("AttachedPolicies", []):
                        attached_user.append(
                            {
                                "policy_name": ap["PolicyName"],
                                "arn": ap["PolicyArn"],
                                "document": fetch_managed_policy_doc(ap["PolicyArn"]),
                            }
                        )
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"User {user_name}: attached policy lookup failed: {exc}")

                inline_user: list[dict[str, Any]] = []
                try:
                    for pname in iam.list_user_policies(UserName=user_name).get("PolicyNames", []):
                        doc = iam.get_user_policy(UserName=user_name, PolicyName=pname)["PolicyDocument"]
                        inline_user.append({"policy_name": pname, "document": doc})
                except (ClientError, BotoCoreError) as exc:
                    warnings.append(f"User {user_name}: inline policy lookup failed: {exc}")

                iam_users.append(
                    {
                        "user_name": user_name,
                        "arn": user["Arn"],
                        "has_console_access": has_console,
                        "mfa_enabled": mfa_enabled,
                        "groups": groups,
                        "permissions_boundary_arn": (
                            user.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn", "")
                        ),
                        "access_keys": access_keys,
                        "attached_policies": attached_user,
                        "inline_policies": inline_user,
                    }
                )
    except (ClientError, BotoCoreError) as exc:
        warnings.append(f"Could not list IAM users: {exc}")

    # Account-level S3 Public Access Block
    account_s3_pab: dict[str, bool] | None = None
    has_account_pab_field = False
    try:
        account_s3_pab = s3control.get_public_access_block(AccountId=account_id).get(
            "PublicAccessBlockConfiguration"
        )
        has_account_pab_field = True
    except ClientError as exc:
        if _error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
            has_account_pab_field = True
            account_s3_pab = None
        else:
            warnings.append(f"Could not read account-level S3 Public Access Block: {exc}")
    except BotoCoreError as exc:
        warnings.append(f"Could not read account-level S3 Public Access Block: {exc}")

    # S3 Buckets
    s3_buckets: list[dict[str, Any]] = []
    try:
        for bucket in s3.list_buckets().get("Buckets", []):
            name = bucket["Name"]
            b_region = "us-east-1"
            try:
                loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
                if loc == "EU":
                    b_region = "eu-west-1"
                elif loc:
                    b_region = str(loc)
            except (ClientError, BotoCoreError) as exc:
                warnings.append(f"Bucket {name}: could not determine region: {exc}")

            pab: dict[str, bool] | None = None
            try:
                pab = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration")
            except ClientError as exc:
                if _error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
                    warnings.append(f"Bucket {name}: Public Access Block check failed: {exc}")

            acl_grants: list[dict[str, str]] = []
            try:
                for grant in s3.get_bucket_acl(Bucket=name).get("Grants", []):
                    grantee = grant.get("Grantee", {})
                    acl_grants.append(
                        {
                            "grantee_type": grantee.get("Type", ""),
                            "grantee_uri": grantee.get("URI", ""),
                            "permission": grant.get("Permission", ""),
                        }
                    )
            except (ClientError, BotoCoreError) as exc:
                warnings.append(f"Bucket {name}: ACL check failed: {exc}")

            bucket_policy: dict[str, Any] | None = None
            try:
                raw_policy = s3.get_bucket_policy(Bucket=name).get("Policy")
                if raw_policy:
                    bucket_policy = json.loads(raw_policy)
            except ClientError as exc:
                if _error_code(exc) != "NoSuchBucketPolicy":
                    warnings.append(f"Bucket {name}: bucket policy check failed: {exc}")

            enc_enabled = False
            enc_algo: str | None = None
            try:
                rules = (
                    s3.get_bucket_encryption(Bucket=name)
                    .get("ServerSideEncryptionConfiguration", {})
                    .get("Rules", [])
                )
                if rules:
                    enc_enabled = True
                    enc_algo = rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
            except ClientError as exc:
                if _error_code(exc) != "ServerSideEncryptionConfigurationNotFoundError":
                    warnings.append(f"Bucket {name}: encryption check failed: {exc}")

            versioning_enabled = False
            try:
                versioning_enabled = s3.get_bucket_versioning(Bucket=name).get("Status") == "Enabled"
            except (ClientError, BotoCoreError) as exc:
                warnings.append(f"Bucket {name}: versioning check failed: {exc}")

            logging_enabled = False
            try:
                logging_enabled = "LoggingEnabled" in s3.get_bucket_logging(Bucket=name)
            except (ClientError, BotoCoreError) as exc:
                warnings.append(f"Bucket {name}: logging check failed: {exc}")

            s3_buckets.append(
                {
                    "name": name,
                    "region": b_region,
                    "creation_date": _iso_or_none(bucket.get("CreationDate")),
                    "public_access_block": pab,
                    "acl_grants": acl_grants,
                    "bucket_policy": bucket_policy,
                    "encryption_enabled": enc_enabled,
                    "encryption_algorithm": enc_algo,
                    "versioning_enabled": versioning_enabled,
                    "logging_enabled": logging_enabled,
                }
            )
    except (ClientError, BotoCoreError) as exc:
        warnings.append(f"Could not list S3 buckets: {exc}")

    # CloudTrail Trails
    cloudtrail_trails: list[dict[str, Any]] | None = None
    try:
        raw_trails = cloudtrail.describe_trails(includeShadowTrails=False).get("trailList", [])
        cloudtrail_trails = []
        for trail in raw_trails:
            is_logging = False
            trail_ref = trail.get("TrailARN") or trail.get("Name")
            try:
                status = cloudtrail.get_trail_status(Name=trail_ref)
                is_logging = bool(status.get("IsLogging", False))
            except (ClientError, BotoCoreError) as exc:
                warnings.append(f"CloudTrail {trail.get('Name')}: status check failed: {exc}")
            cloudtrail_trails.append(
                {
                    "name": trail.get("Name", ""),
                    "arn": trail.get("TrailARN", ""),
                    "home_region": trail.get("HomeRegion", region_name),
                    "is_multi_region": bool(trail.get("IsMultiRegionTrail", False)),
                    "is_logging": is_logging,
                    "log_file_validation_enabled": bool(trail.get("LogFileValidationEnabled", False)),
                }
            )
    except (ClientError, BotoCoreError) as exc:
        warnings.append(f"Could not inspect CloudTrail trails: {exc}")

    # EC2 Security Groups (+ ENI attachment & public IP context, single or all regions)
    security_groups: list[dict[str, Any]] = []
    if include_ec2:
        regions_to_scan = [region_name]
        if all_regions:
            try:
                ec2_global = session.client("ec2", region_name=region_name, config=client_cfg)
                regions_to_scan = [
                    r["RegionName"]
                    for r in ec2_global.describe_regions(AllRegions=False).get("Regions", [])
                ]
            except (ClientError, BotoCoreError) as exc:
                warnings.append(f"Could not list AWS regions (scanning {region_name} only): {exc}")

        for scan_region in regions_to_scan:
            ec2 = session.client("ec2", region_name=scan_region, config=client_cfg)
            sg_eni_counts: dict[str, int] | None = None
            sg_public_ip: dict[str, bool] = {}
            try:
                sg_eni_counts = {}
                for page in ec2.get_paginator("describe_network_interfaces").paginate():
                    for eni in page.get("NetworkInterfaces", []):
                        has_pub = bool(eni.get("Association", {}).get("PublicIp"))
                        for grp in eni.get("Groups", []):
                            gid = grp.get("GroupId", "")
                            if not gid:
                                continue
                            sg_eni_counts[gid] = sg_eni_counts.get(gid, 0) + 1
                            if has_pub:
                                sg_public_ip[gid] = True
            except (ClientError, BotoCoreError) as exc:
                warnings.append(f"Region {scan_region}: ENI attachment lookup skipped: {exc}")

            try:
                for page in ec2.get_paginator("describe_security_groups").paginate():
                    for sg in page.get("SecurityGroups", []):
                        gid = sg["GroupId"]
                        ingress_rules = [
                            {
                                "protocol": str(perm.get("IpProtocol", "")),
                                "from_port": perm.get("FromPort"),
                                "to_port": perm.get("ToPort"),
                                "cidrs": [r.get("CidrIp", "") for r in perm.get("IpRanges", [])],
                                "ipv6_cidrs": [r.get("CidrIpv6", "") for r in perm.get("Ipv6Ranges", [])],
                            }
                            for perm in sg.get("IpPermissions", [])
                        ]
                        attached_count = sg_eni_counts.get(gid, 0) if sg_eni_counts is not None else None
                        pub_attached = sg_public_ip.get(gid, False) if sg_eni_counts is not None else None
                        security_groups.append(
                            {
                                "group_id": gid,
                                "group_name": sg.get("GroupName", gid),
                                "vpc_id": sg.get("VpcId", ""),
                                "region": scan_region,
                                "description": sg.get("Description", ""),
                                "attached_eni_count": attached_count,
                                "public_ip_attached": pub_attached,
                                "ingress_rules": ingress_rules,
                            }
                        )
            except (ClientError, BotoCoreError) as exc:
                warnings.append(f"Could not describe EC2 security groups in {scan_region}: {exc}")

    environment: dict[str, Any] = {
        "account_id": account_id,
        "account_alias": account_alias,
        "region": region_name if not all_regions else f"all-regions ({region_name})",
        "provider": "aws-live",
        "root_account": root_account,
        "iam_groups": iam_groups,
        "iam_roles": iam_roles,
        "iam_users": iam_users,
        "s3_buckets": s3_buckets,
        "security_groups": security_groups,
    }
    if has_account_pab_field:
        environment["account_s3_public_access_block"] = account_s3_pab
    if cloudtrail_trails is not None:
        environment["cloudtrail_trails"] = cloudtrail_trails
    return environment, warnings


def scan_aws(
    profile_name: str | None = None,
    region_name: str = "us-east-1",
    include_ec2: bool = True,
    all_regions: bool = False,
) -> ScanResult:
    env, warnings = collect_aws_environment(
        profile_name=profile_name,
        region_name=region_name,
        include_ec2=include_ec2,
        all_regions=all_regions,
    )
    label = f"Live AWS ({env['account_id']})"
    if profile_name and profile_name.strip():
        label += f" [profile: {profile_name.strip()}]"
    return run_assessment(env, source=label, warnings=warnings)


# --- SQLite Scan History & Drift Tracking ---

def _init_history_db(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scanned_at TEXT NOT NULL,
            source TEXT NOT NULL,
            account_id TEXT NOT NULL,
            account_alias TEXT NOT NULL,
            region TEXT NOT NULL,
            security_score INTEGER NOT NULL,
            weighted_risk_points INTEGER NOT NULL,
            grade TEXT NOT NULL,
            pass_rate REAL NOT NULL,
            critical INTEGER NOT NULL,
            high INTEGER NOT NULL,
            medium INTEGER NOT NULL,
            low INTEGER NOT NULL,
            total_findings INTEGER NOT NULL,
            total_passed INTEGER NOT NULL,
            findings_json TEXT NOT NULL
        )
        """
    )


def save_scan_to_history(result: ScanResult, db_path: str | Path | None = None) -> int:
    path = Path(db_path) if db_path else DEFAULT_HISTORY_DB
    meta = result.metadata
    summ = result.summary
    sev = summ["by_severity"]
    compact_findings = [
        {
            "rule_id": f.rule_id,
            "severity": f.severity,
            "service": f.service,
            "resource_name": f.resource_name,
            "title": f.title,
        }
        for f in result.findings
    ]
    conn = sqlite3.connect(path)
    try:
        _init_history_db(conn)
        cur = conn.execute(
            """
            INSERT INTO scans (
                scanned_at, source, account_id, account_alias, region,
                security_score, weighted_risk_points, grade, pass_rate,
                critical, high, medium, low, total_findings, total_passed, findings_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                meta.scanned_at,
                meta.source,
                meta.account_id,
                meta.account_alias,
                meta.region,
                int(summ["security_score"]),
                int(summ.get("weighted_risk_points", 0)),
                summ["grade"],
                float(summ["pass_rate"]),
                int(sev["CRITICAL"]),
                int(sev["HIGH"]),
                int(sev["MEDIUM"]),
                int(sev["LOW"]),
                int(summ["total_findings"]),
                int(summ["total_passed"]),
                json.dumps(compact_findings),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_scan_history(
    db_path: str | Path | None = None,
    account_id: str | None = None,
    limit: int = 30,
) -> list[dict[str, Any]]:
    path = Path(db_path) if db_path else DEFAULT_HISTORY_DB
    if not path.exists():
        return []
    conn = sqlite3.connect(path)
    try:
        conn.row_factory = sqlite3.Row
        _init_history_db(conn)
        if account_id:
            rows = conn.execute(
                "SELECT * FROM scans WHERE account_id = ? ORDER BY id DESC LIMIT ?",
                (account_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _finding_key(item: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(item.get("rule_id", "")),
        str(item.get("resource_name", "")),
        str(item.get("title", "")),
    )


def compute_scan_diff(current: ScanResult, previous_row: dict[str, Any]) -> dict[str, Any]:
    prev_items = json.loads(previous_row.get("findings_json", "[]"))
    curr_items = [
        {
            "rule_id": f.rule_id,
            "severity": f.severity,
            "service": f.service,
            "resource_name": f.resource_name,
            "title": f.title,
        }
        for f in current.findings
    ]

    prev_counter = Counter(_finding_key(x) for x in prev_items)
    curr_counter = Counter(_finding_key(x) for x in curr_items)
    prev_lookup = {_finding_key(x): x for x in prev_items}
    curr_lookup = {_finding_key(x): x for x in curr_items}

    new_findings: list[dict[str, Any]] = []
    resolved_findings: list[dict[str, Any]] = []
    unchanged_count = 0

    for key in set(prev_counter) | set(curr_counter):
        pc, cc = prev_counter.get(key, 0), curr_counter.get(key, 0)
        unchanged_count += min(pc, cc)
        if cc > pc:
            new_findings.extend([curr_lookup[key]] * (cc - pc))
        elif pc > cc:
            resolved_findings.extend([prev_lookup[key]] * (pc - cc))

    return {
        "previous_scan_id": previous_row.get("id"),
        "previous_scanned_at": previous_row.get("scanned_at"),
        "score_delta": int(current.summary["security_score"]) - int(previous_row.get("security_score", 0)),
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "unchanged_count": unchanged_count,
    }


def result_to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(include_environment=False), indent=2)


def findings_to_csv(result: ScanResult) -> str:
    buffer = io.StringIO()
    fieldnames = [
        "finding_id",
        "severity",
        "service",
        "category",
        "rule_id",
        "title",
        "resource_type",
        "resource_name",
        "region",
        "description",
        "remediation_summary",
        "remediation_cli",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()
    for finding in result.findings:
        row = finding.to_dict()
        writer.writerow({k: row.get(k, "") for k in fieldnames})
    return buffer.getvalue()


def generate_markdown_report(result: ScanResult) -> str:
    meta = result.metadata
    summ = result.summary
    sev = summ["by_severity"]

    lines = [
        "# Cloud & IAM Security Assessment Report",
        "",
        f"- **Source:** {meta.source}",
        f"- **Account:** `{meta.account_alias}` (`{meta.account_id}`)",
        f"- **Primary Region:** `{meta.region}`",
        f"- **Scanned At:** {meta.scanned_at}",
        f"- **Security Score:** **{summ['security_score']}/100 (Grade {summ['grade']})** "
        f"*(weighted risk points: {summ.get('weighted_risk_points', 0)})*",
        f"- **Check Pass Rate:** {summ['pass_rate']}% ({summ['total_passed']}/{summ['total_evaluated']} checks passed)",
        "",
        "## Executive Summary",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
        f"| CRITICAL | {sev['CRITICAL']} |",
        f"| HIGH | {sev['HIGH']} |",
        f"| MEDIUM | {sev['MEDIUM']} |",
        f"| LOW | {sev['LOW']} |",
        f"| **Total Findings** | **{summ['total_findings']}** |",
        "",
        f"> Scoring formula: `{summ['penalty_formula']}`",
        "",
        "### Resources Scanned",
        "",
        f"- IAM Groups: {meta.resource_counts.get('iam_groups', 0)}",
        f"- IAM Roles: {meta.resource_counts.get('iam_roles', 0)}",
        f"- IAM Users: {meta.resource_counts.get('iam_users', 0)}",
        f"- S3 Buckets: {meta.resource_counts.get('s3_buckets', 0)}",
        f"- Security Groups: {meta.resource_counts.get('security_groups', 0)}",
        f"- CloudTrail Trails: {meta.resource_counts.get('cloudtrail_trails', 0)}",
        "",
    ]

    if meta.warnings:
        lines.extend(["### Scan Warnings", ""])
        for warning in meta.warnings:
            lines.append(f"- {warning}")
        lines.append("")

    lines.extend(["## Detailed Findings & Remediation", ""])
    for finding in result.findings:
        lines.extend(
            [
                f"### [{finding.severity}] {finding.finding_id} — {finding.title}",
                "",
                f"- **Rule:** `{finding.rule_id}` ({finding.category})",
                f"- **Resource:** {finding.resource_type} `{finding.resource_name}` (`{finding.resource_arn}`)",
                f"- **Region:** `{finding.region}`",
                "",
                f"**Risk:** {finding.description}",
                "",
                "**Evidence:**",
                "```json",
                finding.evidence,
                "```",
                "",
                f"**Remediation:** {finding.remediation_summary}",
                "",
                "**AWS CLI Remediation:**",
                "```bash",
                finding.remediation_cli,
                "```",
                "",
            ]
        )
        if finding.remediation_policy:
            lines.extend(
                [
                    "**Least-Privilege Policy / Replacement JSON:**",
                    "```json",
                    finding.remediation_policy,
                    "```",
                    "",
                ]
            )
        if finding.remediation_terraform:
            lines.extend(
                [
                    "**Terraform Snippet:**",
                    "```hcl",
                    finding.remediation_terraform,
                    "```",
                    "",
                ]
            )

    if result.passed_checks:
        lines.extend(
            ["## Passed Baseline Controls", "", "| Service | Rule | Resource | Detail |", "| --- | --- | --- | --- |"]
        )
        for check in result.passed_checks:
            lines.append(
                f"| {check.service} | `{check.rule_id}` | `{check.resource_name}` | {check.detail} |"
            )
        lines.append("")

    return "\n".join(lines)


def _print_cli_summary(result: ScanResult) -> None:
    meta = result.metadata
    summ = result.summary
    sev = summ["by_severity"]
    print("=" * 72)
    print("Cloud & IAM Assessment Summary")
    print("=" * 72)
    print(f"Source        : {meta.source}")
    print(f"Account       : {meta.account_alias} ({meta.account_id})")
    print(f"Region        : {meta.region}")
    print(f"Scanned At    : {meta.scanned_at}")
    print(
        f"Score / Grade : {summ['security_score']}/100 ({summ['grade']}) "
        f"[weighted risk: {summ.get('weighted_risk_points', 0)} pts]"
    )
    print(
        f"Pass Rate     : {summ['pass_rate']}% "
        f"({summ['total_passed']}/{summ['total_evaluated']} checks passed)"
    )
    print(
        f"Findings      : {summ['total_findings']} "
        f"(CRITICAL={sev['CRITICAL']}, HIGH={sev['HIGH']}, "
        f"MEDIUM={sev['MEDIUM']}, LOW={sev['LOW']})"
    )
    if meta.warnings:
        print("\nWarnings:")
        for w in meta.warnings:
            print(f"  - {w}")
    print("-" * 72)
    for f in result.findings:
        print(f"[{f.severity:<8}] {f.finding_id} | {f.resource_name} | {f.title}")
    print("=" * 72)


def main() -> None:
    parser = argparse.ArgumentParser(description="Cloud & IAM Security Assessment Scanner")
    parser.add_argument("--mode", choices=("lab", "aws", "json"), default="lab")
    parser.add_argument("--file", help="Path to JSON snapshot for --mode json or custom lab.")
    parser.add_argument("--profile", help="AWS CLI profile name for --mode aws.")
    parser.add_argument("--region", default="us-east-1", help="Primary AWS region.")
    parser.add_argument("--all-regions", action="store_true", help="Scan EC2 SGs in all enabled AWS regions.")
    parser.add_argument("--skip-ec2", action="store_true", help="Skip EC2 security group checks.")
    parser.add_argument("--save-history", action="store_true", help="Save scan results to scan_history.db.")
    parser.add_argument("--format", choices=("summary", "json", "markdown", "csv"), default="summary")
    parser.add_argument("--output", help="Write report output to a file path.")
    args = parser.parse_args()

    if args.mode == "lab":
        result = scan_lab(args.file)
    elif args.mode == "json":
        if not args.file:
            raise SystemExit("--file is required when --mode json")
        result = scan_custom_json(load_lab_environment(args.file), source=f"JSON Snapshot ({Path(args.file).name})")
    else:
        result = scan_aws(
            profile_name=args.profile,
            region_name=args.region,
            include_ec2=not args.skip_ec2,
            all_regions=args.all_regions,
        )

    if args.save_history:
        scan_id = save_scan_to_history(result)
        print(f"Saved scan #{scan_id} to {DEFAULT_HISTORY_DB}")

    if args.format == "summary" and not args.output:
        _print_cli_summary(result)
        return

    if args.format == "json":
        content = result_to_json(result)
    elif args.format == "markdown":
        content = generate_markdown_report(result)
    elif args.format == "csv":
        content = findings_to_csv(result)
    else:
        content = generate_markdown_report(result)

    if args.output:
        out_path = Path(args.output)
        out_path.write_text(content, encoding="utf-8")
        print(f"Report written to {out_path}")
    else:
        print(content)


if __name__ == "__main__":
    main()
