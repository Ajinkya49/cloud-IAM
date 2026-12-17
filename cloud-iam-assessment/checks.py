"""Security checks, evidence extraction, risk scoring, and rollback-safe remediation."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_PENALTY = {"CRITICAL": 12, "HIGH": 6, "MEDIUM": 3, "LOW": 1}

SENSITIVE_SERVICE_PREFIXES = (
    "iam:",
    "s3:",
    "ec2:",
    "sts:",
    "kms:",
    "lambda:",
    "secretsmanager:",
    "rds:",
    "ssm:",
)

DIRECT_PRIVESC_ACTIONS: dict[str, str] = {
    "iam:createpolicyversion": "Can create a new default policy version granting admin access.",
    "iam:setdefaultpolicyversion": "Can switch a managed policy back to an older permissive version.",
    "iam:attachrolepolicy": "Can attach AdministratorAccess to a role and assume it.",
    "iam:attachuserpolicy": "Can attach AdministratorAccess directly to an IAM user.",
    "iam:attachgrouppolicy": "Can attach AdministratorAccess to a group containing the principal.",
    "iam:putrolepolicy": "Can embed an inline admin policy onto a role.",
    "iam:putuserpolicy": "Can embed an inline admin policy onto a user.",
    "iam:putgrouppolicy": "Can embed an inline admin policy onto a group.",
    "iam:updateassumerolepolicy": "Can rewrite a role trust policy to assume a privileged role.",
    "iam:createaccesskey": "Can mint persistent access keys for another IAM user.",
    "iam:createloginprofile": "Can set a console password on a privileged user without one.",
    "iam:updateloginprofile": "Can reset another IAM user's console password.",
    "iam:addroletoinstanceprofile": "Can attach a privileged role to an EC2 instance profile.",
    "iam:deleterolepermissionsboundary": "Can remove a role permissions boundary to bypass guardrails.",
    "iam:deleteuserpermissionsboundary": "Can remove a user permissions boundary to bypass guardrails.",
    "iam:putrolepermissionsboundary": "Can weaken a role permissions boundary.",
}

PASSROLE_EXECUTION_ACTIONS = (
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "ec2:runinstances",
    "cloudformation:createstack",
    "glue:createjob",
    "glue:updatedevendpoint",
    "ecs:registertaskdefinition",
)

PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers (anyone on the internet)",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": (
        "AuthenticatedUsers (any AWS account worldwide)"
    ),
}

PAB_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)

RESTRICTING_TRUST_CONDITION_KEYS = {
    "sts:externalid",
    "aws:principalorgid",
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:principalaccount",
}

RESTRICTING_BUCKET_CONDITION_KEYS = {
    "aws:principalorgid",
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:sourcevpc",
    "aws:sourcevpce",
}

ADMIN_DB_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    1521: "Oracle",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
ARN_ACCOUNT_RE = re.compile(r"^arn:aws(?:-[a-z0-9-]+)?:iam::(\d{12}):")


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    title: str
    severity: str
    service: str
    category: str
    resource_type: str
    resource_name: str
    resource_arn: str
    region: str
    description: str
    evidence: str
    remediation_summary: str
    remediation_cli: str
    remediation_policy: str = ""
    remediation_terraform: str = ""
    status: str = "FAIL"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CheckResult:
    rule_id: str
    service: str
    category: str
    resource_name: str
    resource_type: str
    detail: str
    status: str = "PASS"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _FindingCollector:
    findings: list[Finding] = field(default_factory=list)
    passed: list[CheckResult] = field(default_factory=list)

    def add_finding(self, **kwargs: Any) -> None:
        kwargs.setdefault("finding_id", "PENDING")
        self.findings.append(Finding(**kwargs))

    def add_pass(
        self,
        rule_id: str,
        service: str,
        category: str,
        resource_name: str,
        resource_type: str,
        detail: str,
    ) -> None:
        self.passed.append(
            CheckResult(
                rule_id=rule_id,
                service=service,
                category=category,
                resource_name=resource_name,
                resource_type=resource_type,
                detail=detail,
            )
        )


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _get_statements(doc: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(doc, dict):
        return []
    return [s for s in _as_list(doc.get("Statement")) if isinstance(s, dict)]


def _pretty_json(obj: Any) -> str:
    return json.dumps(obj, indent=2)


def _lower_condition_keys(statement: dict[str, Any]) -> dict[str, Any]:
    cond = statement.get("Condition")
    if not isinstance(cond, dict):
        return {}
    flattened: dict[str, Any] = {}
    for _, kv in cond.items():
        if isinstance(kv, dict):
            for k, v in kv.items():
                flattened[str(k).lower()] = v
    return flattened


def _is_wildcard_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        if any(str(item).strip() == "*" for item in _as_list(principal.get("AWS"))):
            return True
    return False


def _is_full_wildcard_action(action: str) -> bool:
    cleaned = action.strip()
    return cleaned in {"*", "*:*"}


def _has_narrow_source_ip(value: Any) -> bool:
    """Return True only if every aws:SourceIp CIDR is valid and sufficiently narrow."""
    cidrs = [str(v).strip() for v in _as_list(value)]
    if not cidrs:
        return False
    for raw in cidrs:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return False
        if net.version == 4 and net.prefixlen < 24:
            return False
        if net.version == 6 and net.prefixlen < 64:
            return False
    return True


def _action_matches(pattern: str, target: str) -> bool:
    pat = pattern.lower().strip()
    tgt = target.lower().strip()
    if pat in {"*", "*:*"}:
        return True
    return fnmatch.fnmatchcase(tgt, pat)


def _has_wildcard_resource(statement: dict[str, Any]) -> bool:
    return any(str(r).strip() == "*" for r in _as_list(statement.get("Resource")))


def _tf_slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_")
    return slug if slug and not slug[0].isdigit() else f"r_{slug}"


def _downgrade_severity(severity: str, steps: int = 1) -> str:
    levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    idx = levels.index(severity) if severity in levels else 0
    return levels[min(len(levels) - 1, idx + steps)]


def _extract_aws_principal_accounts(principal: Any) -> list[str]:
    accounts: list[str] = []
    if not isinstance(principal, dict):
        return accounts
    for raw in _as_list(principal.get("AWS")):
        s = str(raw).strip()
        if ACCOUNT_ID_RE.match(s):
            accounts.append(s)
        else:
            match = ARN_ACCOUNT_RE.match(s)
            if match:
                accounts.append(match.group(1))
    return sorted(set(accounts))


def _least_privilege_policy_template(account_id: str, subject_name: str) -> str:
    safe_bucket = f"arn:aws:s3:::<approved-bucket-for-{subject_name}>"
    return _pretty_json(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "ScopedReadAccess",
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": [safe_bucket, f"{safe_bucket}/*"],
                },
                {
                    "Sid": "ScopedKMSDecrypt",
                    "Effect": "Allow",
                    "Action": ["kms:Decrypt"],
                    "Resource": f"arn:aws:kms:<region>:{account_id}:key/<key-id>",
                },
            ],
        }
    )


def _s3_secure_bucket_policy_template(bucket_name: str, account_id: str) -> str:
    return _pretty_json(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "EnforceTLSOnly",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                },
                {
                    "Sid": "AllowAccountReadOnly",
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
                },
            ],
        }
    )


def _detach_policy_cli(
    principal_type: str,
    principal_name: str,
    policy_arn: str,
    policy_name: str,
    policy_kind: str,
) -> str:
    if principal_type == "IAM Role":
        flag, kind = "--role-name", "role"
    elif principal_type == "IAM Group":
        flag, kind = "--group-name", "group"
    else:
        flag, kind = "--user-name", "user"

    if policy_kind == "inline":
        return (
            "# Review before running in production\n"
            f"# 1. Back up current policy:\n"
            f"aws iam get-{kind}-policy {flag} {principal_name} --policy-name {policy_name} > backup-{policy_name}.json\n"
            f"# 2. Remove overly permissive inline policy:\n"
            f"aws iam delete-{kind}-policy {flag} {principal_name} --policy-name {policy_name}"
        )
    return (
        "# Review before running in production\n"
        f"# 1. Record current attachment for rollback:\n"
        f"#    aws iam attach-{kind}-policy {flag} {principal_name} --policy-arn {policy_arn}\n"
        f"# 2. Detach overly permissive managed policy:\n"
        f"aws iam detach-{kind}-policy {flag} {principal_name} --policy-arn {policy_arn}"
    )


def _terraform_detach_hint(principal_type: str, principal_name: str, policy_name: str) -> str:
    slug = _tf_slug(f"{principal_name}_{policy_name}")
    if principal_type == "IAM Role":
        attach_res, target_attr = "aws_iam_role_policy_attachment", "role"
    elif principal_type == "IAM Group":
        attach_res, target_attr = "aws_iam_group_policy_attachment", "group"
    else:
        attach_res, target_attr = "aws_iam_user_policy_attachment", "user"
    return (
        f'resource "aws_iam_policy" "scoped_{slug}" {{\n'
        f'  name   = "{policy_name}-scoped"\n'
        f'  policy = file("${{path.module}}/policies/{slug}.json")\n'
        "}\n\n"
        f'resource "{attach_res}" "scoped_{slug}" {{\n'
        f'  {target_attr}       = "{principal_name}"\n'
        f'  policy_arn = aws_iam_policy.scoped_{slug}.arn\n'
        "}"
    )


def _check_root_account(env: dict[str, Any], collector: _FindingCollector) -> None:
    root = env.get("root_account")
    if not isinstance(root, dict):
        return
    account_id = env.get("account_id", "unknown")
    root_arn = f"arn:aws:iam::{account_id}:root"

    mfa_enabled = root.get("mfa_enabled")
    if mfa_enabled is False:
        collector.add_finding(
            rule_id="IAM_ROOT_NO_MFA",
            title="Root account does not have MFA enabled",
            severity="CRITICAL",
            service="IAM",
            category="IAM Authentication",
            resource_type="Root Account",
            resource_name="root",
            resource_arn=root_arn,
            region="global",
            description=(
                "The AWS root account holds unrestricted control over every resource and billing "
                "setting. Without hardware or virtual MFA, a compromised password yields full account takeover."
            ),
            evidence=_pretty_json({"root_account": {"mfa_enabled": False}}),
            remediation_summary=(
                "Enable a FIDO2 security key (preferred) or virtual MFA device on root, store "
                "credentials in a vault, and avoid using root for daily operations."
            ),
            remediation_cli=(
                "# Configure MFA in AWS Console -> Account -> Security credentials.\n"
                "aws iam get-account-summary --query 'SummaryMap.AccountMFAEnabled'"
            ),
        )
    elif mfa_enabled is True:
        collector.add_pass(
            "IAM_ROOT_NO_MFA", "IAM", "IAM Authentication", "root", "Root Account", "Root account MFA is enabled."
        )

    access_keys_present = root.get("access_keys_present")
    if access_keys_present is True:
        collector.add_finding(
            rule_id="IAM_ROOT_ACCESS_KEYS",
            title="Active root account access key detected",
            severity="CRITICAL",
            service="IAM",
            category="IAM Credential Hygiene",
            resource_type="Root Account",
            resource_name="root",
            resource_arn=root_arn,
            region="global",
            description=(
                "Root access keys bypass IAM policies and SCPs and cannot be scoped down. "
                "A leaked key gives permanent programmatic administrator access."
            ),
            evidence=_pretty_json({"root_account": {"access_keys_present": True}}),
            remediation_summary=(
                "Delete all root access keys after migrating workloads to least-privilege IAM roles."
            ),
            remediation_cli=(
                "# Delete root access keys in AWS Console -> Security credentials -> Access keys.\n"
                "aws iam get-account-summary --query 'SummaryMap.AccountAccessKeysPresent'"
            ),
        )
    elif access_keys_present is False:
        collector.add_pass(
            "IAM_ROOT_ACCESS_KEYS", "IAM", "IAM Credential Hygiene", "root", "Root Account", "No root access keys exist."
        )


def _evaluate_policy_document(
    *,
    account_id: str,
    principal_type: str,
    principal_name: str,
    principal_arn: str,
    policy_name: str,
    policy_arn: str,
    policy_kind: str,
    document: dict[str, Any] | None,
    collector: _FindingCollector,
    permissions_boundary_arn: str = "",
) -> tuple[bool, bool, list[str], bool]:
    """Inspect a single IAM policy document.

    Returns (flagged, grants_admin_like, allow_actions, had_single_policy_passrole_finding).
    """
    flagged = False
    grants_admin_like = False
    single_policy_passrole = False
    all_allow_actions: list[str] = []

    boundary_note = (
        f" [Mitigated context: permissions boundary {permissions_boundary_arn} is attached — verify effective cap.]"
        if permissions_boundary_arn
        else ""
    )

    def maybe_cap(sev: str) -> str:
        return _downgrade_severity(sev, 1) if permissions_boundary_arn else sev

    if policy_arn.endswith(":policy/AdministratorAccess"):
        collector.add_finding(
            rule_id="IAM_WILDCARD_ADMIN",
            title="AdministratorAccess managed policy attached",
            severity=maybe_cap("CRITICAL"),
            service="IAM",
            category="IAM Least Privilege",
            resource_type=principal_type,
            resource_name=principal_name,
            resource_arn=principal_arn,
            region="global",
            description=(
                f"{principal_type} '{principal_name}' has AWS-managed AdministratorAccess attached, "
                f"granting full '*:*' permissions across all services.{boundary_note}"
            ),
            evidence=_pretty_json(
                {"policy_name": policy_name, "policy_arn": policy_arn, "attachment_type": policy_kind}
            ),
            remediation_summary=(
                "Detach AdministratorAccess and replace it with a customer-managed policy scoped "
                "to the exact actions and resource ARNs required."
            ),
            remediation_cli=_detach_policy_cli(principal_type, principal_name, policy_arn, policy_name, policy_kind),
            remediation_policy=_least_privilege_policy_template(account_id, principal_name),
            remediation_terraform=_terraform_detach_hint(principal_type, principal_name, policy_name),
        )
        return True, True, ["*"], False

    statements = _get_statements(document)
    if not statements:
        return False, False, [], False

    emitted_privesc_actions: set[str] = set()
    has_full_admin_stmt = False

    for stmt in statements:
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue

        actions = [str(a).strip() for a in _as_list(stmt.get("Action"))]
        not_actions = [str(a).strip() for a in _as_list(stmt.get("NotAction"))]
        has_not_resource = stmt.get("NotResource") is not None
        wildcard_resource = _has_wildcard_resource(stmt)

        all_allow_actions.extend(actions)

        # NotAction Allow bypass check
        if not_actions:
            flagged = True
            broad_res = wildcard_resource or has_not_resource
            if broad_res:
                grants_admin_like = True
            collector.add_finding(
                rule_id="IAM_NOTACTION_ALLOW",
                title="Overbroad Allow statement using NotAction",
                severity=maybe_cap("CRITICAL" if broad_res else "HIGH"),
                service="IAM",
                category="IAM Least Privilege",
                resource_type=principal_type,
                resource_name=principal_name,
                resource_arn=principal_arn,
                region="global",
                description=(
                    f"{policy_kind.capitalize()} policy '{policy_name}' allows every AWS action EXCEPT "
                    f"{', '.join(not_actions[:5])}. This pattern often grants near-administrator access "
                    f"and hides newly introduced AWS services.{boundary_note}"
                ),
                evidence=_pretty_json({"policy_name": policy_name, "statement": stmt}),
                remediation_summary=(
                    "Replace Allow + NotAction with an explicit Allow list of required actions. "
                    "Reserve NotAction strictly for Deny guardrail statements."
                ),
                remediation_cli=_detach_policy_cli(principal_type, principal_name, policy_arn, policy_name, policy_kind),
                remediation_policy=_least_privilege_policy_template(account_id, principal_name),
                remediation_terraform=_terraform_detach_hint(principal_type, principal_name, policy_name),
            )
            continue

        # NotResource Allow check
        if has_not_resource:
            flagged = True
            collector.add_finding(
                rule_id="IAM_NOTRESOURCE_ALLOW",
                title="Overbroad Allow statement using NotResource",
                severity=maybe_cap("HIGH"),
                service="IAM",
                category="IAM Least Privilege",
                resource_type=principal_type,
                resource_name=principal_name,
                resource_arn=principal_arn,
                region="global",
                description=(
                    f"{policy_kind.capitalize()} policy '{policy_name}' uses Allow with NotResource, "
                    "implicitly granting permissions on every resource not explicitly excluded "
                    f"(including newly created resources).{boundary_note}"
                ),
                evidence=_pretty_json({"policy_name": policy_name, "statement": stmt}),
                remediation_summary=(
                    "Replace Allow + NotResource with explicit Resource ARNs."
                ),
                remediation_cli=_detach_policy_cli(principal_type, principal_name, policy_arn, policy_name, policy_kind),
                remediation_policy=_least_privilege_policy_template(account_id, principal_name),
                remediation_terraform=_terraform_detach_hint(principal_type, principal_name, policy_name),
            )

        # Full wildcard admin (* or *:*)
        if any(_is_full_wildcard_action(a) for a in actions) and wildcard_resource:
            has_full_admin_stmt = True
            grants_admin_like = True
            flagged = True
            collector.add_finding(
                rule_id="IAM_WILDCARD_ADMIN",
                title="Over-permissioned wildcard '*:*' policy statement",
                severity=maybe_cap("CRITICAL"),
                service="IAM",
                category="IAM Least Privilege",
                resource_type=principal_type,
                resource_name=principal_name,
                resource_arn=principal_arn,
                region="global",
                description=(
                    f"{policy_kind.capitalize()} policy '{policy_name}' on {principal_type} "
                    f"'{principal_name}' allows full wildcard actions on Resource '*'.{boundary_note}"
                ),
                evidence=_pretty_json({"policy_name": policy_name, "statement": stmt}),
                remediation_summary=(
                    "Replace the wildcard statement with explicit service actions and resource ARNs "
                    "derived from IAM Access Analyzer / CloudTrail history."
                ),
                remediation_cli=_detach_policy_cli(principal_type, principal_name, policy_arn, policy_name, policy_kind),
                remediation_policy=_least_privilege_policy_template(account_id, principal_name),
                remediation_terraform=_terraform_detach_hint(principal_type, principal_name, policy_name),
            )
            continue

        # Service-level wildcards (e.g., iam:*, s3:*) on Resource "*"
        broad_service_actions = sorted(
            {
                a
                for a in actions
                if a.endswith(":*")
                and a.lower().startswith(SENSITIVE_SERVICE_PREFIXES)
                and wildcard_resource
            }
        )
        if broad_service_actions:
            flagged = True
            collector.add_finding(
                rule_id="IAM_WILDCARD_SERVICE_ACTION",
                title=f"Broad service wildcard ({', '.join(broad_service_actions)}) on '*'",
                severity=maybe_cap("HIGH"),
                service="IAM",
                category="IAM Least Privilege",
                resource_type=principal_type,
                resource_name=principal_name,
                resource_arn=principal_arn,
                region="global",
                description=(
                    f"Policy '{policy_name}' grants full service permissions "
                    f"({', '.join(broad_service_actions)}) across all resources ('*').{boundary_note}"
                ),
                evidence=_pretty_json(
                    {"policy_name": policy_name, "broad_actions": broad_service_actions, "statement": stmt}
                ),
                remediation_summary=(
                    "Replace service wildcards with only the exact read/write actions needed and "
                    "explicit Resource ARNs."
                ),
                remediation_cli=_detach_policy_cli(principal_type, principal_name, policy_arn, policy_name, policy_kind),
                remediation_policy=_least_privilege_policy_template(account_id, principal_name),
                remediation_terraform=_terraform_detach_hint(principal_type, principal_name, policy_name),
            )

        # Direct privilege escalation actions
        matched_privesc: list[str] = []
        for pattern in actions:
            for risky_action, reason in DIRECT_PRIVESC_ACTIONS.items():
                if _action_matches(pattern, risky_action) and risky_action not in emitted_privesc_actions:
                    matched_privesc.append(f"{risky_action} ({reason})")
                    emitted_privesc_actions.add(risky_action)

        if matched_privesc:
            flagged = True
            collector.add_finding(
                rule_id="IAM_PRIVILEGE_ESCALATION",
                title="IAM privilege escalation permissions detected",
                severity=maybe_cap("CRITICAL"),
                service="IAM",
                category="IAM Escalation Paths",
                resource_type=principal_type,
                resource_name=principal_name,
                resource_arn=principal_arn,
                region="global",
                description=(
                    f"Policy '{policy_name}' allows dangerous IAM mutation action(s): "
                    + "; ".join(matched_privesc[:4])
                    + (" ..." if len(matched_privesc) > 4 else "")
                    + boundary_note
                ),
                evidence=_pretty_json(
                    {"policy_name": policy_name, "escalation_actions": matched_privesc, "statement": stmt}
                ),
                remediation_summary=(
                    "Remove IAM mutation permissions from non-admin principals or enforce a strict "
                    "Permissions Boundary and explicit Resource ARNs."
                ),
                remediation_cli=_detach_policy_cli(principal_type, principal_name, policy_arn, policy_name, policy_kind),
                remediation_policy=_least_privilege_policy_template(account_id, principal_name),
                remediation_terraform=_terraform_detach_hint(principal_type, principal_name, policy_name),
            )

        # Unrestricted sts:AssumeRole on Resource "*"
        if wildcard_resource and any(_action_matches(a, "sts:assumerole") for a in actions):
            if "sts:assumerole" not in emitted_privesc_actions:
                emitted_privesc_actions.add("sts:assumerole")
                flagged = True
                collector.add_finding(
                    rule_id="IAM_UNRESTRICTED_ASSUME_ROLE",
                    title="Unrestricted sts:AssumeRole on Resource '*'",
                    severity=maybe_cap("HIGH"),
                    service="IAM",
                    category="IAM Escalation Paths",
                    resource_type=principal_type,
                    resource_name=principal_name,
                    resource_arn=principal_arn,
                    region="global",
                    description=(
                        f"Policy '{policy_name}' allows assuming any role matching its trust policy "
                        f"via Resource '*', enabling lateral movement.{boundary_note}"
                    ),
                    evidence=_pretty_json({"policy_name": policy_name, "statement": stmt}),
                    remediation_summary="Restrict Resource to explicit target role ARN(s).",
                    remediation_cli="# Replace Resource '*' with explicit target role ARNs in policy document.",
                    remediation_policy=_pretty_json(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": "sts:AssumeRole",
                                    "Resource": f"arn:aws:iam::{account_id}:role/<specific-target-role>",
                                }
                            ],
                        }
                    ),
                )

    # Single-policy iam:PassRole + compute execution check
    if not has_full_admin_stmt:
        has_passrole = any(_action_matches(a, "iam:passrole") for a in all_allow_actions)
        exec_hits = [
            tgt
            for tgt in PASSROLE_EXECUTION_ACTIONS
            if any(_action_matches(a, tgt) for a in all_allow_actions)
        ]
        if has_passrole and exec_hits:
            flagged = True
            single_policy_passrole = True
            collector.add_finding(
                rule_id="IAM_PASSROLE_PRIVILEGE_ESCALATION",
                title="iam:PassRole combined with workload creation permissions",
                severity=maybe_cap("CRITICAL"),
                service="IAM",
                category="IAM Escalation Paths",
                resource_type=principal_type,
                resource_name=principal_name,
                resource_arn=principal_arn,
                region="global",
                description=(
                    f"Policy '{policy_name}' grants iam:PassRole together with {', '.join(exec_hits)}. "
                    f"An attacker can launch compute bound to a privileged role and steal its credentials.{boundary_note}"
                ),
                evidence=_pretty_json({"policy_name": policy_name, "actions_detected": ["iam:PassRole", *exec_hits]}),
                remediation_summary=(
                    "Scope iam:PassRole to specific role ARNs and add an iam:PassedToService Condition."
                ),
                remediation_cli="# Update policy to constrain iam:PassRole with Condition iam:PassedToService.",
                remediation_policy=_pretty_json(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "iam:PassRole",
                                "Resource": f"arn:aws:iam::{account_id}:role/<specific-execution-role>",
                                "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
                            }
                        ],
                    }
                ),
            )

    return flagged, grants_admin_like, all_allow_actions, single_policy_passrole


def _check_cross_policy_passrole(
    *,
    account_id: str,
    principal_type: str,
    principal_name: str,
    principal_arn: str,
    combined_actions: list[str],
    sources: dict[str, list[str]],
    already_reported_single: bool,
    has_admin_like: bool,
    permissions_boundary_arn: str,
    collector: _FindingCollector,
) -> None:
    if already_reported_single or has_admin_like:
        return
    has_passrole = any(_action_matches(a, "iam:passrole") for a in combined_actions)
    exec_hits = [
        tgt
        for tgt in PASSROLE_EXECUTION_ACTIONS
        if any(_action_matches(a, tgt) for a in combined_actions)
    ]
    if not (has_passrole and exec_hits):
        return
    sev = _downgrade_severity("CRITICAL", 1) if permissions_boundary_arn else "CRITICAL"
    collector.add_finding(
        rule_id="IAM_CROSS_POLICY_PASSROLE_ESCALATION",
        title="Cross-policy iam:PassRole privilege escalation path",
        severity=sev,
        service="IAM",
        category="IAM Escalation Paths",
        resource_type=principal_type,
        resource_name=principal_name,
        resource_arn=principal_arn,
        region="global",
        description=(
            f"Across combined policies (including any inherited IAM group policies), {principal_type} "
            f"'{principal_name}' gains both iam:PassRole and {', '.join(exec_hits)}. "
            "No single policy looks dangerous alone, yet together they enable privilege escalation."
        ),
        evidence=_pretty_json({"policy_sources": sources, "effective_pair": ["iam:PassRole", *exec_hits]}),
        remediation_summary=(
            "Review all attached, inline, and group-inherited policies together. Scope iam:PassRole "
            "to explicit role ARNs and enforce iam:PassedToService."
        ),
        remediation_cli="# Audit combined effective permissions before removing PassRole or execution rights.",
    )


def _check_iam_groups(
    env: dict[str, Any], collector: _FindingCollector
) -> tuple[dict[str, list[str]], dict[str, bool], dict[str, dict[str, list[str]]]]:
    """Evaluate IAM groups and return maps for user inheritance aggregation."""
    account_id = str(env.get("account_id", ""))
    group_actions: dict[str, list[str]] = {}
    group_admin_like: dict[str, bool] = {}
    group_policy_sources: dict[str, dict[str, list[str]]] = {}

    for group in env.get("iam_groups", []):
        gname = group["group_name"]
        garn = group.get("arn", f"arn:aws:iam::{account_id}:group/{gname}")
        g_flagged = False
        g_admin = False
        g_actions: list[str] = []
        g_single_pr = False
        g_sources: dict[str, list[str]] = {}

        for pol in group.get("attached_policies", []):
            pname = pol.get("policy_name", "unnamed-policy")
            fl, adm, acts, spr = _evaluate_policy_document(
                account_id=account_id,
                principal_type="IAM Group",
                principal_name=gname,
                principal_arn=garn,
                policy_name=pname,
                policy_arn=pol.get("arn", ""),
                policy_kind="attached",
                document=pol.get("document"),
                collector=collector,
            )
            g_flagged = g_flagged or fl
            g_admin = g_admin or adm
            g_single_pr = g_single_pr or spr
            g_actions.extend(acts)
            g_sources[f"group:{gname}/attached:{pname}"] = acts

        for pol in group.get("inline_policies", []):
            pname = pol.get("policy_name", "unnamed-inline")
            fl, adm, acts, spr = _evaluate_policy_document(
                account_id=account_id,
                principal_type="IAM Group",
                principal_name=gname,
                principal_arn=garn,
                policy_name=pname,
                policy_arn="",
                policy_kind="inline",
                document=pol.get("document"),
                collector=collector,
            )
            g_flagged = g_flagged or fl
            g_admin = g_admin or adm
            g_single_pr = g_single_pr or spr
            g_actions.extend(acts)
            g_sources[f"group:{gname}/inline:{pname}"] = acts

        _check_cross_policy_passrole(
            account_id=account_id,
            principal_type="IAM Group",
            principal_name=gname,
            principal_arn=garn,
            combined_actions=g_actions,
            sources=g_sources,
            already_reported_single=g_single_pr,
            has_admin_like=g_admin,
            permissions_boundary_arn="",
            collector=collector,
        )

        if not g_flagged:
            collector.add_pass(
                "IAM_GROUP_LEAST_PRIVILEGE",
                "IAM",
                "IAM Least Privilege",
                gname,
                "IAM Group",
                "No wildcard admin, NotAction, or escalation policies detected on group.",
            )

        group_actions[gname] = g_actions
        group_admin_like[gname] = g_admin
        group_policy_sources[gname] = g_sources

    return group_actions, group_admin_like, group_policy_sources


def _check_iam_roles(env: dict[str, Any], collector: _FindingCollector) -> None:
    account_id = str(env.get("account_id", ""))
    for role in env.get("iam_roles", []):
        role_name = role["role_name"]
        role_arn = role.get("arn", f"arn:aws:iam::{account_id}:role/{role_name}")
        boundary_arn = str(role.get("permissions_boundary_arn") or "")
        trust_doc = role.get("assume_role_policy")

        trust_flagged = False
        for stmt in _get_statements(trust_doc):
            if str(stmt.get("Effect", "")).lower() != "allow":
                continue
            principal = stmt.get("Principal")
            cond_keys = set(_lower_condition_keys(stmt).keys())

            if _is_wildcard_principal(principal) and not (cond_keys & RESTRICTING_TRUST_CONDITION_KEYS):
                trust_flagged = True
                collector.add_finding(
                    rule_id="IAM_OPEN_TRUST_POLICY",
                    title="Role trust policy allows any principal ('*')",
                    severity="CRITICAL",
                    service="IAM",
                    category="IAM Trust Policy",
                    resource_type="IAM Role",
                    resource_name=role_name,
                    resource_arn=role_arn,
                    region="global",
                    description=(
                        f"IAM role '{role_name}' trusts Principal '*' without restricting conditions "
                        "(aws:PrincipalOrgID, aws:SourceArn, or sts:ExternalId)."
                    ),
                    evidence=_pretty_json(stmt),
                    remediation_summary=(
                        "Replace Principal '*' with the specific AWS account, service, or federated "
                        "OIDC provider ARN, and add a strict Condition block."
                    ),
                    remediation_cli=(
                        "# Review before running in production\n"
                        f"# 1. Back up current trust policy:\n"
                        f"aws iam get-role --role-name {role_name} --query 'Role.AssumeRolePolicyDocument' > backup-trust-{role_name}.json\n"
                        f"# 2. Apply scoped trust policy:\n"
                        f"aws iam update-assume-role-policy --role-name {role_name} --policy-document file://trust-policy-scoped.json"
                    ),
                    remediation_policy=_pretty_json(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                                    "Action": "sts:AssumeRole",
                                    "Condition": {"StringEquals": {"aws:PrincipalAccount": account_id}},
                                }
                            ],
                        }
                    ),
                )
            else:
                ext_accounts = [
                    acct
                    for acct in _extract_aws_principal_accounts(principal)
                    if account_id and acct != account_id
                ]
                if ext_accounts and not (cond_keys & {"sts:externalid", "aws:sourcearn", "aws:principalorgid"}):
                    trust_flagged = True
                    collector.add_finding(
                        rule_id="IAM_CROSS_ACCOUNT_NO_EXTERNAL_ID",
                        title="Cross-account role trust missing ExternalId condition",
                        severity="HIGH",
                        service="IAM",
                        category="IAM Trust Policy",
                        resource_type="IAM Role",
                        resource_name=role_name,
                        resource_arn=role_arn,
                        region="global",
                        description=(
                            f"IAM role '{role_name}' trusts external AWS account(s) {', '.join(ext_accounts)} "
                            "without sts:ExternalId, aws:SourceArn, or aws:PrincipalOrgID (confused-deputy risk)."
                        ),
                        evidence=_pretty_json(stmt),
                        remediation_summary=(
                            "Require a unique sts:ExternalId condition and scope Principal to a specific vendor role ARN."
                        ),
                        remediation_cli=(
                            "# Review before running in production\n"
                            f"aws iam get-role --role-name {role_name} --query 'Role.AssumeRolePolicyDocument' > backup-trust-{role_name}.json\n"
                            f"aws iam update-assume-role-policy --role-name {role_name} --policy-document file://trust-policy-external-id.json"
                        ),
                        remediation_policy=_pretty_json(
                            {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Principal": {"AWS": f"arn:aws:iam::{ext_accounts[0]}:role/<vendor-role>"},
                                        "Action": "sts:AssumeRole",
                                        "Condition": {"StringEquals": {"sts:ExternalId": "<unique-random-external-id>"}},
                                    }
                                ],
                            }
                        ),
                    )

        if not trust_flagged:
            collector.add_pass(
                "IAM_TRUST_POLICY_SCOPED",
                "IAM",
                "IAM Trust Policy",
                role_name,
                "IAM Role",
                "Trust policy restricts principals appropriately.",
            )

        role_flagged = False
        role_admin = False
        role_single_pr = False
        combined_actions: list[str] = []
        policy_sources: dict[str, list[str]] = {}
        seen_policies: set[str] = set()

        for pol in role.get("attached_policies", []):
            pol_key = f"attached:{pol.get('arn', pol.get('policy_name', ''))}"
            if pol_key in seen_policies:
                continue
            seen_policies.add(pol_key)
            pname = pol.get("policy_name", "unnamed-policy")
            fl, adm, acts, spr = _evaluate_policy_document(
                account_id=account_id,
                principal_type="IAM Role",
                principal_name=role_name,
                principal_arn=role_arn,
                policy_name=pname,
                policy_arn=pol.get("arn", ""),
                policy_kind="attached",
                document=pol.get("document"),
                collector=collector,
                permissions_boundary_arn=boundary_arn,
            )
            role_flagged = role_flagged or fl
            role_admin = role_admin or adm
            role_single_pr = role_single_pr or spr
            combined_actions.extend(acts)
            policy_sources[f"attached:{pname}"] = acts

        for pol in role.get("inline_policies", []):
            pname = pol.get("policy_name", "unnamed-inline")
            fl, adm, acts, spr = _evaluate_policy_document(
                account_id=account_id,
                principal_type="IAM Role",
                principal_name=role_name,
                principal_arn=role_arn,
                policy_name=pname,
                policy_arn="",
                policy_kind="inline",
                document=pol.get("document"),
                collector=collector,
                permissions_boundary_arn=boundary_arn,
            )
            role_flagged = role_flagged or fl
            role_admin = role_admin or adm
            role_single_pr = role_single_pr or spr
            combined_actions.extend(acts)
            policy_sources[f"inline:{pname}"] = acts

        _check_cross_policy_passrole(
            account_id=account_id,
            principal_type="IAM Role",
            principal_name=role_name,
            principal_arn=role_arn,
            combined_actions=combined_actions,
            sources=policy_sources,
            already_reported_single=role_single_pr,
            has_admin_like=role_admin,
            permissions_boundary_arn=boundary_arn,
            collector=collector,
        )

        if not role_flagged:
            collector.add_pass(
                "IAM_ROLE_LEAST_PRIVILEGE",
                "IAM",
                "IAM Least Privilege",
                role_name,
                "IAM Role",
                "No wildcard admin, NotAction, or escalation policies detected on role.",
            )


def _check_iam_users(
    env: dict[str, Any],
    collector: _FindingCollector,
    group_actions: dict[str, list[str]],
    group_admin_like: dict[str, bool],
    group_policy_sources: dict[str, dict[str, list[str]]],
) -> None:
    account_id = str(env.get("account_id", ""))
    for user in env.get("iam_users", []):
        user_name = user["user_name"]
        user_arn = user.get("arn", f"arn:aws:iam::{account_id}:user/{user_name}")
        boundary_arn = str(user.get("permissions_boundary_arn") or "")
        has_console = bool(user.get("has_console_access", False))
        mfa_enabled = bool(user.get("mfa_enabled", False))
        groups = [str(g) for g in user.get("groups", [])]

        if has_console and not mfa_enabled:
            collector.add_finding(
                rule_id="IAM_USER_NO_MFA",
                title="Console IAM user missing MFA",
                severity="HIGH",
                service="IAM",
                category="IAM Authentication",
                resource_type="IAM User",
                resource_name=user_name,
                resource_arn=user_arn,
                region="global",
                description=(
                    f"IAM user '{user_name}' has Console password access without MFA enabled, "
                    "increasing account takeover risk."
                ),
                evidence=_pretty_json({"user_name": user_name, "has_console_access": True, "mfa_enabled": False}),
                remediation_summary=(
                    "Require MFA registration (or migrate to IAM Identity Center SSO) and enforce "
                    "a conditional Deny policy when aws:MultiFactorAuthPresent is false."
                ),
                remediation_cli=(
                    "# Review before running in production\n"
                    f"aws iam enable-mfa-device --user-name {user_name} "
                    "--serial-number <mfa-arn> --authentication-code1 <code1> --authentication-code2 <code2>"
                ),
                remediation_policy=_pretty_json(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "DenyAllExceptListedIfNoMFA",
                                "Effect": "Deny",
                                "NotAction": [
                                    "iam:CreateVirtualMFADevice",
                                    "iam:EnableMFADevice",
                                    "iam:GetUser",
                                    "iam:ListMFADevices",
                                    "iam:ChangePassword",
                                ],
                                "Resource": "*",
                                "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
                            }
                        ],
                    }
                ),
            )
        elif has_console and mfa_enabled:
            collector.add_pass(
                "IAM_USER_NO_MFA", "IAM", "IAM Authentication", user_name, "IAM User", "Console user has MFA enabled."
            )

        active_keys = [k for k in user.get("access_keys", []) if str(k.get("status", "")).lower() == "active"]
        stale_key_found = False
        for key in active_keys:
            age_days = int(key.get("age_days", 0))
            key_id = key.get("access_key_id", "UNKNOWN")
            if age_days >= 90:
                stale_key_found = True
                sev = "HIGH" if age_days >= 180 else "MEDIUM"
                last_used_info = ""
                if "last_used_days" in key:
                    lud = key.get("last_used_days")
                    last_used_info = f" Last used: {lud} days ago." if lud is not None else " Last used: never."
                collector.add_finding(
                    rule_id="IAM_OLD_ACCESS_KEY",
                    title=f"Active access key older than 90 days ({age_days} days)",
                    severity=sev,
                    service="IAM",
                    category="IAM Credential Hygiene",
                    resource_type="IAM User",
                    resource_name=user_name,
                    resource_arn=user_arn,
                    region="global",
                    description=(
                        f"Active access key {key_id} for user '{user_name}' is {age_days} days old "
                        f"(exceeds 90-day rotation guideline).{last_used_info}"
                    ),
                    evidence=_pretty_json(key),
                    remediation_summary=(
                        "Rotate the access key (or migrate workloads to IAM roles / OIDC). Verify last-used "
                        "service before deactivating and deleting."
                    ),
                    remediation_cli=(
                        "# Review before running in production\n"
                        f"aws iam get-access-key-last-used --access-key-id {key_id}\n"
                        f"aws iam update-access-key --user-name {user_name} --access-key-id {key_id} --status Inactive\n"
                        f"# After confirming no errors:\n"
                        f"aws iam delete-access-key --user-name {user_name} --access-key-id {key_id}"
                    ),
                )
        if active_keys and not stale_key_found:
            collector.add_pass(
                "IAM_OLD_ACCESS_KEY",
                "IAM",
                "IAM Credential Hygiene",
                user_name,
                "IAM User",
                "All active access keys are within the 90-day rotation window.",
            )

        if len(active_keys) > 1:
            collector.add_finding(
                rule_id="IAM_MULTIPLE_ACTIVE_KEYS",
                title=f"User has {len(active_keys)} active access keys simultaneously",
                severity="LOW",
                service="IAM",
                category="IAM Credential Hygiene",
                resource_type="IAM User",
                resource_name=user_name,
                resource_arn=user_arn,
                region="global",
                description=(
                    f"IAM user '{user_name}' has {len(active_keys)} active access keys simultaneously, "
                    "increasing credential sprawl."
                ),
                evidence=_pretty_json({"active_keys": active_keys}),
                remediation_summary="Keep only one active key per user outside short rotation windows.",
                remediation_cli=(
                    f"aws iam get-access-key-last-used --access-key-id {active_keys[0].get('access_key_id', '<key-id>')}\n"
                    f"aws iam update-access-key --user-name {user_name} "
                    f"--access-key-id {active_keys[0].get('access_key_id', '<key-id>')} --status Inactive"
                ),
            )

        attached_policies = user.get("attached_policies", [])
        inline_policies = user.get("inline_policies", [])
        if attached_policies or inline_policies:
            collector.add_finding(
                rule_id="IAM_USER_DIRECT_POLICY",
                title="Permissions attached directly to IAM user",
                severity="MEDIUM",
                service="IAM",
                category="IAM Least Privilege",
                resource_type="IAM User",
                resource_name=user_name,
                resource_arn=user_arn,
                region="global",
                description=(
                    f"IAM user '{user_name}' has {len(attached_policies)} managed and "
                    f"{len(inline_policies)} inline policy/policies attached directly instead of "
                    "inheriting access from an IAM group or role."
                ),
                evidence=_pretty_json(
                    {
                        "attached_policies": [p.get("policy_name") for p in attached_policies],
                        "inline_policies": [p.get("policy_name") for p in inline_policies],
                    }
                ),
                remediation_summary=(
                    "Move permissions into role-based IAM groups (or IAM Identity Center) and remove direct attachments."
                ),
                remediation_cli=(
                    f"aws iam add-user-to-group --user-name {user_name} --group-name <target-group>"
                ),
            )
        else:
            collector.add_pass(
                "IAM_USER_DIRECT_POLICY",
                "IAM",
                "IAM Least Privilege",
                user_name,
                "IAM User",
                "User inherits permissions via groups rather than direct policies.",
            )

        # Evaluate direct policies AND aggregate with inherited group policies
        user_admin = False
        user_single_pr = False
        combined_actions: list[str] = []
        policy_sources: dict[str, list[str]] = {}

        for pol in attached_policies:
            pname = pol.get("policy_name", "unnamed-policy")
            _, adm, acts, spr = _evaluate_policy_document(
                account_id=account_id,
                principal_type="IAM User",
                principal_name=user_name,
                principal_arn=user_arn,
                policy_name=pname,
                policy_arn=pol.get("arn", ""),
                policy_kind="attached",
                document=pol.get("document"),
                collector=collector,
                permissions_boundary_arn=boundary_arn,
            )
            user_admin = user_admin or adm
            user_single_pr = user_single_pr or spr
            combined_actions.extend(acts)
            policy_sources[f"attached:{pname}"] = acts

        for pol in inline_policies:
            pname = pol.get("policy_name", "unnamed-inline")
            _, adm, acts, spr = _evaluate_policy_document(
                account_id=account_id,
                principal_type="IAM User",
                principal_name=user_name,
                principal_arn=user_arn,
                policy_name=pname,
                policy_arn="",
                policy_kind="inline",
                document=pol.get("document"),
                collector=collector,
                permissions_boundary_arn=boundary_arn,
            )
            user_admin = user_admin or adm
            user_single_pr = user_single_pr or spr
            combined_actions.extend(acts)
            policy_sources[f"inline:{pname}"] = acts

        risky_groups = []
        for gname in groups:
            combined_actions.extend(group_actions.get(gname, []))
            policy_sources.update(group_policy_sources.get(gname, {}))
            if group_admin_like.get(gname):
                risky_groups.append(gname)

        if risky_groups:
            user_admin = True
            sev = _downgrade_severity("HIGH", 1) if boundary_arn else "HIGH"
            collector.add_finding(
                rule_id="IAM_USER_INHERITED_ADMIN_GROUP",
                title=f"User inherits admin-like access from group(s): {', '.join(risky_groups)}",
                severity=sev,
                service="IAM",
                category="IAM Escalation Paths",
                resource_type="IAM User",
                resource_name=user_name,
                resource_arn=user_arn,
                region="global",
                description=(
                    f"IAM user '{user_name}' is a member of over-privileged group(s) "
                    f"{', '.join(risky_groups)} granting wildcard admin or broad NotAction access."
                ),
                evidence=_pretty_json({"user_name": user_name, "risky_groups": risky_groups}),
                remediation_summary=(
                    "Scope down the offending IAM group policy or remove this user from the group "
                    "if they do not require elevated privileges."
                ),
                remediation_cli="\n".join(
                    [
                        "# Review before running in production",
                        *[
                            f"aws iam remove-user-from-group --user-name {user_name} --group-name {g}"
                            for g in risky_groups
                        ],
                    ]
                ),
            )

        _check_cross_policy_passrole(
            account_id=account_id,
            principal_type="IAM User",
            principal_name=user_name,
            principal_arn=user_arn,
            combined_actions=combined_actions,
            sources=policy_sources,
            already_reported_single=user_single_pr,
            has_admin_like=user_admin,
            permissions_boundary_arn=boundary_arn,
            collector=collector,
        )


def _check_s3_buckets(env: dict[str, Any], collector: _FindingCollector) -> None:
    account_id = str(env.get("account_id", "123456789012"))

    # Account-level S3 Public Access Block check
    account_pab_enabled = False
    if "account_s3_public_access_block" in env:
        acct_pab = env.get("account_s3_public_access_block")
        disabled = [f for f in PAB_FLAGS if not isinstance(acct_pab, dict) or not acct_pab.get(f, False)]
        if disabled:
            collector.add_finding(
                rule_id="S3_ACCOUNT_PAB_DISABLED",
                title="Account-level S3 Public Access Block not fully enabled",
                severity="HIGH",
                service="S3",
                category="S3 Public Access",
                resource_type="AWS Account",
                resource_name=f"account:{account_id}",
                resource_arn=f"arn:aws:s3control::{account_id}:account",
                region="global",
                description=(
                    f"Account-level S3 Public Access Block is missing or disabled for flag(s): "
                    f"{', '.join(disabled)}. Without this guardrail, any misconfigured bucket can expose data publicly."
                ),
                evidence=_pretty_json({"account_s3_public_access_block": acct_pab}),
                remediation_summary=(
                    "Enable all four account-level S3 Public Access Block flags unless this account "
                    "intentionally hosts public S3 buckets."
                ),
                remediation_cli=(
                    "# Review before running in production\n"
                    f"aws s3control put-public-access-block --account-id {account_id} "
                    "--public-access-block-configuration "
                    '"BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"'
                ),
            )
        else:
            account_pab_enabled = True
            collector.add_pass(
                "S3_ACCOUNT_PAB_DISABLED",
                "S3",
                "S3 Public Access",
                f"account:{account_id}",
                "AWS Account",
                "Account-level S3 Public Access Block is fully enabled.",
            )

    for bucket in env.get("s3_buckets", []):
        name = bucket["name"]
        region = bucket.get("region") or env.get("region", "us-east-1")
        arn = f"arn:aws:s3:::{name}"
        slug = _tf_slug(name)

        # 1. Bucket-level Public Access Block (downgraded to LOW if account-level PAB protects it!)
        pab = bucket.get("public_access_block")
        disabled_flags = [flag for flag in PAB_FLAGS if not isinstance(pab, dict) or not pab.get(flag, False)]
        if disabled_flags:
            sev = "LOW" if account_pab_enabled else "HIGH"
            mitigation = (
                " Currently mitigated by account-level Public Access Block (defense-in-depth finding)."
                if account_pab_enabled
                else ""
            )
            collector.add_finding(
                rule_id="S3_PUBLIC_ACCESS_BLOCK_DISABLED",
                title="S3 Public Access Block not fully enabled",
                severity=sev,
                service="S3",
                category="S3 Public Access",
                resource_type="S3 Bucket",
                resource_name=name,
                resource_arn=arn,
                region=region,
                description=(
                    f"Bucket '{name}' has disabled or missing Public Access Block flag(s): "
                    f"{', '.join(disabled_flags)}.{mitigation}"
                ),
                evidence=_pretty_json({"public_access_block": pab, "account_pab_enabled": account_pab_enabled}),
                remediation_summary="Enable all four S3 Public Access Block settings on the bucket.",
                remediation_cli=(
                    "# Review before running in production\n"
                    f"aws s3api put-public-access-block --bucket {name} "
                    "--public-access-block-configuration "
                    '"BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"'
                ),
                remediation_terraform=(
                    f'resource "aws_s3_bucket_public_access_block" "{slug}" {{\n'
                    f'  bucket                  = "{name}"\n'
                    "  block_public_acls       = true\n"
                    "  block_public_policy     = true\n"
                    "  ignore_public_acls      = true\n"
                    "  restrict_public_buckets = true\n"
                    "}"
                ),
            )
        else:
            collector.add_pass(
                "S3_PUBLIC_ACCESS_BLOCK_DISABLED",
                "S3",
                "S3 Public Access",
                name,
                "S3 Bucket",
                "All four Public Access Block settings are enabled.",
            )

        # 2. Public ACL grants
        public_grants = [
            {"grantee": PUBLIC_ACL_URIS[str(g.get("grantee_uri", "")).strip()], "permission": g.get("permission", "UNKNOWN")}
            for g in bucket.get("acl_grants", [])
            if str(g.get("grantee_uri", "")).strip() in PUBLIC_ACL_URIS
        ]
        if public_grants:
            collector.add_finding(
                rule_id="S3_PUBLIC_ACL",
                title="S3 bucket ACL grants public access",
                severity="CRITICAL",
                service="S3",
                category="S3 Public Access",
                resource_type="S3 Bucket",
                resource_name=name,
                resource_arn=arn,
                region=region,
                description=(
                    f"Bucket '{name}' ACL exposes data or metadata to public group(s): "
                    + ", ".join(f"{g['grantee']} ({g['permission']})" for g in public_grants)
                ),
                evidence=_pretty_json({"public_acl_grants": public_grants}),
                remediation_summary=(
                    "Set the bucket ACL to private and switch Object Ownership to BucketOwnerEnforced."
                ),
                remediation_cli=(
                    "# Review before running in production\n"
                    f"aws s3api get-bucket-acl --bucket {name} > backup-acl-{name}.json\n"
                    f"aws s3api put-bucket-acl --bucket {name} --acl private\n"
                    f"aws s3api put-bucket-ownership-controls --bucket {name} "
                    '--ownership-controls "Rules=[{ObjectOwnership=BucketOwnerEnforced}]"'
                ),
                remediation_terraform=(
                    f'resource "aws_s3_bucket_ownership_controls" "{slug}" {{\n'
                    f'  bucket = "{name}"\n'
                    "  rule {\n"
                    '    object_ownership = "BucketOwnerEnforced"\n'
                    "  }\n"
                    "}"
                ),
            )
        else:
            collector.add_pass("S3_PUBLIC_ACL", "S3", "S3 Public Access", name, "S3 Bucket", "No public ACL grants detected.")

        # 3. Bucket policy: wildcard Principal, NotPrincipal, and external cross-account principals
        policy_doc = bucket.get("bucket_policy")
        public_policy_stmts = []
        cross_account_stmts = []
        for stmt in _get_statements(policy_doc):
            if str(stmt.get("Effect", "")).lower() != "allow":
                continue
            cond_map = _lower_condition_keys(stmt)
            restricted = bool(set(cond_map.keys()) & RESTRICTING_BUCKET_CONDITION_KEYS)
            if not restricted and "aws:sourceip" in cond_map:
                restricted = _has_narrow_source_ip(cond_map["aws:sourceip"])

            if stmt.get("NotPrincipal") is not None or _is_wildcard_principal(stmt.get("Principal")):
                if not restricted:
                    public_policy_stmts.append(stmt)
            else:
                ext_accts = [
                    acct for acct in _extract_aws_principal_accounts(stmt.get("Principal")) if account_id and acct != account_id
                ]
                if ext_accts and not restricted:
                    cross_account_stmts.append({"external_accounts": ext_accts, "statement": stmt})

        if public_policy_stmts:
            collector.add_finding(
                rule_id="S3_PUBLIC_BUCKET_POLICY",
                title="S3 bucket policy allows public Principal '*' / NotPrincipal",
                severity="CRITICAL",
                service="S3",
                category="S3 Public Access",
                resource_type="S3 Bucket",
                resource_name=name,
                resource_arn=arn,
                region=region,
                description=(
                    f"Bucket '{name}' has an Allow policy statement targeting Principal '*' or NotPrincipal "
                    "without valid org, VPC, ARN, or narrow CIDR (>= /24 IPv4, >= /64 IPv6) restrictions."
                ),
                evidence=_pretty_json({"statements": public_policy_stmts}),
                remediation_summary=(
                    "Replace the wildcard Allow policy with explicit principals or VPC endpoint conditions, "
                    "and enforce TLS-only traffic via Deny aws:SecureTransport=false."
                ),
                remediation_cli=(
                    "# Review before running in production\n"
                    f"aws s3api get-bucket-policy --bucket {name} --query Policy --output text > backup-policy-{name}.json\n"
                    f"aws s3api put-bucket-policy --bucket {name} --policy file://bucket-policy-private.json"
                ),
                remediation_policy=_s3_secure_bucket_policy_template(name, account_id),
                remediation_terraform=(
                    f'resource "aws_s3_bucket_policy" "{slug}" {{\n'
                    f'  bucket = "{name}"\n'
                    f'  policy = file("${{path.module}}/policies/{name}.json")\n'
                    "}"
                ),
            )
        else:
            collector.add_pass(
                "S3_PUBLIC_BUCKET_POLICY",
                "S3",
                "S3 Public Access",
                name,
                "S3 Bucket",
                "Bucket policy does not grant unrestricted public access.",
            )

        if cross_account_stmts:
            collector.add_finding(
                rule_id="S3_CROSS_ACCOUNT_BUCKET_POLICY",
                title="S3 bucket policy grants unrestricted cross-account access",
                severity="HIGH",
                service="S3",
                category="S3 Public Access",
                resource_type="S3 Bucket",
                resource_name=name,
                resource_arn=arn,
                region=region,
                description=(
                    f"Bucket '{name}' allows external AWS account(s) without aws:PrincipalOrgID, "
                    "VPC endpoint, or SourceArn restrictions."
                ),
                evidence=_pretty_json({"cross_account_statements": cross_account_stmts}),
                remediation_summary=(
                    "Verify the external account is trusted, scope Principal to a specific role ARN "
                    "rather than account root, and restrict Actions to least privilege."
                ),
                remediation_cli=(
                    f"aws s3api get-bucket-policy --bucket {name} --query Policy --output text > backup-policy-{name}.json"
                ),
            )

        # 4. Default encryption (accurate post-2023 SSE-S3 governance wording)
        if not bucket.get("encryption_enabled", False):
            collector.add_finding(
                rule_id="S3_NO_DEFAULT_ENCRYPTION",
                title="Explicit S3 default encryption configuration missing",
                severity="MEDIUM",
                service="S3",
                category="S3 Data Protection",
                resource_type="S3 Bucket",
                resource_name=name,
                resource_arn=arn,
                region=region,
                description=(
                    f"Bucket '{name}' lacks an explicit encryption config. While AWS encrypts new "
                    "objects with SSE-S3 by default since Jan 2023, explicit SSE-KMS configuration "
                    "is recommended for compliance, customer-managed keys, and audit trails."
                ),
                evidence=_pretty_json({"encryption_enabled": False, "encryption_algorithm": None}),
                remediation_summary="Explicitly configure default SSE-KMS (preferred) or AES256 with Bucket Key enabled.",
                remediation_cli=(
                    f"aws s3api put-bucket-encryption --bucket {name} "
                    "--server-side-encryption-configuration "
                    '\'{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BucketKeyEnabled":true}]}\''
                ),
            )
        else:
            collector.add_pass(
                "S3_NO_DEFAULT_ENCRYPTION",
                "S3",
                "S3 Data Protection",
                name,
                "S3 Bucket",
                f"Explicit default encryption enabled ({bucket.get('encryption_algorithm') or 'configured'}).",
            )

        # 5. Versioning
        if not bucket.get("versioning_enabled", False):
            collector.add_finding(
                rule_id="S3_NO_VERSIONING",
                title="S3 bucket versioning disabled",
                severity="LOW",
                service="S3",
                category="S3 Data Protection",
                resource_type="S3 Bucket",
                resource_name=name,
                resource_arn=arn,
                region=region,
                description=(
                    f"Bucket '{name}' has versioning disabled, making accidental overwrites or "
                    "ransomware deletions harder to recover."
                ),
                evidence=_pretty_json({"versioning_enabled": False}),
                remediation_summary="Enable versioning and attach lifecycle rules for noncurrent versions.",
                remediation_cli=f"aws s3api put-bucket-versioning --bucket {name} --versioning-configuration Status=Enabled",
            )
        else:
            collector.add_pass(
                "S3_NO_VERSIONING", "S3", "S3 Data Protection", name, "S3 Bucket", "Bucket versioning is enabled."
            )

        # 6. Logging
        if not bucket.get("logging_enabled", False):
            collector.add_finding(
                rule_id="S3_NO_LOGGING",
                title="S3 server access logging disabled",
                severity="LOW",
                service="S3",
                category="S3 Monitoring",
                resource_type="S3 Bucket",
                resource_name=name,
                resource_arn=arn,
                region=region,
                description=(
                    f"Bucket '{name}' does not emit server access logs, limiting forensic visibility "
                    "into unauthorized object access."
                ),
                evidence=_pretty_json({"logging_enabled": False}),
                remediation_summary=(
                    "Enable S3 server access logging to a central log bucket or enable CloudTrail S3 data events."
                ),
                remediation_cli=(
                    f"aws s3api put-bucket-logging --bucket {name} "
                    "--bucket-logging-status "
                    '\'{"LoggingEnabled":{"TargetBucket":"<central-logs-bucket>","TargetPrefix":"s3/'
                    + name
                    + '/"}}\''
                ),
            )
        else:
            collector.add_pass(
                "S3_NO_LOGGING", "S3", "S3 Monitoring", name, "S3 Bucket", "Server access logging is enabled."
            )


def _check_cloudtrail(env: dict[str, Any], collector: _FindingCollector) -> None:
    if "cloudtrail_trails" not in env:
        return
    account_id = str(env.get("account_id", "unknown"))
    region = str(env.get("region", "us-east-1"))
    trails = env.get("cloudtrail_trails") or []

    active_multi_region = [t for t in trails if t.get("is_logging") and t.get("is_multi_region")]
    if not active_multi_region:
        collector.add_finding(
            rule_id="CLOUDTRAIL_NO_MULTI_REGION",
            title="No active multi-region CloudTrail trail enabled",
            severity="HIGH",
            service="CloudTrail",
            category="Audit & Detection",
            resource_type="CloudTrail",
            resource_name=f"account:{account_id}",
            resource_arn=f"arn:aws:cloudtrail:{region}:{account_id}:trail/*",
            region=region,
            description=(
                "No actively logging multi-region CloudTrail trail was found. Attacks launched in "
                "unused regions can go undetected and lack forensic audit records."
            ),
            evidence=_pretty_json({"trails": trails}),
            remediation_summary=(
                "Create or update an organizational/multi-region trail logging management events "
                "to a locked, encrypted S3 bucket with log file integrity validation."
            ),
            remediation_cli=(
                "# Review before running in production\n"
                "aws cloudtrail create-trail --name org-security-trail "
                "--s3-bucket-name <central-audit-logs-bucket> --is-multi-region-trail "
                "--enable-log-file-validation\n"
                "aws cloudtrail start-logging --name org-security-trail"
            ),
        )
        return

    collector.add_pass(
        "CLOUDTRAIL_NO_MULTI_REGION",
        "CloudTrail",
        "Audit & Detection",
        active_multi_region[0].get("name", "multi-region-trail"),
        "CloudTrail",
        "Active multi-region CloudTrail logging is enabled.",
    )

    validated = [t for t in active_multi_region if t.get("log_file_validation_enabled")]
    if not validated:
        tname = active_multi_region[0].get("name", "multi-region-trail")
        collector.add_finding(
            rule_id="CLOUDTRAIL_NO_LOG_VALIDATION",
            title="Multi-region CloudTrail missing log file validation",
            severity="MEDIUM",
            service="CloudTrail",
            category="Audit & Detection",
            resource_type="CloudTrail",
            resource_name=tname,
            resource_arn=active_multi_region[0].get("arn", f"arn:aws:cloudtrail:{region}:{account_id}:trail/{tname}"),
            region=active_multi_region[0].get("home_region", region),
            description=(
                f"CloudTrail trail '{tname}' does not have SHA-256 digest log file validation enabled, "
                "making tampering with audit logs harder to detect."
            ),
            evidence=_pretty_json(active_multi_region[0]),
            remediation_summary="Enable log file integrity validation on the multi-region trail.",
            remediation_cli=f"aws cloudtrail update-trail --name {tname} --enable-log-file-validation",
        )
    else:
        collector.add_pass(
            "CLOUDTRAIL_NO_LOG_VALIDATION",
            "CloudTrail",
            "Audit & Detection",
            validated[0].get("name", "multi-region-trail"),
            "CloudTrail",
            "CloudTrail log file integrity validation is enabled.",
        )


def _sg_reachability_context(sg: dict[str, Any]) -> tuple[str, int]:
    """Return (context_note, severity_downgrade_steps) based on ENI attachment & public IP."""
    eni_count = sg.get("attached_eni_count")
    public_ip = sg.get("public_ip_attached")
    if eni_count is not None and int(eni_count) == 0:
        return "[Unattached SG — 0 active ENIs; remove or tighten before reuse] ", 2
    if eni_count is not None and int(eni_count) > 0 and public_ip is False:
        return "[Attached ENI(s) have no direct public IP — verify ALB/NLB/NAT reachability] ", 1
    return "", 0


def _revoke_sg_cli(region: str, sg_id: str, protocol: str, port_spec: str | None, world_cidrs: list[str], low: int | None = None, high: int | None = None) -> str:
    lines = [
        "# Review before running in production",
        f"# 1. Back up current SG rules:\naws ec2 describe-security-groups --region {region} --group-ids {sg_id} > backup-{sg_id}.json",
        "# 2. Revoke overly broad ingress:",
    ]
    for cidr in world_cidrs:
        if protocol == "-1":
            if cidr == "0.0.0.0/0":
                lines.append(
                    f"aws ec2 revoke-security-group-ingress --region {region} --group-id {sg_id} --protocol all --cidr 0.0.0.0/0"
                )
            else:
                lines.append(
                    f"aws ec2 revoke-security-group-ingress --region {region} --group-id {sg_id} "
                    f"--ip-permissions 'IpProtocol=-1,Ipv6Ranges=[{{CidrIpv6={cidr}}}]'"
                )
        elif cidr == "0.0.0.0/0":
            lines.append(
                f"aws ec2 revoke-security-group-ingress --region {region} --group-id {sg_id} "
                f"--protocol {protocol} --port {port_spec} --cidr 0.0.0.0/0"
            )
        else:
            lines.append(
                f"aws ec2 revoke-security-group-ingress --region {region} --group-id {sg_id} "
                f"--ip-permissions 'IpProtocol={protocol},FromPort={low},ToPort={high},Ipv6Ranges=[{{CidrIpv6={cidr}}}]'"
            )
    return "\n".join(lines)


def _check_security_groups(env: dict[str, Any], collector: _FindingCollector) -> None:
    account_id = str(env.get("account_id", "123456789012"))
    for sg in env.get("security_groups", []):
        sg_id = sg["group_id"]
        sg_name = sg.get("group_name", sg_id)
        region = sg.get("region") or env.get("region", "us-east-1")
        arn = f"arn:aws:ec2:{region}:{account_id}:security-group/{sg_id}"
        ctx_note, downgrade_steps = _sg_reachability_context(sg)
        sg_flagged = False

        for rule in sg.get("ingress_rules", []):
            world_cidrs = [c for c in rule.get("cidrs", []) if str(c).strip() == "0.0.0.0/0"] + [
                c for c in rule.get("ipv6_cidrs", []) if str(c).strip() == "::/0"
            ]
            if not world_cidrs:
                continue

            protocol = str(rule.get("protocol", "")).lower()
            from_port = rule.get("from_port")
            to_port = rule.get("to_port")

            if protocol == "-1" or (from_port == 0 and to_port == 65535):
                sg_flagged = True
                collector.add_finding(
                    rule_id="SG_ALL_TRAFFIC_OPEN",
                    title="Security group allows all inbound traffic from internet",
                    severity=_downgrade_severity("CRITICAL", downgrade_steps),
                    service="EC2",
                    category="Network Exposure",
                    resource_type="Security Group",
                    resource_name=f"{sg_name} ({sg_id})",
                    resource_arn=arn,
                    region=region,
                    description=(
                        f"{ctx_note}Security group '{sg_name}' ({sg_id}) permits all protocols/ports from "
                        f"{', '.join(world_cidrs)}."
                    ),
                    evidence=_pretty_json(
                        {
                            "rule": rule,
                            "attached_eni_count": sg.get("attached_eni_count"),
                            "public_ip_attached": sg.get("public_ip_attached"),
                        }
                    ),
                    remediation_summary=(
                        "Remove the unrestricted ingress rule and allow only required application ports "
                        "from trusted CIDRs or referencing security groups."
                    ),
                    remediation_cli=_revoke_sg_cli(region, sg_id, "-1", None, world_cidrs),
                )
                continue

            if from_port is None or to_port is None:
                continue

            low, high = int(from_port), int(to_port)
            if low == high and low in (80, 443):
                continue

            port_spec = str(low) if low == high else f"{low}-{high}"
            exposed_admin = [f"{port} ({label})" for port, label in ADMIN_DB_PORTS.items() if low <= port <= high]
            if exposed_admin:
                sg_flagged = True
                collector.add_finding(
                    rule_id="SG_OPEN_ADMIN_PORT",
                    title=f"Sensitive port open to internet: {', '.join(exposed_admin)}",
                    severity=_downgrade_severity("CRITICAL", downgrade_steps),
                    service="EC2",
                    category="Network Exposure",
                    resource_type="Security Group",
                    resource_name=f"{sg_name} ({sg_id})",
                    resource_arn=arn,
                    region=region,
                    description=(
                        f"{ctx_note}Security group '{sg_name}' ({sg_id}) exposes {', '.join(exposed_admin)} "
                        f"to {', '.join(world_cidrs)}."
                    ),
                    evidence=_pretty_json(
                        {
                            "rule": rule,
                            "attached_eni_count": sg.get("attached_eni_count"),
                            "public_ip_attached": sg.get("public_ip_attached"),
                        }
                    ),
                    remediation_summary=(
                        "Revoke internet-wide access. Use SSM Session Manager or VPN CIDR allowlists for "
                        "admin access, and isolate databases in private subnets."
                    ),
                    remediation_cli=_revoke_sg_cli(region, sg_id, protocol, port_spec, world_cidrs, low, high),
                )
            else:
                sg_flagged = True
                collector.add_finding(
                    rule_id="SG_OPEN_NON_WEB_PORT",
                    title=f"Non-web port {port_spec}/{protocol} open to internet",
                    severity=_downgrade_severity("MEDIUM", downgrade_steps),
                    service="EC2",
                    category="Network Exposure",
                    resource_type="Security Group",
                    resource_name=f"{sg_name} ({sg_id})",
                    resource_arn=arn,
                    region=region,
                    description=(
                        f"{ctx_note}Security group '{sg_name}' ({sg_id}) allows inbound {protocol} "
                        f"port {port_spec} from {', '.join(world_cidrs)}."
                    ),
                    evidence=_pretty_json(rule),
                    remediation_summary="Restrict ingress to known source IPs or referencing security groups.",
                    remediation_cli=_revoke_sg_cli(region, sg_id, protocol, port_spec, world_cidrs, low, high),
                )

        if not sg_flagged:
            collector.add_pass(
                "SG_NETWORK_EXPOSURE",
                "EC2",
                "Network Exposure",
                f"{sg_name} ({sg_id})",
                "Security Group",
                "No overly broad admin/database ingress rules exposed to the internet.",
            )


def evaluate_environment(env: dict[str, Any]) -> tuple[list[Finding], list[CheckResult]]:
    """Run all Cloud & IAM security checks against a normalized environment dict."""
    collector = _FindingCollector()
    _check_root_account(env, collector)
    group_actions, group_admin_like, group_policy_sources = _check_iam_groups(env, collector)
    _check_iam_roles(env, collector)
    _check_iam_users(env, collector, group_actions, group_admin_like, group_policy_sources)
    _check_s3_buckets(env, collector)
    _check_cloudtrail(env, collector)
    _check_security_groups(env, collector)

    findings = sorted(
        collector.findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.service, f.resource_name, f.rule_id),
    )
    service_seq: dict[str, int] = {}
    for finding in findings:
        seq = service_seq.get(finding.service, 0) + 1
        service_seq[finding.service] = seq
        finding.finding_id = f"{finding.service}-{seq:03d}"
    return findings, collector.passed


def compute_summary(findings: list[Finding], passed_checks: list[CheckResult]) -> dict[str, Any]:
    """Compute severity counts, normalized posture score (no early 0 saturation), and pass rate."""
    by_severity = {sev: 0 for sev in SEVERITY_ORDER}
    by_service: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_service[finding.service] = by_service.get(finding.service, 0) + 1

    weighted_risk = sum(SEVERITY_PENALTY.get(sev, 0) * count for sev, count in by_severity.items())
    score = 100 if weighted_risk == 0 else max(1, round(100 * math.exp(-weighted_risk / 80)))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"

    total_evaluated = len(findings) + len(passed_checks)
    pass_rate = round((len(passed_checks) / total_evaluated) * 100, 1) if total_evaluated else 100.0

    return {
        "total_findings": len(findings),
        "total_passed": len(passed_checks),
        "total_evaluated": total_evaluated,
        "pass_rate": pass_rate,
        "security_score": score,
        "weighted_risk_points": weighted_risk,
        "grade": grade,
        "penalty_formula": "round(100 * exp(-weighted_risk / 80)), weighted_risk = 12*C + 6*H + 3*M + 1*L",
        "by_severity": by_severity,
        "by_service": by_service,
    }
