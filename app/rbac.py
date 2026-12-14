"""Centralized Role-Based Access Control (RBAC) policy and access matrix analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AuditLog, LoginThrottle, RefreshToken, User


@dataclass(frozen=True)
class PermissionMeta:
    key: str
    domain: str
    label: str
    description: str


@dataclass(frozen=True)
class RolePolicy:
    role: str
    label: str
    scope: str
    summary: str
    data_boundary: str
    permissions: tuple[str, ...]
    restrictions: tuple[str, ...]


PERMISSION_CATALOG: tuple[PermissionMeta, ...] = (
    PermissionMeta("accounts:read_own", "Accounts", "View own accounts", "Read own balances, statements, and CSV exports"),
    PermissionMeta("accounts:read_branch", "Accounts", "Inspect branch accounts", "Search and view accounts in assigned branch"),
    PermissionMeta("accounts:read_all", "Accounts", "Inspect bank-wide accounts", "View customer account directory across all branches"),
    PermissionMeta("accounts:status", "Risk & Control", "Freeze / reactivate accounts", "Freeze, unfreeze, or close eligible customer accounts"),
    PermissionMeta("transfers:create", "Payments", "Initiate transfers & OTP", "Submit transfers and confirm high-risk OTP challenges"),
    PermissionMeta("payees:manage", "Payments", "Manage payees", "Add and remove saved beneficiaries"),
    PermissionMeta("cards:manage", "Cards", "Manage own cards", "Request, activate with PIN, and block own cards"),
    PermissionMeta("loans:apply_repay", "Credit", "Apply & repay loans", "Apply for personal/business loans and pay EMI installments"),
    PermissionMeta("loans:read_all", "Credit", "View loan portfolio", "Inspect bank-wide customer loans and schedules"),
    PermissionMeta("loans:decide", "Credit", "Approve / reject loans", "Make underwriting decisions on pending loan applications"),
    PermissionMeta("kyc:submit", "Identity", "Submit KYC", "Upload identity, address, and income KYC documents"),
    PermissionMeta("kyc:review", "Identity", "Review KYC queue", "Verify or reject customer KYC submissions and score risk"),
    PermissionMeta("teller:cash", "Branch Desk", "Cash deposits & withdrawals", "Post cash counter movements (₹50,000+ triggers manager hold)"),
    PermissionMeta("approvals:read", "Governance", "View approval queue", "Inspect pending and historical maker-checker approvals"),
    PermissionMeta("approvals:decide", "Governance", "Decide approvals", "Approve or reject queued high-value/risk transactions"),
    PermissionMeta("risk:read", "Risk & Control", "View risk monitor", "Inspect scored fraud/AML alerts and top factors"),
    PermissionMeta("risk:reverse", "Risk & Control", "Reverse posted transfers", "Post compensating reversal entries for disputed transactions"),
    PermissionMeta("audit:read_verify", "Audit & GL", "Read & verify audit log", "Inspect immutable audit entries and verify chain integrity"),
    PermissionMeta("ledger:read", "Audit & GL", "View general ledger", "Inspect Chart of Accounts and double-entry journals"),
    PermissionMeta("ledger:write", "Audit & GL", "Manage GL accounts & post", "Create Chart of Accounts heads and post journal batches"),
    PermissionMeta("ops:reconcile_read", "Operations", "View trial balance & EOD", "Inspect trial balance reconciliation and EOD snapshots"),
    PermissionMeta("ops:eod_run", "Operations", "Execute EOD & ops batch", "Trigger EOD reconciliation, outbox dispatch, and audit anchors"),
    PermissionMeta("admin:users", "Administration", "Manage users & sessions", "Modify user roles, suspend users, unlock logins, revoke sessions"),
    PermissionMeta("insights:financial", "Intelligence", "View financial insights", "Access scoped AI spending/flow insights and conversational Q&A"),
    PermissionMeta("rbac:analyze", "Administration", "Inspect RBAC matrix", "View cross-role access matrix and segregation-of-duties rules"),
    PermissionMeta("security:self", "Security", "Self security settings", "Change own password, configure 2FA authenticator, revoke own sessions"),
)

ROLE_POLICIES: dict[str, RolePolicy] = {
    "customer": RolePolicy(
        role="customer",
        label="Customer",
        scope="personal",
        summary="Retail self-service banking over own accounts, cards, loans, KYC, and personal insights.",
        data_boundary="Strictly isolated to accounts and records owned by the signed-in customer.",
        permissions=(
            "accounts:read_own",
            "transfers:create",
            "payees:manage",
            "cards:manage",
            "loans:apply_repay",
            "kyc:submit",
            "insights:financial",
            "security:self",
        ),
        restrictions=(
            "Cannot view other customers' accounts, branch pools, or audit logs.",
            "Transfers >= ₹2,00,000 or high risk step up to OTP or Manager approval.",
        ),
    ),
    "teller": RolePolicy(
        role="teller",
        label="Teller",
        scope="branch",
        summary="Branch counter operations: customer search, deposits/withdrawals, statements, and branch insights.",
        data_boundary="Scoped exclusively to non-internal customer accounts in the teller's assigned branch.",
        permissions=(
            "accounts:read_branch",
            "teller:cash",
            "insights:financial",
            "security:self",
        ),
        restrictions=(
            "Cash movements >= ₹50,000 require Branch Manager approval.",
            "Cannot freeze accounts, approve holds, review KYC, or access audit/admin tools.",
        ),
    ),
    "manager": RolePolicy(
        role="manager",
        label="Branch Manager",
        scope="branch",
        summary="Maker-checker approvals, branch risk intervention, loan underwriting, audit visibility, and branch insights.",
        data_boundary="Scoped to assigned branch accounts, approvals, and branch customer risk items.",
        permissions=(
            "accounts:read_branch",
            "accounts:status",
            "approvals:read",
            "approvals:decide",
            "loans:read_all",
            "loans:decide",
            "risk:read",
            "risk:reverse",
            "audit:read_verify",
            "insights:financial",
            "rbac:analyze",
            "security:self",
        ),
        restrictions=(
            "Enforced maker-checker: cannot approve transactions they requested.",
            "Cannot manage IAM users/roles or run GL/EOD system batches.",
        ),
    ),
    "compliance": RolePolicy(
        role="compliance",
        label="Compliance Officer",
        scope="enterprise",
        summary="Bank-wide AML surveillance, KYC queue review, account freezes, EOD reconciliation, and audit inspection.",
        data_boundary="Bank-wide financial & KYC read/intervention scope across all customer branches.",
        permissions=(
            "accounts:read_all",
            "accounts:status",
            "kyc:review",
            "loans:read_all",
            "approvals:read",
            "risk:read",
            "risk:reverse",
            "audit:read_verify",
            "ledger:read",
            "ops:reconcile_read",
            "ops:eod_run",
            "insights:financial",
            "rbac:analyze",
            "security:self",
        ),
        restrictions=(
            "Cannot post teller cash, create/modify IAM users, or decide queued branch transfers.",
        ),
    ),
    "auditor": RolePolicy(
        role="auditor",
        label="Auditor",
        scope="enterprise",
        summary="Independent read-only verification across audit trails, approvals, risk signals, GL journals, and reconciliation.",
        data_boundary="Bank-wide strictly read-only forensic inspection across all branches and records.",
        permissions=(
            "accounts:read_all",
            "approvals:read",
            "risk:read",
            "audit:read_verify",
            "ledger:read",
            "ops:reconcile_read",
            "insights:financial",
            "rbac:analyze",
            "security:self",
        ),
        restrictions=(
            "Zero write/mutation rights: cannot freeze accounts, reverse transfers, review KYC, or edit IAM.",
        ),
    ),
    "admin": RolePolicy(
        role="admin",
        label="Administrator",
        scope="platform",
        summary="Platform identity management (RBAC/sessions/lockouts), GL chart of accounts, ops batches, KYC & loan ops.",
        data_boundary="System, IAM, Ops & GL boundary; customer spending insights strictly blocked (403).",
        permissions=(
            "accounts:status",
            "loans:read_all",
            "loans:decide",
            "kyc:review",
            "audit:read_verify",
            "ledger:read",
            "ledger:write",
            "ops:reconcile_read",
            "ops:eod_run",
            "admin:users",
            "rbac:analyze",
            "security:self",
        ),
        restrictions=(
            "Privacy firewall: blocked (403) from customer financial insights and customer account balances.",
            "Cannot demote or suspend the last remaining active administrator.",
        ),
    ),
}

SEGREGATION_RULES: tuple[dict[str, str], ...] = (
    {
        "title": "Maker-Checker Approval Separation",
        "detail": "Tellers and customers cannot approve their own queued items; only a Branch Manager with a different user ID can authorize.",
    },
    {
        "title": "Admin Financial-Surveillance Firewall",
        "detail": "Administrators manage users, keys, GL, and Ops batches but receive 403 on customer spending insights and transaction search.",
    },
    {
        "title": "Auditor Read-Only Independence",
        "detail": "Auditors hold full read & integrity-verification visibility across audit logs, risk alerts, approvals, GL, and EOD runs without mutation rights.",
    },
    {
        "title": "Branch Tenant Isolation",
        "detail": "Teller and Branch Manager visibility is enforced server-side to customer accounts within their assigned branch ID.",
    },
)


_ROLE_RISK_TIER: dict[str, str] = {
    "customer": "low",
    "teller": "medium",
    "manager": "elevated",
    "compliance": "elevated",
    "auditor": "medium",
    "admin": "critical",
}

_SECURITY_ACTIONS = (
    "admin.role_changed",
    "admin.user_status_changed",
    "admin.sessions_revoked",
    "admin.login_unlocked",
    "auth.mfa_enabled",
    "auth.mfa_disabled",
)


def _compute_metrics(
    db: Session | None,
    *,
    user: User,
    policy: RolePolicy,
    can_view_full_matrix: bool,
) -> tuple[dict, dict[str, dict]]:
    total_catalog = max(1, len(PERMISSION_CATALOG))
    now = datetime.now(UTC)

    if db is None or not can_view_full_matrix:
        self_coverage = round((len(policy.permissions) / total_catalog) * 100, 1)
        self_sessions = 0
        if db is not None:
            self_sessions = int(
                db.scalar(
                    select(func.count(RefreshToken.id)).where(
                        RefreshToken.user_id == user.id,
                        RefreshToken.revoked_at.is_(None),
                        RefreshToken.expires_at > now,
                    )
                )
                or 0
            )
        summary = {
            "total_permissions": len(PERMISSION_CATALOG),
            "granted_permissions": len(policy.permissions),
            "privilege_coverage_pct": self_coverage,
            "active_sessions": self_sessions,
            "mfa_enrolled": bool(user.mfa_enrolled),
        }
        per_role = {
            policy.role: {
                "privilege_coverage_pct": self_coverage,
                "risk_tier": _ROLE_RISK_TIER.get(policy.role, "low"),
            }
        }
        return summary, per_role

    role_user_rows = db.execute(select(User.role, User.status, User.mfa_enrolled)).all()
    by_role_counts: dict[str, dict[str, int]] = {}
    total_users = 0
    active_users = 0
    mfa_users = 0
    staff_total = 0
    staff_mfa = 0

    for role_name, status, mfa_enrolled in role_user_rows:
        total_users += 1
        bucket = by_role_counts.setdefault(
            role_name, {"user_count": 0, "active_count": 0, "mfa_count": 0}
        )
        bucket["user_count"] += 1
        if status == "active":
            active_users += 1
            bucket["active_count"] += 1
        if mfa_enrolled:
            mfa_users += 1
            bucket["mfa_count"] += 1
        if role_name != "customer":
            staff_total += 1
            if mfa_enrolled:
                staff_mfa += 1

    session_rows = db.execute(
        select(User.role, func.count(RefreshToken.id))
        .join(User, RefreshToken.user_id == User.id)
        .where(RefreshToken.revoked_at.is_(None), RefreshToken.expires_at > now)
        .group_by(User.role)
    ).all()
    sessions_by_role = {role_name: int(cnt) for role_name, cnt in session_rows}
    total_sessions = sum(sessions_by_role.values())

    locked_accounts = int(
        db.scalar(
            select(func.count(LoginThrottle.id)).where(
                LoginThrottle.locked_until.is_not(None),
                LoginThrottle.locked_until > now,
            )
        )
        or 0
    )

    since_7d = now - timedelta(days=7)
    since_30d = now - timedelta(days=30)
    audit_7d_rows = db.execute(
        select(AuditLog.actor_role, func.count(AuditLog.id))
        .where(AuditLog.occurred_at >= since_7d)
        .group_by(AuditLog.actor_role)
    ).all()
    events_7d_by_role = {role_name: int(cnt) for role_name, cnt in audit_7d_rows}

    security_events_30d = int(
        db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.occurred_at >= since_30d,
                AuditLog.action.in_(_SECURITY_ACTIONS),
            )
        )
        or 0
    )
    governance_events_30d = int(
        db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.occurred_at >= since_30d,
                AuditLog.actor_role.in_(("manager", "compliance", "auditor", "admin")),
            )
        )
        or 0
    )

    per_role_metrics: dict[str, dict] = {}
    for role_key, role_policy in ROLE_POLICIES.items():
        stats = by_role_counts.get(role_key, {"user_count": 0, "active_count": 0, "mfa_count": 0})
        u_cnt = stats["user_count"]
        m_cnt = stats["mfa_count"]
        per_role_metrics[role_key] = {
            "user_count": u_cnt,
            "active_count": stats["active_count"],
            "mfa_count": m_cnt,
            "mfa_pct": round((m_cnt / u_cnt) * 100, 1) if u_cnt else 0.0,
            "active_session_count": sessions_by_role.get(role_key, 0),
            "privilege_coverage_pct": round((len(role_policy.permissions) / total_catalog) * 100, 1),
            "risk_tier": _ROLE_RISK_TIER.get(role_key, "low"),
            "recent_events_7d": events_7d_by_role.get(role_key, 0),
        }

    summary_metrics = {
        "total_users": total_users,
        "active_users": active_users,
        "suspended_users": max(0, total_users - active_users),
        "mfa_enrolled_users": mfa_users,
        "mfa_adoption_pct": round((mfa_users / total_users) * 100, 1) if total_users else 0.0,
        "staff_mfa_pct": round((staff_mfa / staff_total) * 100, 1) if staff_total else 0.0,
        "active_sessions": total_sessions,
        "locked_accounts": locked_accounts,
        "security_events_30d": security_events_30d,
        "governance_events_30d": governance_events_30d,
        "total_permissions": len(PERMISSION_CATALOG),
        "granted_permissions": len(policy.permissions),
        "privilege_coverage_pct": round((len(policy.permissions) / total_catalog) * 100, 1),
    }
    return summary_metrics, per_role_metrics


def get_rbac_analysis(user: User, db: Session | None = None) -> dict:
    """Return current user's effective permissions, live security metrics, and RBAC matrix."""
    policy = ROLE_POLICIES.get(user.role, ROLE_POLICIES["customer"])
    can_view_full_matrix = "rbac:analyze" in policy.permissions
    metrics, per_role = _compute_metrics(
        db, user=user, policy=policy, can_view_full_matrix=can_view_full_matrix
    )
    role_keys = (
        ("customer", "teller", "manager", "compliance", "auditor", "admin")
        if can_view_full_matrix
        else (policy.role,)
    )
    visible_roles = []
    for key in role_keys:
        entry = asdict(ROLE_POLICIES[key])
        entry.update(per_role.get(key, {}))
        visible_roles.append(entry)

    return {
        "current_role": user.role,
        "label": policy.label,
        "scope": policy.scope,
        "data_boundary": policy.data_boundary,
        "permissions": list(policy.permissions),
        "restrictions": list(policy.restrictions),
        "can_view_matrix": can_view_full_matrix,
        "metrics": metrics,
        "roles": visible_roles,
        "permission_catalog": [asdict(p) for p in PERMISSION_CATALOG],
        "segregation_rules": list(SEGREGATION_RULES),
    }
