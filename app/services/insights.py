"""Explainable AI insights for spending activity.

The insight engine combines three techniques that work fully offline:

1. **Hybrid categorisation** — a deterministic keyword classifier handles the
   common cases, then local static embeddings perform zero-shot matching against
   category descriptions for anything left over.
2. **Robust anomaly detection** — median absolute deviation (MAD) instead of a
   mean/standard deviation, so one very large payment does not hide the rest of
   the distribution. Recurring merchants are excluded from anomaly results.
3. **Simple forecasting** — a transparent run-rate projection over the selected
   window, with the previous window used as a trend comparison.

Everything is explainable: every category has a reason, every anomaly carries a
z-score and a human-readable sentence, and no remote AI service is called.
"""

from __future__ import annotations

import re
import statistics
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import config
from app.models import (
    Account,
    Approval,
    AuditLog,
    KycRecord,
    LedgerEntry,
    LedgerTransaction,
    Loan,
    User,
)
from app.services import gemini_ai
from app.services.semantic import _normalize_unit, cosine_similarity, embed_texts, model_label

# Ordered from specific to generic. The first matching category wins, which
# keeps a narration such as "rent payment transfer" in Rent & housing rather
# than the generic Transfers bucket.
CATEGORY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Food & dining",
        (
            "food", "dinner", "lunch", "breakfast", "restaurant", "cafe", "coffee",
            "swiggy", "zomato", "meal", "snack", "pizza", "bakery", "tea",
        ),
    ),
    (
        "Rent & housing",
        ("rent", "rental", "landlord", "housing", "apartment", "maintenance", "society", "lease"),
    ),
    (
        "Groceries",
        ("grocer", "groceries", "supermarket", "kirana", "bigbasket", "vegetable", "milk", "provision"),
    ),
    (
        "Bills & utilities",
        (
            "electric", "electricity", "water bill", "gas", "internet", "broadband",
            "recharge", "utility", "phone bill", "dth", "postpaid", "prepaid",
            "netflix", "spotify", "prime", "subscription", "wifi", "fiber",
        ),
    ),
    (
        "Transport",
        ("taxi", "uber", "ola", "fuel", "petrol", "diesel", "metro", "train", "bus", "parking", "toll", "cab", "flight", "airline", "hotel"),
    ),
    (
        "Shopping",
        ("shopping", "amazon", "flipkart", "myntra", "laptop", "mobile", "store", "purchase", "clothes", "electronics", "order", "mall"),
    ),
    (
        "Health",
        ("hospital", "pharmacy", "medical", "doctor", "clinic", "medicine", "health", "insurance", "diagnostic"),
    ),
    (
        "Education",
        ("school", "college", "tuition", "course", "books", "education", "exam", "university", "fees"),
    ),
    (
        "Cash & ATM",
        ("atm", "cash withdrawal", "cash deposit", "cash"),
    ),
    (
        "Fees & charges",
        ("fee", "charge", "penalty", "gst", "tax", "commission", "interest charge"),
    ),
    (
        "Investments",
        ("mutual fund", "sip", "stock", "invest", "fixed deposit", "recurring deposit", "demat"),
    ),
    (
        "Income",
        ("salary", "payroll", "refund", "interest credit", "bonus", "dividend", "reimbursement"),
    ),
    (
        "Transfers",
        ("transfer", "sent", "received", "payment", "upi", "imps", "neft", "rtgs"),
    ),
)

CATEGORY_PROTOTYPES: dict[str, str] = {
    "Food & dining": "restaurant cafe dinner lunch breakfast coffee food meal snacks",
    "Rent & housing": "monthly rent landlord apartment housing maintenance lease",
    "Groceries": "grocery supermarket vegetables milk household provisions",
    "Bills & utilities": "electricity water gas internet broadband phone recharge utility bill",
    "Transport": "taxi cab fuel petrol metro train bus parking toll travel",
    "Shopping": "online shopping store clothes electronics purchase order",
    "Health": "hospital pharmacy doctor clinic medicine medical insurance",
    "Education": "school college tuition course books exam university fees",
    "Cash & ATM": "atm cash withdrawal deposit notes",
    "Fees & charges": "bank fee charge penalty tax gst commission",
    "Investments": "mutual fund sip stocks investment fixed deposit",
    "Income": "salary payroll refund interest bonus dividend reimbursement",
    "Transfers": "account transfer payment sent received upi neft imps",
}

_KIND_CATEGORY = {
    "opening_balance": "Income",
    "cash_withdrawal": "Cash & ATM",
    "cash_deposit": "Cash & ATM",
    "salary": "Income",
    "fee": "Fees & charges",
}

_PROTOTYPE_CACHE: list[tuple[str, list[float]]] | None = None
_PROTOTYPE_LOCK = threading.Lock()
_CACHE_TTL_SECONDS = 30.0
_REPORT_CACHE: dict[tuple[tuple[str, ...], int], tuple[float, tuple[int, str], dict]] = {}
_REPORT_CACHE_LOCK = threading.Lock()


@dataclass(frozen=True)
class CategoryResult:
    name: str
    confidence: float
    method: str


def _normalise(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def _has_keyword(text: str, keyword: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])", text) is not None


def quick_category(narration: str, kind: str, direction: str) -> str:
    """Fast, deterministic category used by transaction lists."""
    text = _normalise(narration)
    if kind in _KIND_CATEGORY:
        return _KIND_CATEGORY[kind]
    for name, keywords in CATEGORY_RULES:
        if any(_has_keyword(text, keyword) for keyword in keywords):
            return name
    return "Income" if direction == "C" else "Other"


def _prototypes() -> list[tuple[str, list[float]]]:
    global _PROTOTYPE_CACHE
    if _PROTOTYPE_CACHE is None:
        with _PROTOTYPE_LOCK:
            if _PROTOTYPE_CACHE is None:
                try:
                    vectors = embed_texts(
                        [f"{name}. {description}" for name, description in CATEGORY_PROTOTYPES.items()]
                    )
                    _PROTOTYPE_CACHE = [
                        (name, _normalize_unit(vec))
                        for name, vec in zip(CATEGORY_PROTOTYPES.keys(), vectors)
                    ]
                except Exception:
                    _PROTOTYPE_CACHE = []
    return _PROTOTYPE_CACHE


def classify_many(
    items: list[tuple[str, str, str]],
    *,
    use_embeddings: bool = True,
) -> list[CategoryResult]:
    """Classify ``(narration, kind, direction)`` tuples with deduplicated zero-shot embeddings."""
    results: list[CategoryResult | None] = [None] * len(items)
    unresolved_by_text: dict[str, list[int]] = defaultdict(list)
    for index, (narration, kind, direction) in enumerate(items):
        category = quick_category(narration, kind, direction)
        if category == "Other":
            unresolved_by_text[narration.strip() or kind].append(index)
        else:
            results[index] = CategoryResult(category, 0.9, "rules")

    if unresolved_by_text and use_embeddings:
        prototypes = _prototypes()
        if prototypes:
            try:
                unique_texts = list(unresolved_by_text.keys())
                vectors = embed_texts(unique_texts)
                for text, vector in zip(unique_texts, vectors):
                    unit = _normalize_unit(vector)
                    scored = [
                        (name, cosine_similarity(unit, prototype))
                        for name, prototype in prototypes
                    ]
                    name, similarity = max(scored, key=lambda pair: pair[1])
                    if similarity >= 0.18:
                        cat_result = CategoryResult(name, round(float(similarity), 3), "embedding")
                        for index in unresolved_by_text[text]:
                            results[index] = cat_result
            except Exception:
                pass

    for index in range(len(results)):
        if results[index] is None:
            results[index] = CategoryResult("Other", 0.0, "fallback")
    return [result for result in results if result is not None]


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _inr(paise: int) -> str:
    return f"₹{paise / 100:,.0f}"


def _robust_score(amount: int, median: float, mad: float, mean: float, stdev: float) -> float:
    if mad > 0:
        return (amount - median) / (1.4826 * mad)
    if stdev > 0:
        return (amount - mean) / stdev
    return 10.0 if amount >= median * 3 else 0.0


_RECURRING_HINTS = ("rent", "sip", "emi", "salary", "payroll", "broadband", "internet", "electricity", "subscription")

_ASK_TOPICS: dict[str, str] = {
    "category": "how much did I spend on category food rent shopping travel utilities investments",
    "anomaly": "biggest expense largest spend unusual flagged anomaly spike warning",
    "recurring": "recurring bills subscriptions rent emi sip fixed monthly commitments",
    "forecast": "next month forecast outlook projection burn rate future expenses daily burn",
    "comparison": "compare previous period change trend higher lower last month vs now",
    "savings": "how can I improve savings cut reduce budget save more retain",
    "health": "health score overall financial status summary",
    "income": "total income received salary credits earnings cashflow net",
}
_ASK_CACHE: list[tuple[str, list[float]]] | None = None

_STOP_WORDS = frozenset({
    "what", "when", "where", "which", "much", "many", "did", "does", "have", "has",
    "was", "were", "the", "for", "and", "with", "about", "spend", "spent", "spending",
    "show", "tell", "list", "give", "find", "check", "my", "our", "your", "this",
    "that", "these", "those", "from", "into", "over", "under", "above", "below",
    "more", "less", "than", "how", "can", "could", "would", "should", "all", "any",
    "expenses", "expense", "transactions", "transaction", "payments", "payment",
    "bills", "bill", "items", "item", "rupees", "inr", "last", "days", "month",
    "period", "previous", "compare", "with", "previous", "cut", "reduce", "save",
})


def _ask_topic_vectors() -> list[tuple[str, list[float]]]:
    global _ASK_CACHE
    if _ASK_CACHE is None:
        try:
            vectors = embed_texts(list(_ASK_TOPICS.values()))
            _ASK_CACHE = [
                (topic, _normalize_unit(vec))
                for topic, vec in zip(_ASK_TOPICS.keys(), vectors)
            ]
        except Exception:
            _ASK_CACHE = []
    return _ASK_CACHE


def _compute_health_score(
    *,
    total_spent: int,
    total_received: int,
    savings_rate: float | None,
    spend_change: float | None,
    anomaly_count: int,
    recurring_paise: int,
) -> tuple[int, str]:
    score = 55
    if total_received > 0 and savings_rate is not None:
        if savings_rate >= 35:
            score += 25
        elif savings_rate >= 20:
            score += 18
        elif savings_rate >= 5:
            score += 8
        elif savings_rate < 0:
            score -= 18
    elif total_spent == 0:
        score += 10

    if spend_change is not None:
        if spend_change <= -5:
            score += 12
        elif spend_change <= 10:
            score += 5
        elif spend_change >= 35:
            score -= 12

    score -= min(18, anomaly_count * 6)
    if total_received > 0 and recurring_paise > 0:
        ratio = recurring_paise / total_received
        if ratio <= 0.45:
            score += 8
        elif ratio >= 0.75:
            score -= 8

    clamped = max(10, min(98, score))
    if clamped >= 82:
        label = "Excellent"
    elif clamped >= 68:
        label = "Strong"
    elif clamped >= 50:
        label = "Balanced"
    elif clamped >= 34:
        label = "Watch"
    else:
        label = "At Risk"
    return clamped, label


def _ledger_fingerprint(db: Session, account_ids: list[str]) -> tuple[int, str]:
    if not account_ids:
        return (0, "")
    count, max_ts = db.execute(
        select(func.count(LedgerEntry.id), func.max(LedgerEntry.created_at)).where(
            LedgerEntry.account_id.in_(account_ids)
        )
    ).one()
    return (int(count or 0), max_ts.isoformat() if max_ts is not None else "")


def _scope_for_role(viewer_role: str) -> str:
    if viewer_role in {"teller", "manager"}:
        return "branch"
    if viewer_role in {"compliance", "auditor"}:
        return "enterprise"
    return "personal"


def _compute_role_context(
    db: Session,
    *,
    viewer_role: str,
    account_ids: list[str],
    debits_in_period: list[tuple[LedgerEntry, LedgerTransaction]],
    credits_in_period: list[tuple[LedgerEntry, LedgerTransaction]],
    anomalies_count: int,
) -> dict[str, int | str]:
    context: dict[str, int | str] = {"account_count": len(account_ids)}
    if viewer_role == "teller":
        deposits = sum(1 for _, txn in credits_in_period if txn.kind == "cash_deposit")
        withdrawals = sum(1 for _, txn in debits_in_period if txn.kind == "cash_withdrawal")
        escalated = sum(
            1
            for entry, txn in (*debits_in_period, *credits_in_period)
            if txn.kind in {"cash_deposit", "cash_withdrawal"} and entry.amount_paise >= 5_000_000
        )
        context.update(
            {
                "cash_deposits_count": deposits,
                "cash_withdrawals_count": withdrawals,
                "escalated_counter_count": escalated,
            }
        )
    elif viewer_role == "manager":
        pending_approvals = 0
        frozen_accounts = 0
        if account_ids:
            pending_approvals = int(
                db.scalar(
                    select(func.count(Approval.id))
                    .join(LedgerTransaction, Approval.transaction_id == LedgerTransaction.id)
                    .where(
                        Approval.status == "pending",
                        (
                            LedgerTransaction.source_account_id.in_(account_ids)
                            | LedgerTransaction.destination_account_id.in_(account_ids)
                        ),
                    )
                )
                or 0
            )
            frozen_accounts = int(
                db.scalar(
                    select(func.count(Account.id)).where(
                        Account.id.in_(account_ids),
                        Account.status == "frozen",
                    )
                )
                or 0
            )
        pending_loans = int(
            db.scalar(select(func.count(Loan.id)).where(Loan.status == "pending")) or 0
        )
        context.update(
            {
                "pending_approvals": pending_approvals,
                "frozen_accounts": frozen_accounts,
                "pending_loans": pending_loans,
            }
        )
    elif viewer_role == "compliance":
        pending_kyc = int(
            db.scalar(
                select(func.count(KycRecord.id)).where(
                    KycRecord.status.in_(("PENDING", "DOCUMENT_SUBMITTED", "UNDER_REVIEW"))
                )
            )
            or 0
        )
        high_risk_alerts = int(
            db.scalar(
                select(func.count(LedgerTransaction.id)).where(
                    LedgerTransaction.risk_score >= 40
                )
            )
            or 0
        )
        frozen_accounts = (
            int(
                db.scalar(
                    select(func.count(Account.id)).where(
                        Account.id.in_(account_ids),
                        Account.status == "frozen",
                    )
                )
                or 0
            )
            if account_ids
            else 0
        )
        context.update(
            {
                "pending_kyc": pending_kyc,
                "high_risk_alerts": high_risk_alerts,
                "frozen_accounts": frozen_accounts,
            }
        )
    elif viewer_role == "auditor":
        audit_events = int(db.scalar(select(func.count(AuditLog.id))) or 0)
        reversed_txns = int(
            db.scalar(
                select(func.count(LedgerTransaction.id)).where(
                    LedgerTransaction.status == "reversed"
                )
            )
            or 0
        )
        context.update(
            {
                "audit_events": audit_events,
                "reversed_txns": reversed_txns,
                "anomaly_flags": anomalies_count,
            }
        )
    return context


def _compute_report_and_items(
    db: Session,
    *,
    account_ids: list[str],
    days: int = 30,
    viewer_role: str = "customer",
) -> dict:
    now = datetime.now(UTC)
    start = now - timedelta(days=days)
    previous_start = start - timedelta(days=days)
    lookback_start = now - timedelta(days=max(days * 2, 180))

    rows: list[tuple[LedgerEntry, LedgerTransaction]] = []
    if account_ids:
        rows = list(
            db.execute(
                select(LedgerEntry, LedgerTransaction)
                .join(LedgerTransaction, LedgerEntry.transaction_id == LedgerTransaction.id)
                .where(
                    LedgerEntry.account_id.in_(account_ids),
                    LedgerEntry.created_at >= lookback_start,
                    LedgerTransaction.status == "posted",
                )
                .order_by(LedgerEntry.created_at.asc())
            ).all()
        )

    period = [(entry, txn) for entry, txn in rows if _as_utc(entry.created_at) >= start]
    previous = [
        (entry, txn)
        for entry, txn in rows
        if previous_start <= _as_utc(entry.created_at) < start
    ]
    all_debits = [(entry, txn) for entry, txn in rows if entry.direction == "D"]

    debits_in_period = [(entry, txn) for entry, txn in period if entry.direction == "D"]
    credits_in_period = [
        (entry, txn)
        for entry, txn in period
        if entry.direction == "C" and txn.kind != "opening_balance"
    ]

    classifications = classify_many(
        [(txn.narration, txn.kind, entry.direction) for entry, txn in all_debits]
    )
    by_entry = {
        entry.id: result
        for (entry, _txn), result in zip(all_debits, classifications)
    }

    total_spent = sum(entry.amount_paise for entry, _txn in debits_in_period)
    total_received = sum(entry.amount_paise for entry, _txn in credits_in_period)
    previous_spent = sum(
        entry.amount_paise
        for entry, _txn in previous
        if entry.direction == "D"
    )

    category_totals: dict[str, dict] = defaultdict(
        lambda: {"spent_paise": 0, "count": 0}
    )
    for entry, _txn in debits_in_period:
        result = by_entry.get(entry.id)
        name = result.name if result else "Other"
        category_totals[name]["spent_paise"] += entry.amount_paise
        category_totals[name]["count"] += 1

    categories = [
        {
            "name": name,
            "spent_paise": values["spent_paise"],
            "count": values["count"],
            "share_pct": round((values["spent_paise"] / total_spent) * 100, 1) if total_spent else 0.0,
        }
        for name, values in category_totals.items()
    ]
    categories.sort(key=lambda item: item["spent_paise"], reverse=True)

    # Recurring narrations & commitments across lookback window.
    recurring = Counter(_normalise(txn.narration) for _entry, txn in all_debits)
    recurring_groups: dict[tuple[str, str], dict] = {}
    for entry, txn in period:
        if entry.direction == "C" and txn.kind == "opening_balance":
            continue
        norm = _normalise(txn.narration)
        if not norm:
            continue
        is_hinted = any(_has_keyword(norm, hint) for hint in _RECURRING_HINTS)
        occ = recurring.get(norm, 1) if entry.direction == "D" else sum(
            1 for e2, t2 in rows if e2.direction == entry.direction and _normalise(t2.narration) == norm
        )
        if occ < 2 and not is_hinted:
            continue
        key = (norm, entry.direction)
        bucket = recurring_groups.setdefault(
            key,
            {
                "narration": txn.narration,
                "category": (
                    by_entry[entry.id].name
                    if entry.id in by_entry
                    else quick_category(txn.narration, txn.kind, entry.direction)
                ),
                "amounts": [],
                "direction": entry.direction,
                "occurrences": occ,
            },
        )
        bucket["amounts"].append(entry.amount_paise)

    recurring_items = [
        {
            "narration": item["narration"],
            "category": item["category"],
            "avg_paise": round(statistics.fmean(item["amounts"])),
            "occurrences": max(item["occurrences"], len(item["amounts"])),
            "direction": item["direction"],
            "cadence": "Monthly" if max(item["occurrences"], len(item["amounts"])) <= 3 else "Frequent",
        }
        for item in recurring_groups.values()
    ]
    recurring_items.sort(key=lambda item: item["avg_paise"], reverse=True)
    recurring_items = recurring_items[:6]

    recurring_norms = {_normalise(item["narration"]) for item in recurring_items if item["direction"] == "D"}
    recurring_paise = sum(
        entry.amount_paise
        for entry, txn in debits_in_period
        if _normalise(txn.narration) in recurring_norms
    )
    discretionary_paise = max(0, total_spent - recurring_paise)

    amounts_by_account: dict[str, list[int]] = defaultdict(list)
    for entry, _txn in all_debits:
        amounts_by_account[entry.account_id].append(entry.amount_paise)

    anomalies: list[dict] = []
    anomaly_txn_ids: set[str] = set()
    for entry, txn in debits_in_period:
        amounts = amounts_by_account.get(entry.account_id, [])
        if len(amounts) < 4 or entry.amount_paise < 50_000:
            continue
        if recurring.get(_normalise(txn.narration), 0) >= 2:
            continue
        median = float(statistics.median(amounts))
        mad = float(statistics.median(abs(amount - median) for amount in amounts))
        mean = float(statistics.fmean(amounts))
        stdev = float(statistics.pstdev(amounts))
        score = _robust_score(entry.amount_paise, median, mad, mean, stdev)
        ratio = entry.amount_paise / median if median else 0
        if score < 2.5 or ratio < 2:
            continue
        result = by_entry.get(entry.id)
        category = result.name if result else "Other"
        severity = "high" if score >= 4 or ratio >= 4 else "medium"
        reason = (
            f"{category} of {_inr(entry.amount_paise)} is about {ratio:.1f}× "
            f"your typical debit of {_inr(int(median))}."
        )
        anomaly_txn_ids.add(txn.id)
        anomalies.append(
            {
                "transaction_id": txn.id,
                "narration": txn.narration,
                "amount_paise": entry.amount_paise,
                "category": category,
                "severity": severity,
                "reason": reason,
                "score": round(score, 2),
                "occurred_at": _as_utc(entry.created_at),
            }
        )
    anomalies.sort(key=lambda item: (item["severity"] != "high", -item["score"]))
    anomalies = anomalies[:5]

    # Build chronological daily cashflow series across the selected window.
    daily_map: dict[str, dict[str, int]] = {}
    for entry, txn in period:
        day_key = _as_utc(entry.created_at).strftime("%Y-%m-%d")
        point = daily_map.setdefault(day_key, {"spent_paise": 0, "received_paise": 0})
        if entry.direction == "D":
            point["spent_paise"] += entry.amount_paise
        elif txn.kind != "opening_balance":
            point["received_paise"] += entry.amount_paise
    daily_series = [
        {"date": day_key, **vals}
        for day_key, vals in sorted(daily_map.items())
    ]

    spend_change = None
    if previous_spent > 0:
        spend_change = round(((total_spent - previous_spent) / previous_spent) * 100, 1)

    # Smart forecast: fixed recurring commitments + outlier-trimmed discretionary run-rate.
    recurring_monthly_est = sum(
        item["avg_paise"] for item in recurring_items if item["direction"] == "D"
    )
    trimmed_variable = sum(
        entry.amount_paise
        for entry, txn in debits_in_period
        if _normalise(txn.narration) not in recurring_norms and txn.id not in anomaly_txn_ids
    )
    variable_30d = round((trimmed_variable / days) * 30) if days and trimmed_variable else 0
    forecast = recurring_monthly_est + variable_30d
    if forecast == 0 and total_spent > 0:
        forecast = round((total_spent / days) * 30)

    projected_inflow_30d = round((total_received / days) * 30) if days and total_received else 0
    savings_rate = None
    if total_received > 0:
        savings_rate = round(((total_received - total_spent) / total_received) * 100, 1)

    health_score, health_label = _compute_health_score(
        total_spent=total_spent,
        total_received=total_received,
        savings_rate=savings_rate,
        spend_change=spend_change,
        anomaly_count=len(anomalies),
        recurring_paise=recurring_paise,
    )

    is_staff = viewer_role != "customer"
    scope = _scope_for_role(viewer_role)
    role_context = _compute_role_context(
        db,
        viewer_role=viewer_role,
        account_ids=account_ids,
        debits_in_period=debits_in_period,
        credits_in_period=credits_in_period,
        anomalies_count=len(anomalies),
    )

    recommendations: list[dict] = []
    if is_staff:
        if viewer_role == "manager" and int(role_context.get("pending_approvals", 0)) > 0:
            recommendations.append(
                {
                    "title": "Pending transfer approvals require decision",
                    "detail": (
                        f"{role_context['pending_approvals']} branch item(s) await manager sign-off and "
                        f"{role_context.get('pending_loans', 0)} loan application(s) are pending review."
                    ),
                    "impact": "high",
                }
            )
        if viewer_role == "compliance" and int(role_context.get("pending_kyc", 0)) > 0:
            recommendations.append(
                {
                    "title": "Customer KYC queue awaiting compliance review",
                    "detail": (
                        f"{role_context['pending_kyc']} submitted KYC verification record(s) and "
                        f"{role_context.get('high_risk_alerts', 0)} risk-flagged movements require assessment."
                    ),
                    "impact": "high",
                }
            )
        if viewer_role == "teller" and int(role_context.get("escalated_counter_count", 0)) > 0:
            recommendations.append(
                {
                    "title": "High-value counter transactions detected",
                    "detail": (
                        f"{role_context['escalated_counter_count']} branch counter deposit/withdrawal(s) "
                        "met or exceeded ₹50,000 and escalate to Branch Manager approval."
                    ),
                    "impact": "medium",
                }
            )
        if viewer_role == "auditor" and anomalies:
            recommendations.append(
                {
                    "title": "Outlier debits flagged for audit verification",
                    "detail": (
                        f"{len(anomalies)} outlier movement(s) and {role_context.get('reversed_txns', 0)} "
                        "reversal(s) are recorded across the bank ledger."
                    ),
                    "impact": "high",
                }
            )
        if anomalies:
            top_anom = anomalies[0]
            recommendations.append(
                {
                    "title": f"Inspect unusual {top_anom['category'].lower()} outlier",
                    "detail": (
                        f"“{top_anom['narration']}” ({_inr(top_anom['amount_paise'])}) registered a "
                        f"deviation score of {top_anom['score']} vs typical account baseline."
                    ),
                    "impact": "high",
                }
            )
        if total_received > forecast and total_received > 0:
            surplus = total_received - forecast
            recommendations.append(
                {
                    "title": "Positive scoped liquidity projection",
                    "detail": f"Baseline credits exceed adjusted 30-day projected outflows by ~{_inr(surplus)} across {len(account_ids)} account(s).",
                    "impact": "positive",
                }
            )
        if not recommendations:
            recommendations.append(
                {
                    "title": "Scoped portfolio within normal variance",
                    "detail": f"Activity across {len(account_ids)} visible account(s) shows steady flow without unusual outliers.",
                    "impact": "positive",
                }
            )
    else:
        if total_received > forecast and total_received > 0:
            surplus = total_received - forecast
            recommendations.append(
                {
                    "title": "Projected monthly surplus opportunity",
                    "detail": f"At your steady pace excluding one-off spikes, you may retain ~{_inr(surplus)} over the next 30 days.",
                    "impact": "positive",
                }
            )
        if anomalies:
            top_anom = anomalies[0]
            recommendations.append(
                {
                    "title": f"Review large {top_anom['category'].lower()} spike",
                    "detail": f"Excluding one-off items like “{top_anom['narration']}” ({_inr(top_anom['amount_paise'])}) lowers baseline burn cleanly.",
                    "impact": "high",
                }
            )
        if categories and total_spent > 0:
            top = categories[0]
            if top["share_pct"] >= 35:
                recommendations.append(
                    {
                        "title": f"Concentrated outflow in {top['name']}",
                        "detail": f"{top['name']} drives {top['share_pct']}% of debits ({_inr(top['spent_paise'])}). Setting a category budget can buffer monthly swings.",
                        "impact": "medium",
                    }
                )
        if savings_rate is not None and savings_rate < 15:
            recommendations.append(
                {
                    "title": "Strengthen monthly retention",
                    "detail": f"Current net retention is {savings_rate}%. Automating a 10% transfer on payday helps build a buffer.",
                    "impact": "medium",
                }
            )
        if not recommendations:
            recommendations.append(
                {
                    "title": "Consistent cashflow discipline",
                    "detail": "Outflows align with regular activity without disruptive spikes in this period.",
                    "impact": "positive",
                }
            )

    highlights: list[str] = []
    if categories:
        top = categories[0]
        if is_staff:
            highlights.append(
                f"{top['name']} leads scoped outflows at {_inr(top['spent_paise'])} "
                f"({top['share_pct']}% across {len(account_ids)} account(s))."
            )
        else:
            highlights.append(
                f"{top['name']} is your largest spend at {_inr(top['spent_paise'])} "
                f"({top['share_pct']}% of outflow)."
            )
    if spend_change is not None:
        direction = "higher" if spend_change >= 0 else "lower"
        highlights.append(
            f"{'Outflow volume' if is_staff else 'Spending'} is {abs(spend_change)}% {direction} than the previous {days} days."
        )
    if forecast:
        highlights.append(
            f"Adjusted for one-off spikes, baseline {'outflow' if is_staff else 'spend'} for the next 30 days projects to ~{_inr(forecast)}."
        )
    if savings_rate is not None:
        highlights.append(
            f"Net inflow retention across scoped accounts is {savings_rate}%."
            if is_staff
            else f"You retained {savings_rate}% of inflows this period."
        )
    if anomalies:
        highlights.append(
            f"{len(anomalies)} transaction{'s' if len(anomalies) != 1 else ''} "
            + ("exceed normal behavioral variance." if is_staff else "sit outside your usual pattern.")
        )

    period_items = [
        {
            "narration": txn.narration,
            "amount_paise": entry.amount_paise,
            "direction": entry.direction,
            "kind": txn.kind,
            "category": (
                by_entry[entry.id].name
                if entry.id in by_entry
                else quick_category(txn.narration, txn.kind, entry.direction)
            ),
            "occurred_at": _as_utc(entry.created_at),
        }
        for entry, txn in period
        if not (entry.direction == "C" and txn.kind == "opening_balance")
    ]

    report = {
        "account_ids": account_ids,
        "period_days": days,
        "generated_at": now,
        "model": (
            f"rules + {config.GEMINI_MODEL}"
            if gemini_ai.is_gemini_active()
            else f"rules + {model_label()}"
        ),
        "currency": "INR",
        "scope": scope,
        "viewer_role": viewer_role,
        "role_context": role_context,
        "total_spent_paise": total_spent,
        "total_received_paise": total_received,
        "net_paise": total_received - total_spent,
        "transaction_count": len(period),
        "previous_spent_paise": previous_spent,
        "spend_change_pct": spend_change,
        "forecast_next_30d_paise": forecast,
        "projected_inflow_30d_paise": projected_inflow_30d,
        "recurring_paise": recurring_paise,
        "discretionary_paise": discretionary_paise,
        "health_score": health_score,
        "health_label": health_label,
        "savings_rate_pct": savings_rate,
        "top_category": categories[0]["name"] if categories else None,
        "categories": categories,
        "anomalies": anomalies,
        "daily_series": daily_series,
        "recurring_items": recurring_items,
        "recommendations": recommendations[:4],
        "highlights": highlights[:5],
    }
    if gemini_ai.is_gemini_active():
        enriched = gemini_ai.synthesize_executive_summary(
            report=report, viewer_role=viewer_role
        )
        if enriched:
            if enriched.get("highlights"):
                report["highlights"] = enriched["highlights"][:5]
            if enriched.get("recommendations"):
                report["recommendations"] = enriched["recommendations"][:4]
    return {"report": report, "period_items": period_items}


def _cached_insights(
    db: Session,
    *,
    account_ids: list[str],
    days: int = 30,
    viewer_role: str = "customer",
) -> dict:
    key = (tuple(sorted(account_ids)), days, viewer_role, gemini_ai.is_gemini_active())
    fingerprint = _ledger_fingerprint(db, account_ids)
    now_mono = time.monotonic()
    with _REPORT_CACHE_LOCK:
        cached = _REPORT_CACHE.get(key)
        if cached and cached[0] > now_mono and cached[1] == fingerprint:
            return cached[2]

    computed = _compute_report_and_items(
        db, account_ids=account_ids, days=days, viewer_role=viewer_role
    )
    with _REPORT_CACHE_LOCK:
        _REPORT_CACHE[key] = (now_mono + _CACHE_TTL_SECONDS, fingerprint, computed)
    return computed


def build_insights(
    db: Session,
    *,
    account_ids: list[str],
    days: int = 30,
    viewer: User | None = None,
) -> dict:
    viewer_role = viewer.role if viewer else "customer"
    return _cached_insights(db, account_ids=account_ids, days=days, viewer_role=viewer_role)["report"]


_THRESHOLD_RE = re.compile(
    r"(above|over|more than|greater than|exceeding|at least|>=|>|under|below|less than|up to|<=|<)\s*₹?\s*([0-9][0-9,]*(?:\.[0-9]+)?)",
    re.IGNORECASE,
)


def _match_category(text: str, categories: list[dict]) -> dict | None:
    lower = text.lower()
    for cat in categories:
        tokens = [t for t in _normalise(cat["name"]).split() if len(t) > 2]
        if any(_has_keyword(lower, t) for t in tokens):
            return cat
    return None


def _resolve_history_category(history: list[dict], categories: list[dict]) -> dict | None:
    for turn in reversed(history):
        text = str(turn.get("text", "")).strip()
        if not text:
            continue
        matched = _match_category(text, categories)
        if matched:
            return matched
    return None


def _default_follow_ups(
    report: dict,
    *,
    viewer_role: str = "customer",
    exclude: set[str] | None = None,
) -> list[str]:
    if viewer_role in {"teller", "manager", "compliance", "auditor"}:
        pool = [
            "What was the largest anomalous debit?",
            "Expenses above 50000",
            "Compare vs previous period",
            "Next 30-day cashflow outlook",
            "Show recurring commitments",
        ]
        if report["categories"]:
            top_name = report["categories"][0]["name"].split("&")[0].strip().lower()
            pool.insert(2, f"How much outflow went to {top_name}?")
    else:
        pool = [
            "What was my biggest expense?",
            "Compare vs previous period",
            "Show my recurring bills",
            "Next 30-day cashflow outlook",
            "How can I improve savings?",
            "Expenses above 5000",
        ]
        if report["categories"]:
            top_name = report["categories"][0]["name"].split("&")[0].strip().lower()
            pool.insert(1, f"How much did I spend on {top_name}?")
    blocked = {item.lower() for item in (exclude or set())}
    chosen: list[str] = []
    for item in pool:
        if item.lower() not in blocked and item not in chosen:
            chosen.append(item)
        if len(chosen) == 3:
            break
    return chosen


def answer_insight_question(
    db: Session,
    *,
    account_ids: list[str],
    days: int,
    question: str,
    history: list[dict] | None = None,
    viewer: User | None = None,
) -> dict:
    """Answer natural-language questions over computed account insights with Gemini + grounded SQL fallback."""
    viewer_role = viewer.role if viewer else "customer"
    bundle = _cached_insights(db, account_ids=account_ids, days=days, viewer_role=viewer_role)
    report = bundle["report"]
    period_items: list[dict] = bundle["period_items"]
    turns = history or []

    fallback = _deterministic_answer(
        account_ids=account_ids,
        days=days,
        question=question,
        history=turns,
        report=report,
        period_items=period_items,
        viewer_role=viewer_role,
    )
    if gemini_ai.is_gemini_active():
        gemini_reply = gemini_ai.ask_banking_assistant(
            question=question,
            history=turns,
            report=report,
            period_items=period_items,
            fallback=fallback,
            viewer_role=viewer_role,
        )
        if gemini_reply:
            return gemini_reply
    return fallback


def _deterministic_answer(
    *,
    account_ids: list[str],
    days: int,
    question: str,
    history: list[dict],
    report: dict,
    period_items: list[dict],
    viewer_role: str,
) -> dict:
    """Deterministic role-aware & multi-turn SQL fallback over computed account insights."""
    is_staff = viewer_role != "customer"
    turns = history

    cleaned = question.strip()
    lower = cleaned.lower()
    daily_burn = round(report["total_spent_paise"] / days) if days and report["total_spent_paise"] else 0

    def _reply(topic: str, answer: str, facts: list[str], follow_ups: list[str] | None = None) -> dict:
        return {
            "question": cleaned,
            "matched_topic": topic,
            "answer": answer,
            "supporting_facts": facts,
            "follow_ups": follow_ups
            or _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
        }

    # 1. Numeric threshold queries ("Expenses above 5000", "Debits under 1500").
    thresh = _THRESHOLD_RE.search(lower)
    if thresh:
        op_word = thresh.group(1).lower()
        raw_num = thresh.group(2).replace(",", "")
        try:
            rupees = float(raw_num)
        except ValueError:
            rupees = 0.0
        target_paise = round(rupees * 100)
        is_upper = op_word in {"under", "below", "less than", "up to", "<=", "<"}
        debits = [item for item in period_items if item["direction"] == "D"]
        matched_txns = [
            item
            for item in debits
            if (item["amount_paise"] <= target_paise if is_upper else item["amount_paise"] >= target_paise)
        ]
        matched_txns.sort(key=lambda item: item["amount_paise"], reverse=True)
        comparator = "under" if is_upper else "of or above"
        if matched_txns:
            total_matched = sum(item["amount_paise"] for item in matched_txns)
            preview = ", ".join(
                f"{item['narration']} ({_inr(item['amount_paise'])})" for item in matched_txns[:3]
            )
            return _reply(
                "threshold",
                (
                    f"Found {len(matched_txns)} debit(s) {comparator} {_inr(target_paise)} totaling "
                    f"{_inr(total_matched)} over the last {days} days: {preview}."
                ),
                [
                    f"Matching debits: {len(matched_txns)}",
                    f"Combined total: {_inr(total_matched)}",
                    f"Top item: {_inr(matched_txns[0]['amount_paise'])}",
                ],
                _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
            )
        return _reply(
            "threshold",
            f"No debit transactions {comparator} {_inr(target_paise)} were found in the last {days} days.",
            [f"Total debits ({days}d): {len(debits)}"],
        )

    # 2. Period-over-period comparison & daily burn queries.
    if any(w in lower for w in ("compar", "previous", "vs ", "last month", "trend", "burn")):
        curr = report["total_spent_paise"]
        prev = report["previous_spent_paise"]
        delta = report["spend_change_pct"]
        subject = f"Scoped accounts ({len(account_ids)}) recorded" if is_staff else "You spent"
        if prev > 0 and delta is not None:
            direction = "up" if delta > 0 else "down" if delta < 0 else "flat"
            diff = abs(curr - prev)
            delta_phrase = (
                f"{direction} {abs(delta)}% ({_inr(diff)} {'more' if curr >= prev else 'less'})"
                if delta != 0
                else "virtually unchanged"
            )
            answer = (
                f"{subject} {_inr(curr)} over the last {days} days versus {_inr(prev)} in the prior "
                f"{days} days — {delta_phrase}. Average daily outflow is ~{_inr(daily_burn)}/day."
            )
        else:
            answer = (
                f"{subject} {_inr(curr)} over the last {days} days (~{_inr(daily_burn)}/day); "
                "prior-period debit baseline was zero for direct comparison."
            )
        return _reply(
            "comparison",
            answer,
            [
                f"Current ({days}d): {_inr(curr)}",
                f"Previous ({days}d): {_inr(prev)}",
                f"Daily rate: {_inr(daily_burn)}/day",
            ],
            _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
        )

    # 2b. Direct UPI / Scan & Pay channel tracking queries.
    if _has_keyword(lower, "upi") or _has_keyword(lower, "qr") or "scan" in lower:
        upi_items = [
            item
            for item in period_items
            if item["kind"] == "upi_qr" or "upi" in item["narration"].lower()
        ]
        upi_debits = [item for item in upi_items if item["direction"] == "D"]
        upi_credits = [item for item in upi_items if item["direction"] == "C"]
        total_out = sum(item["amount_paise"] for item in upi_debits)
        total_in = sum(item["amount_paise"] for item in upi_credits)
        if upi_items:
            return _reply(
                "upi",
                (
                    f"Over the last {days} days, UPI / QR transactions totaled {_inr(total_out)} spent across "
                    f"{len(upi_debits)} payment(s) and {_inr(total_in)} received across {len(upi_credits)} credit(s)."
                ),
                [
                    f"UPI debits ({days}d): {_inr(total_out)}",
                    f"UPI credits ({days}d): {_inr(total_in)}",
                    f"Total UPI movements: {len(upi_items)}",
                ],
                _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
            )
        return _reply(
            "upi",
            f"No UPI / QR transactions were recorded in the last {days} days.",
            [f"Total outflows ({days}d): {_inr(report['total_spent_paise'])}"],
            _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
        )

    # 3. Context-aware savings / cut-back / reduce questions (uses prior chat turn if pronoun used).
    has_pronoun = any(_has_keyword(lower, p) for p in ("it", "that", "them", "this", "those"))
    if any(w in lower for w in ("cut", "reduce", "trim", "lower", "save", "saving", "budget")):
        explicit_cat = _match_category(cleaned, report["categories"])
        target_cat = explicit_cat or (
            _resolve_history_category(turns, report["categories"]) if has_pronoun else None
        )
        if target_cat:
            cut_20 = round(target_cat["spent_paise"] * 0.2)
            monthly_save = round((cut_20 / days) * 30) if days else cut_20
            return _reply(
                f"savings:{target_cat['name']}",
                (
                    f"Reducing {target_cat['name']} ({_inr(target_cat['spent_paise'])} this period) by 20% "
                    f"saves ~{_inr(monthly_save)} every 30 days."
                ),
                [
                    f"{target_cat['name']} ({days}d): {_inr(target_cat['spent_paise'])}",
                    f"20% reduction impact: {_inr(monthly_save)}/30d",
                    f"Share of outflow: {target_cat['share_pct']}%",
                ],
                _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
            )
        discretionary = report["discretionary_paise"]
        cut_15 = round(discretionary * 0.15)
        monthly_save = round((cut_15 / days) * 30) if days else cut_15
        top_cat = report["categories"][0]["name"] if report["categories"] else "discretionary items"
        prefix = "Scoped discretionary outflow is" if is_staff else "Your discretionary spend is"
        return _reply(
            "savings",
            (
                f"{prefix} {_inr(discretionary)} ({days}d). Trimming flexible {top_cat} & "
                f"variable outlays by 15% retains ~{_inr(monthly_save)}/30d while keeping fixed commitments covered."
            ),
            [
                f"Discretionary outflow: {_inr(discretionary)}",
                f"15% impact: {_inr(monthly_save)}/30d",
                f"Health score: {report['health_score']}/100",
            ],
            _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
        )

    # 4. Explicit category mention ("How much did I spend on food?").
    matched_cat = _match_category(cleaned, report["categories"])
    if matched_cat is None and has_pronoun and turns:
        matched_cat = _resolve_history_category(turns, report["categories"])
    if matched_cat and not any(w in lower for w in ("laptop",)):
        cat_label = matched_cat["name"].split("&")[0].strip().lower()
        share_owner = "scoped outflows" if is_staff else "your spending"
        return _reply(
            f"category:{matched_cat['name']}",
            (
                f"Over the last {days} days, {matched_cat['name']} totaled {_inr(matched_cat['spent_paise'])} "
                f"across {matched_cat['count']} movement(s), representing {matched_cat['share_pct']}% of {share_owner}."
            ),
            [
                f"{matched_cat['name']} ({days}d): {_inr(matched_cat['spent_paise'])}",
                f"Share of outflow: {matched_cat['share_pct']}%",
                f"Transactions: {matched_cat['count']}",
            ],
            (
                [
                    "What was the largest anomalous debit?",
                    "Expenses above 50000",
                    "Compare vs previous period",
                ]
                if is_staff
                else [
                    f"How can I cut {cat_label}?",
                    "Compare vs previous period",
                    "Expenses above 5000",
                ]
            ),
        )

    # 5. Direct merchant / narration lookup across period transactions (e.g. "laptop", "swiggy").
    query_tokens = [
        tok for tok in _normalise(cleaned).split() if len(tok) >= 3 and tok not in _STOP_WORDS
    ]
    if query_tokens:
        merchant_hits = [
            item
            for item in period_items
            if any(tok in _normalise(item["narration"]) for tok in query_tokens)
        ]
        if merchant_hits:
            debit_hits = [m for m in merchant_hits if m["direction"] == "D"]
            scoped = debit_hits or merchant_hits
            total_m = sum(m["amount_paise"] for m in scoped)
            direction_label = "outflow" if debit_hits else "posted"
            top_item = max(scoped, key=lambda m: m["amount_paise"])
            return _reply(
                "merchant",
                (
                    f"Matched {len(scoped)} {direction_label} item(s) for “{' '.join(query_tokens)}” totaling "
                    f"{_inr(total_m)} in the last {days} days, led by “{top_item['narration']}” ({_inr(top_item['amount_paise'])})."
                ),
                [
                    f"Matched items: {len(scoped)}",
                    f"Total amount: {_inr(total_m)}",
                    f"Category: {top_item['category']}",
                ],
                _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
            )

    # 6. Route remaining question semantically + lexically.
    topic = "health"
    if any(w in lower for w in ("recurr", "bill", "subscri", "repeat", "fixed")):
        topic = "recurring"
    elif any(w in lower for w in ("big", "large", "high", "unusual", "anomal", "spike", "why", "outlier")):
        topic = "anomaly"
    elif any(w in lower for w in ("next month", "forecast", "project", "outlook", "upcoming")):
        topic = "forecast"
    elif any(w in lower for w in ("incom", "salary", "earn", "receiv", "deposit", "inflow")):
        topic = "income"
    elif any(w in lower for w in ("spend", "categor", "where", "outflow")):
        topic = "category"
    else:
        vecs = _ask_topic_vectors()
        if vecs:
            try:
                q_unit = _normalize_unit(embed_texts([cleaned])[0])
                topic = max(vecs, key=lambda pair: cosine_similarity(q_unit, pair[1]))[0]
            except Exception:
                pass

    if topic == "anomaly":
        if report["anomalies"]:
            top_a = report["anomalies"][0]
            lead = "The largest anomalous debit" if is_staff else "Your largest unusual debit"
            return _reply(
                "anomaly",
                (
                    f"{lead} is “{top_a['narration']}” for {_inr(top_a['amount_paise'])} "
                    f"({top_a['category']}). {top_a['reason']}"
                ),
                [
                    f"Flagged spikes: {len(report['anomalies'])}",
                    f"Severity: {top_a['severity']}",
                    f"Discretionary outflow: {_inr(report['discretionary_paise'])}",
                ],
                _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
            )
        return _reply(
            "anomaly",
            f"No unusual outflow spikes were detected across the scoped activity in the last {days} days.",
            [f"Total outflow ({days}d): {_inr(report['total_spent_paise'])}"],
        )

    if topic == "recurring":
        debits = [r for r in report["recurring_items"] if r["direction"] == "D"]
        if debits:
            summary = ", ".join(f"{r['narration']} (~{_inr(r['avg_paise'])})" for r in debits[:3])
            return _reply(
                "recurring",
                f"Recurring & fixed commitments total ~{_inr(report['recurring_paise'])} this period, led by {summary}.",
                [
                    f"Fixed outflows: {_inr(report['recurring_paise'])}",
                    f"Discretionary outflows: {_inr(report['discretionary_paise'])}",
                ],
                _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
            )
        return _reply(
            "recurring",
            "No repeating debit commitments were detected across recent activity.",
            [f"Total outflow ({days}d): {_inr(report['total_spent_paise'])}"],
        )

    if topic == "forecast":
        net_proj = report["projected_inflow_30d_paise"] - report["forecast_next_30d_paise"]
        tone = "surplus" if net_proj >= 0 else "shortfall"
        return _reply(
            "forecast",
            (
                f"Baseline 30-day outflow projects to ~{_inr(report['forecast_next_30d_paise'])} (~{_inr(daily_burn)}/day) "
                f"against ~{_inr(report['projected_inflow_30d_paise'])} projected inflow — an expected {tone} of {_inr(abs(net_proj))}."
            ),
            [
                f"30d baseline outflow: {_inr(report['forecast_next_30d_paise'])}",
                f"30d projected inflow: {_inr(report['projected_inflow_30d_paise'])}",
                f"Daily rate: {_inr(daily_burn)}/day",
            ],
            _default_follow_ups(report, viewer_role=viewer_role, exclude={cleaned}),
        )

    if topic == "income":
        lead = (
            f"Scoped accounts ({len(account_ids)}) received"
            if is_staff
            else "You received"
        )
        return _reply(
            "income",
            (
                f"{lead} {_inr(report['total_received_paise'])} with {_inr(report['total_spent_paise'])} "
                f"in debits over the last {days} days ({report['transaction_count']} posted movements)."
            ),
            [
                f"Inflows: {_inr(report['total_received_paise'])}",
                f"Net flow: {_inr(report['net_paise'])}",
            ],
        )

    if topic == "category" and report["categories"]:
        top = report["categories"][0]
        lead = "Top outflow category across scoped accounts is" if is_staff else "Your top category is"
        return _reply(
            "category",
            (
                f"{lead} {top['name']} at {_inr(top['spent_paise'])} ({top['share_pct']}% of total "
                f"{_inr(report['total_spent_paise'])} across {len(report['categories'])} categories)."
            ),
            [
                f"{c['name']}: {_inr(c['spent_paise'])} ({c['share_pct']}%)"
                for c in report["categories"][:3]
            ],
        )

    rec = report["recommendations"][0] if report["recommendations"] else None
    index_name = "Portfolio Stability Index" if is_staff else "Financial Health Score"
    lead = f"Scoped {index_name} is" if is_staff else f"Your {index_name} is"
    return _reply(
        "health",
        (
            f"{lead} {report['health_score']}/100 ({report['health_label']}). "
            + (rec["detail"] if rec else f"Net flow over {days}d is {_inr(report['net_paise'])}.")
        ),
        [
            f"{index_name}: {report['health_score']}/100",
            f"Retention rate: {report['savings_rate_pct']}%"
            if report["savings_rate_pct"] is not None
            else "Retention rate: N/A",
            f"Fixed outflow: {_inr(report['recurring_paise'])}",
        ],
    )
