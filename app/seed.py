"""Deterministic demo seed: branches, role users, accounts, balances and payees."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.models import Account, Branch, LedgerEntry, LedgerTransaction, Payee, User
from app.security import hash_password

DEMO_PASSWORD = "Demo@12345"
_HASH_CACHE: str | None = None


def _demo_hash() -> str:
    global _HASH_CACHE
    if _HASH_CACHE is None:
        _HASH_CACHE = hash_password(DEMO_PASSWORD)
    return _HASH_CACHE


def _post(
    db: Session,
    *,
    kind: str,
    narration: str,
    source: Account,
    destination: Account,
    amount_paise: int,
    when: datetime,
    initiated_by: str | None = None,
) -> LedgerTransaction:
    txn = LedgerTransaction(
        kind=kind,
        status="posted",
        narration=narration,
        source_account_id=source.id,
        destination_account_id=destination.id,
        amount_paise=amount_paise,
        initiated_by=initiated_by,
        risk_score=5 if kind == "transfer" else None,
        created_at=when,
        posted_at=when,
    )
    db.add(txn)
    db.flush()
    db.add_all(
        [
            LedgerEntry(
                transaction_id=txn.id,
                account_id=source.id,
                direction="D",
                amount_paise=amount_paise,
                created_at=when,
            ),
            LedgerEntry(
                transaction_id=txn.id,
                account_id=destination.id,
                direction="C",
                amount_paise=amount_paise,
                created_at=when,
            ),
        ]
    )
    db.flush()
    return txn


def seed_demo_data(db: Session) -> None:
    if db.scalar(select(func.count(User.id))) > 0:
        return

    now = datetime.now(UTC)
    mumbai = Branch(ifsc="DBIN0000001", name="Mumbai Central", city="Mumbai")
    chennai = Branch(ifsc="DBIN0000002", name="Chennai T. Nagar", city="Chennai")
    db.add_all([mumbai, chennai])
    db.flush()

    pw = _demo_hash()
    aarav = User(email="aarav@dbi.demo", full_name="Aarav Sharma", password_hash=pw, role="customer", branch_id=mumbai.id)
    mira = User(email="mira@dbi.demo", full_name="Mira Patel", password_hash=pw, role="customer", branch_id=mumbai.id)
    ravi = User(email="ravi@dbi.demo", full_name="Ravi Kumar", password_hash=pw, role="customer", branch_id=chennai.id)
    teller = User(email="teller@dbi.demo", full_name="Tara Teller", password_hash=pw, role="teller", branch_id=mumbai.id)
    manager = User(email="manager@dbi.demo", full_name="Mohan Manager", password_hash=pw, role="manager", branch_id=mumbai.id)
    compliance = User(email="compliance@dbi.demo", full_name="Chitra Compliance", password_hash=pw, role="compliance", branch_id=mumbai.id)
    auditor = User(email="auditor@dbi.demo", full_name="Arun Auditor", password_hash=pw, role="auditor", branch_id=mumbai.id)
    admin = User(email="admin@dbi.demo", full_name="Aditi Admin", password_hash=pw, role="admin", branch_id=mumbai.id)
    db.add_all([aarav, mira, ravi, teller, manager, compliance, auditor, admin])
    db.flush()

    settlement = Account(
        number="000000000001",
        holder_name="Bank Settlement",
        account_type="settlement",
        is_internal=True,
        branch_id=mumbai.id,
    )
    aarav_savings = Account(number="201045678901", holder_name="Aarav Sharma", account_type="savings", user_id=aarav.id, branch_id=mumbai.id)
    aarav_current = Account(number="201045678902", holder_name="Aarav Sharma", account_type="current", user_id=aarav.id, branch_id=mumbai.id)
    mira_savings = Account(number="201045678903", holder_name="Mira Patel", account_type="savings", user_id=mira.id, branch_id=mumbai.id)
    ravi_savings = Account(number="201045678904", holder_name="Ravi Kumar", account_type="savings", user_id=ravi.id, branch_id=chennai.id)
    db.add_all([settlement, aarav_savings, aarav_current, mira_savings, ravi_savings])
    db.flush()

    for account, opening in [
        (aarav_savings, 50_000_000),
        (aarav_current, 4_250_000),
        (mira_savings, 7_120_000),
        (ravi_savings, 15_000_000),
    ]:
        _post(
            db,
            kind="opening_balance",
            narration="Opening balance",
            source=settlement,
            destination=account,
            amount_paise=opening,
            when=now - timedelta(days=45),
        )

    # A little history so velocity/average features are not empty. The mix below
    # also gives the local AI insight engine categories, a trend and one
    # deliberately unusual purchase to surface as an anomaly.
    _post(db, kind="transfer", narration="Monthly rent", source=aarav_savings, destination=mira_savings,
          amount_paise=2_500_000, when=now - timedelta(days=40), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="Monthly rent", source=aarav_savings, destination=mira_savings,
          amount_paise=2_500_000, when=now - timedelta(days=25), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="Monthly rent", source=aarav_savings, destination=mira_savings,
          amount_paise=2_500_000, when=now - timedelta(days=12), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="Dinner split", source=aarav_savings, destination=mira_savings,
          amount_paise=180_000, when=now - timedelta(days=5), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="BigBasket groceries", source=aarav_savings, destination=mira_savings,
          amount_paise=340_000, when=now - timedelta(days=8), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="Electricity bill payment", source=aarav_savings, destination=mira_savings,
          amount_paise=125_000, when=now - timedelta(days=20), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="Metro card recharge", source=aarav_savings, destination=mira_savings,
          amount_paise=30_000, when=now - timedelta(days=18), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="Pharmacy medicines", source=aarav_savings, destination=mira_savings,
          amount_paise=85_000, when=now - timedelta(days=15), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="Coffee and snacks", source=aarav_savings, destination=mira_savings,
          amount_paise=42_000, when=now - timedelta(days=2), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="Mutual fund SIP", source=aarav_savings, destination=settlement,
          amount_paise=500_000, when=now - timedelta(days=10), initiated_by=aarav.id)
    _post(db, kind="transfer", narration="New laptop purchase", source=aarav_savings, destination=mira_savings,
          amount_paise=1_850_000, when=now - timedelta(days=3), initiated_by=aarav.id)
    _post(db, kind="salary", narration="Salary credit", source=settlement, destination=aarav_savings,
          amount_paise=6_000_000, when=now - timedelta(days=20), initiated_by=aarav.id)

    db.add_all(
        [
            Payee(user_id=aarav.id, name="Mira Patel", account_number=mira_savings.number, ifsc="DBIN0000001", bank_name="Digital Bank of India", created_at=now - timedelta(days=10)),
            Payee(user_id=aarav.id, name="Ravi Kumar", account_number=ravi_savings.number, ifsc="DBIN0000002", bank_name="Digital Bank of India", created_at=now - timedelta(days=10)),
        ]
    )
    db.flush()

    append_audit(
        db,
        action="system.seed",
        entity_type="system",
        entity_id="demo-data",
        details={"users": 8, "accounts": 5, "note": "synthetic demo data only"},
        actor_role="system",
    )
    db.commit()
