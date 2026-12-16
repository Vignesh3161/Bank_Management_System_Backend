"""Comprehensive seed data for ALL roles and ALL actions.

Populates every model table with realistic data so that every role can be
tested against every endpoint, including edge cases (frozen accounts,
insufficient funds, idempotency, reversals, pending approvals, etc.).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.models import (
    Account, AmlAlert, Approval, AuditAnchor, AuditLog, Branch, Card, EodRun,
    FraudScore, Hold, InterestConfiguration, JournalEntry, JournalLine,
    KycDocument, KycRecord, LedgerAccount, LedgerEntry, LedgerTransaction,
    Loan, LoanRepayment, NotificationTemplate, OutboxEvent, Payee, User,
    new_id,
)
from app.security import hash_password

DEMO_PASSWORD = "Demo@12345"
_HASH_CACHE: str | None = None


def _demo_hash() -> str:
    global _HASH_CACHE
    if _HASH_CACHE is None:
        _HASH_CACHE = hash_password(DEMO_PASSWORD)
    return _HASH_CACHE


def _now() -> datetime:
    return datetime.now(UTC)


def _post_txn(
    db: Session,
    *,
    kind: str,
    narration: str,
    source: Account | None,
    destination: Account | None,
    amount_paise: int,
    when: datetime,
    initiated_by: str | None = None,
    status: str = "posted",
    risk_score: int | None = None,
    approved_by: str | None = None,
) -> LedgerTransaction:
    txn = LedgerTransaction(
        kind=kind,
        status=status,
        narration=narration,
        source_account_id=source.id if source else None,
        destination_account_id=destination.id if destination else None,
        amount_paise=amount_paise,
        initiated_by=initiated_by,
        approved_by=approved_by,
        risk_score=risk_score,
        created_at=when,
        posted_at=when if status == "posted" else None,
    )
    db.add(txn)
    db.flush()

    if source and destination:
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


def seed_comprehensive_data(db: Session) -> None:
    """Seed comprehensive data for ALL roles and ALL actions."""

    if db.scalar(select(func.count(User.id))) > 0:
        return

    now = _now()
    pw = _demo_hash()

    # ------------------------------------------------------------------
    # Branches
    # ------------------------------------------------------------------
    mumbai = Branch(ifsc="DBIN0000001", name="Mumbai Central", city="Mumbai")
    delhi = Branch(ifsc="DBIN0000002", name="Delhi Connaught", city="Delhi")
    chennai = Branch(ifsc="DBIN0000003", name="Chennai T. Nagar", city="Chennai")
    db.add_all([mumbai, delhi, chennai])
    db.flush()

    # ------------------------------------------------------------------
    # Users - ALL ROLES
    # ------------------------------------------------------------------
    users_data = [
        # Customers
        ("aarav@dbi.demo", "Aarav Sharma", "customer", mumbai.id),
        ("mira@dbi.demo", "Mira Patel", "customer", mumbai.id),
        ("ravi@dbi.demo", "Ravi Kumar", "customer", chennai.id),
        ("priya@dbi.demo", "Priya Singh", "customer", delhi.id),
        ("neha@dbi.demo", "Neha Reddy", "customer", mumbai.id),
        # Additional customers
        ("sneha@dbi.demo", "Sneha Desai", "customer", mumbai.id),
        ("vikram@dbi.demo", "Vikram Patel", "customer", delhi.id),
        ("kavya@dbi.demo", "Kavya Nair", "customer", chennai.id),
        ("rohith@dbi.demo", "Rohith Menon", "customer", mumbai.id),
        ("diya@dbi.demo", "Diya Shah", "customer", delhi.id),
        ("karan@dbi.demo", "Karan Singh", "customer", chennai.id),
        ("ananya@dbi.demo", "Ananya Rao", "customer", mumbai.id),
        # Staff
        ("teller@dbi.demo", "Tara Teller", "teller", mumbai.id),
        ("teller2@dbi.demo", "Kiran Teller", "teller", delhi.id),
        ("manager@dbi.demo", "Mohan Manager", "manager", mumbai.id),
        ("manager2@dbi.demo", "Sita Manager", "manager", chennai.id),
        ("compliance@dbi.demo", "Chitra Compliance", "compliance", mumbai.id),
        ("auditor@dbi.demo", "Arun Auditor", "auditor", mumbai.id),
        ("admin@dbi.demo", "Aditi Admin", "admin", mumbai.id),
        ("super_admin@dbi.demo", "Super Admin", "super_admin", mumbai.id),
        ("finance@dbi.demo", "Finance Officer", "finance_officer", mumbai.id),
        ("kyc_officer@dbi.demo", "KYC Officer", "kyc_officer", mumbai.id),
        ("loan_officer@dbi.demo", "Loan Officer", "loan_officer", mumbai.id),
        # Edge case users
        ("frozen_customer@dbi.demo", "Frozen Customer", "customer", mumbai.id),
        ("dormant_customer@dbi.demo", "Dormant Customer", "customer", delhi.id),
        ("suspended_user@dbi.demo", "Suspended User", "customer", chennai.id),
    ]

    users = {}
    for email, name, role, branch_id in users_data:
        user = User(
            email=email,
            full_name=name,
            password_hash=_demo_hash(),
            role=role,
            branch_id=branch_id,
            status="suspended" if email == "suspended_user@dbi.demo" else "active",
        )
        db.add(user)
        db.flush()
        users[email] = user

    db.flush()

    # ------------------------------------------------------------------
    # Accounts - All types and statuses
    # ------------------------------------------------------------------
    settlement = Account(
        number="000000000001",
        holder_name="Bank Settlement",
        account_type="settlement",
        is_internal=True,
        branch_id=mumbai.id,
    )
    internal_gl = Account(
        number="000000000002",
        holder_name="Bank Internal GL",
        account_type="internal",
        is_internal=True,
        branch_id=mumbai.id,
    )

    # Aarav accounts (multiple, active)
    aarav_savings = Account(
        number="201045678901",
        holder_name="Aarav Sharma",
        account_type="savings",
        user_id=users["aarav@dbi.demo"].id,
        branch_id=mumbai.id,
    )
    aarav_current = Account(
        number="201045678902",
        holder_name="Aarav Sharma",
        account_type="current",
        user_id=users["aarav@dbi.demo"].id,
        branch_id=mumbai.id,
    )

    # Mira accounts
    mira_savings = Account(
        number="201045678903",
        holder_name="Mira Patel",
        account_type="savings",
        user_id=users["mira@dbi.demo"].id,
        branch_id=mumbai.id,
    )
    mira_current = Account(
        number="201045678904",
        holder_name="Mira Patel",
        account_type="current",
        user_id=users["mira@dbi.demo"].id,
        branch_id=mumbai.id,
    )

    # Ravi - low balance account (insufficient funds test)
    ravi_savings = Account(
        number="201045678905",
        holder_name="Ravi Kumar",
        account_type="savings",
        user_id=users["ravi@dbi.demo"].id,
        branch_id=chennai.id,
    )

    # Priya - high balance (high value transfer test)
    priya_savings = Account(
        number="201045678906",
        holder_name="Priya Singh",
        account_type="savings",
        user_id=users["priya@dbi.demo"].id,
        branch_id=delhi.id,
    )

    # Neha - frozen account
    neha_savings = Account(
        number="201045678907",
        holder_name="Neha Reddy",
        account_type="savings",
        user_id=users["neha@dbi.demo"].id,
        branch_id=mumbai.id,
        status="frozen",
    )

    # Frozen customer account
    frozen_acc = Account(
        number="201045678908",
        holder_name="Frozen Customer",
        account_type="savings",
        user_id=users["frozen_customer@dbi.demo"].id,
        branch_id=mumbai.id,
        status="frozen",
    )

    # Dormant account
    dormant_acc = Account(
        number="201045678909",
        holder_name="Dormant Customer",
        account_type="savings",
        user_id=users["dormant_customer@dbi.demo"].id,
        branch_id=delhi.id,
        status="dormant",
    )

    # Additional customer accounts
    sneha_savings = Account(
        number="201045678910",
        holder_name="Sneha Desai",
        account_type="savings",
        user_id=users["sneha@dbi.demo"].id,
        branch_id=mumbai.id,
    )
    sneha_current = Account(
        number="201045678911",
        holder_name="Sneha Desai",
        account_type="current",
        user_id=users["sneha@dbi.demo"].id,
        branch_id=mumbai.id,
    )
    vikram_savings = Account(
        number="201045678912",
        holder_name="Vikram Patel",
        account_type="savings",
        user_id=users["vikram@dbi.demo"].id,
        branch_id=delhi.id,
    )
    kavya_current = Account(
        number="201045678913",
        holder_name="Kavya Nair",
        account_type="current",
        user_id=users["kavya@dbi.demo"].id,
        branch_id=chennai.id,
    )
    rohith_savings = Account(
        number="201045678914",
        holder_name="Rohith Menon",
        account_type="savings",
        user_id=users["rohith@dbi.demo"].id,
        branch_id=mumbai.id,
    )
    diya_savings = Account(
        number="201045678915",
        holder_name="Diya Shah",
        account_type="savings",
        user_id=users["diya@dbi.demo"].id,
        branch_id=delhi.id,
    )
    karan_salary = Account(
        number="201045678916",
        holder_name="Karan Singh",
        account_type="salary",
        user_id=users["karan@dbi.demo"].id,
        branch_id=chennai.id,
    )
    ananya_savings = Account(
        number="201045678917",
        holder_name="Ananya Rao",
        account_type="savings",
        user_id=users["ananya@dbi.demo"].id,
        branch_id=mumbai.id,
    )

    db.add_all(
        [
            settlement,
            internal_gl,
            aarav_savings,
            aarav_current,
            mira_savings,
            mira_current,
            ravi_savings,
            priya_savings,
            neha_savings,
            frozen_acc,
            dormant_acc,
            sneha_savings,
            sneha_current,
            vikram_savings,
            kavya_current,
            rohith_savings,
            diya_savings,
            karan_salary,
            ananya_savings,
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Opening balances (settlement -> customer accounts)
    # ------------------------------------------------------------------
    opening_balances = [
        (aarav_savings, 50_000_000),   # ₹5,00,000
        (aarav_current, 4_250_000),    # ₹4,25,000
        (mira_savings, 7_120_000),     # ₹7,12,000
        (mira_current, 2_500_000),     # ₹2,50,000
        (ravi_savings, 50_000),        # ₹5,000 (low balance)
        (priya_savings, 1_00_00_000),  # ₹10,00,000 (high balance)
        (neha_savings, 3_00_000),      # ₹3,00,000
        (frozen_acc, 10_00_000),       # ₹10,00,000 (frozen with money)
        (dormant_acc, 8_00_000),       # ₹8,00,000
        # Additional customer accounts
        (sneha_savings, 25_00_000),    # ₹2,50,000
        (sneha_current, 15_00_000),    # ₹1,50,000
        (vikram_savings, 15_000),      # ₹1,500 (student account, very low)
        (kavya_current, 3_50_000),     # ₹3,50,000 (business account)
        (rohith_savings, 45_00_000),   # ₹4,50,000 (senior citizen)
        (diya_savings, 8_50_000),      # ₹8,50,000
        (karan_salary, 6_00_000),      # ₹6,00,000 (salary account)
        (ananya_savings, 2_00_000),    # ₹2,00,000 (freelancer)
    ]

    for account, opening in opening_balances:
        _post_txn(
            db,
            kind="opening_balance",
            narration="Opening balance",
            source=settlement,
            destination=account,
            amount_paise=opening,
            when=now - timedelta(days=45),
        )

    # ------------------------------------------------------------------
    # Transaction history (for fraud scoring, insights, velocity)
    # ------------------------------------------------------------------
    _post_txn(
        db,
        kind="transfer",
        narration="Monthly rent",
        source=aarav_savings,
        destination=mira_savings,
        amount_paise=2_500_000,
        when=now - timedelta(days=40),
        initiated_by=users["aarav@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="Monthly rent",
        source=aarav_savings,
        destination=mira_savings,
        amount_paise=2_500_000,
        when=now - timedelta(days=25),
        initiated_by=users["aarav@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="Monthly rent",
        source=aarav_savings,
        destination=mira_savings,
        amount_paise=2_500_000,
        when=now - timedelta(days=12),
        initiated_by=users["aarav@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="Dinner split",
        source=aarav_savings,
        destination=mira_savings,
        amount_paise=180_000,
        when=now - timedelta(days=5),
        initiated_by=users["aarav@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="BigBasket groceries",
        source=aarav_savings,
        destination=mira_savings,
        amount_paise=340_000,
        when=now - timedelta(days=8),
        initiated_by=users["aarav@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="salary",
        narration="Salary credit",
        source=settlement,
        destination=aarav_savings,
        amount_paise=6_000_000,
        when=now - timedelta(days=20),
        initiated_by=users["admin@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="High value transfer test",
        source=priya_savings,
        destination=aarav_savings,
        amount_paise=50_00_000,
        when=now - timedelta(days=3),
        initiated_by=users["priya@dbi.demo"].id,
        risk_score=85,
    )

    # Additional customer transaction history
    _post_txn(
        db,
        kind="salary",
        narration="Salary credit",
        source=settlement,
        destination=sneha_savings,
        amount_paise=3_50_000,
        when=now - timedelta(days=18),
        initiated_by=users["admin@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="Rent payment",
        source=sneha_savings,
        destination=kavya_current,
        amount_paise=1_50_000,
        when=now - timedelta(days=15),
        initiated_by=users["sneha@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="salary",
        narration="Monthly salary",
        source=settlement,
        destination=karan_salary,
        amount_paise=6_00_000,
        when=now - timedelta(days=20),
        initiated_by=users["admin@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="Freelance payment",
        source=karan_salary,
        destination=ananya_savings,
        amount_paise=45_000,
        when=now - timedelta(days=10),
        initiated_by=users["karan@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="Family transfer",
        source=rohith_savings,
        destination=diya_savings,
        amount_paise=2_00_000,
        when=now - timedelta(days=7),
        initiated_by=users["rohith@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="Grocery shopping",
        source=diya_savings,
        destination=vikram_savings,
        amount_paise=8_500,
        when=now - timedelta(days=2),
        initiated_by=users["diya@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="Subscription renewal",
        source=ananya_savings,
        destination=settlement,
        amount_paise=1_200,
        when=now - timedelta(days=1),
        initiated_by=users["ananya@dbi.demo"].id,
    )
    _post_txn(
        db,
        kind="transfer",
        narration="Weekend outing",
        source=sneha_current,
        destination=priya_savings,
        amount_paise=35_000,
        when=now - timedelta(days=4),
        initiated_by=users["sneha@dbi.demo"].id,
    )

    # ------------------------------------------------------------------
    # Payees
    # ------------------------------------------------------------------
    db.add_all(
        [
            Payee(
                user_id=users["aarav@dbi.demo"].id,
                name="Mira Patel",
                account_number=mira_savings.number,
                ifsc="DBIN0000001",
                bank_name="Digital Bank of India",
                created_at=now - timedelta(days=10),
            ),
            Payee(
                user_id=users["aarav@dbi.demo"].id,
                name="Ravi Kumar",
                account_number=ravi_savings.number,
                ifsc="DBIN0000003",
                bank_name="Digital Bank of India",
                created_at=now - timedelta(days=10),
            ),
            Payee(
                user_id=users["mira@dbi.demo"].id,
                name="Aarav Sharma",
                account_number=aarav_savings.number,
                ifsc="DBIN0000001",
                bank_name="Digital Bank of India",
                created_at=now - timedelta(days=10),
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # KYC Records (all statuses)
    # ------------------------------------------------------------------
    db.add_all(
        [
            KycRecord(
                customer_id=users["aarav@dbi.demo"].id,
                verification_type="identity",
                status="VERIFIED",
                reviewed_by=users["compliance@dbi.demo"].id,
                reviewed_at=now - timedelta(days=30),
                risk_score=10,
            ),
            KycRecord(
                customer_id=users["mira@dbi.demo"].id,
                verification_type="identity",
                status="VERIFIED",
                reviewed_by=users["compliance@dbi.demo"].id,
                reviewed_at=now - timedelta(days=25),
                risk_score=15,
            ),
            KycRecord(
                customer_id=users["ravi@dbi.demo"].id,
                verification_type="identity",
                status="PENDING",
                risk_score=None,
            ),
            KycRecord(
                customer_id=users["priya@dbi.demo"].id,
                verification_type="address",
                status="UNDER_REVIEW",
                reviewed_by=None,
                risk_score=40,
            ),
            KycRecord(
                customer_id=users["neha@dbi.demo"].id,
                verification_type="identity",
                status="REJECTED",
                reviewed_by=users["compliance@dbi.demo"].id,
                reviewed_at=now - timedelta(days=5),
                rejection_reason="Document mismatch",
                risk_score=80,
            ),
        ]
    )
    db.flush()

    db.add_all(
        [
            KycDocument(
                customer_id=users["aarav@dbi.demo"].id,
                document_type="pan",
                document_number="ABCDE1234F",
                storage_reference="encrypted://kyc/aarav/pan.pdf",
                verification_status="VERIFIED",
                uploaded_at=now - timedelta(days=35),
                verified_at=now - timedelta(days=30),
                verified_by=users["compliance@dbi.demo"].id,
            ),
            KycDocument(
                customer_id=users["ravi@dbi.demo"].id,
                document_type="aadhaar",
                document_number="123456789012",
                storage_reference="encrypted://kyc/ravi/aadhaar.pdf",
                verification_status="PENDING",
                uploaded_at=now - timedelta(days=2),
            ),
            KycDocument(
                customer_id=users["neha@dbi.demo"].id,
                document_type="passport",
                document_number="P1234567",
                storage_reference="encrypted://kyc/neha/passport.pdf",
                verification_status="REJECTED",
                uploaded_at=now - timedelta(days=10),
                verified_at=now - timedelta(days=5),
                verified_by=users["compliance@dbi.demo"].id,
            ),
        ]
    )
    db.flush()

    # Additional customer KYC records
    db.add_all(
        [
            KycRecord(
                customer_id=users["sneha@dbi.demo"].id,
                verification_type="identity",
                status="VERIFIED",
                reviewed_by=users["compliance@dbi.demo"].id,
                reviewed_at=now - timedelta(days=20),
                risk_score=12,
            ),
            KycRecord(
                customer_id=users["vikram@dbi.demo"].id,
                verification_type="identity",
                status="PENDING",
                risk_score=None,
            ),
            KycRecord(
                customer_id=users["kavya@dbi.demo"].id,
                verification_type="business",
                status="VERIFIED",
                reviewed_by=users["compliance@dbi.demo"].id,
                reviewed_at=now - timedelta(days=15),
                risk_score=25,
            ),
            KycRecord(
                customer_id=users["rohith@dbi.demo"].id,
                verification_type="identity",
                status="VERIFIED",
                reviewed_by=users["compliance@dbi.demo"].id,
                reviewed_at=now - timedelta(days=40),
                risk_score=8,
            ),
            KycRecord(
                customer_id=users["diya@dbi.demo"].id,
                verification_type="identity",
                status="PENDING",
                risk_score=None,
            ),
            KycRecord(
                customer_id=users["karan@dbi.demo"].id,
                verification_type="identity",
                status="VERIFIED",
                reviewed_by=users["compliance@dbi.demo"].id,
                reviewed_at=now - timedelta(days=10),
                risk_score=18,
            ),
            KycRecord(
                customer_id=users["ananya@dbi.demo"].id,
                verification_type="identity",
                status="UNDER_REVIEW",
                reviewed_by=None,
                risk_score=35,
            ),
        ]
    )
    db.flush()

    db.add_all(
        [
            KycDocument(
                customer_id=users["sneha@dbi.demo"].id,
                document_type="pan",
                document_number="FGHIJ5678K",
                storage_reference="encrypted://kyc/sneha/pan.pdf",
                verification_status="VERIFIED",
                uploaded_at=now - timedelta(days=25),
                verified_at=now - timedelta(days=20),
                verified_by=users["compliance@dbi.demo"].id,
            ),
            KycDocument(
                customer_id=users["vikram@dbi.demo"].id,
                document_type="aadhaar",
                document_number="234567890123",
                storage_reference="encrypted://kyc/vikram/aadhaar.pdf",
                verification_status="PENDING",
                uploaded_at=now - timedelta(days=3),
            ),
            KycDocument(
                customer_id=users["kavya@dbi.demo"].id,
                document_type="gstin",
                document_number="29ABCDE1234F1Z5",
                storage_reference="encrypted://kyc/kavya/gstin.pdf",
                verification_status="VERIFIED",
                uploaded_at=now - timedelta(days=20),
                verified_at=now - timedelta(days=15),
                verified_by=users["compliance@dbi.demo"].id,
            ),
            KycDocument(
                customer_id=users["rohith@dbi.demo"].id,
                document_type="passport",
                document_number="P9876543",
                storage_reference="encrypted://kyc/rohith/passport.pdf",
                verification_status="VERIFIED",
                uploaded_at=now - timedelta(days=45),
                verified_at=now - timedelta(days=40),
                verified_by=users["compliance@dbi.demo"].id,
            ),
            KycDocument(
                customer_id=users["diya@dbi.demo"].id,
                document_type="aadhaar",
                document_number="345678901234",
                storage_reference="encrypted://kyc/diya/aadhaar.pdf",
                verification_status="PENDING",
                uploaded_at=now - timedelta(days=4),
            ),
            KycDocument(
                customer_id=users["karan@dbi.demo"].id,
                document_type="pan",
                document_number="KLMNO9012P",
                storage_reference="encrypted://kyc/karan/pan.pdf",
                verification_status="VERIFIED",
                uploaded_at=now - timedelta(days=15),
                verified_at=now - timedelta(days=10),
                verified_by=users["compliance@dbi.demo"].id,
            ),
            KycDocument(
                customer_id=users["ananya@dbi.demo"].id,
                document_type="passport",
                document_number="P4567890",
                storage_reference="encrypted://kyc/ananya/passport.pdf",
                verification_status="PENDING",
                uploaded_at=now - timedelta(days=6),
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Loans (all statuses)
    # ------------------------------------------------------------------
    loan_pending = Loan(
        customer_id=users["ravi@dbi.demo"].id,
        loan_number="LN20260001",
        loan_type="personal",
        principal_amount=5_00_000,
        interest_rate=10.5,
        tenure_months=24,
        outstanding_principal=5_00_000,
        status="pending",
    )
    loan_approved = Loan(
        customer_id=users["mira@dbi.demo"].id,
        loan_number="LN20260002",
        loan_type="home",
        principal_amount=50_00_000,
        interest_rate=8.5,
        tenure_months=180,
        outstanding_principal=50_00_000,
        status="approved",
        approved_by=users["loan_officer@dbi.demo"].id,
        approved_at=now - timedelta(days=5),
        disbursed_at=now - timedelta(days=3),
    )
    loan_rejected = Loan(
        customer_id=users["neha@dbi.demo"].id,
        loan_number="LN20260003",
        loan_type="vehicle",
        principal_amount=10_00_000,
        interest_rate=12.0,
        tenure_months=60,
        outstanding_principal=10_00_000,
        status="rejected",
        approved_by=users["loan_officer@dbi.demo"].id,
        approved_at=now - timedelta(days=10),
    )
    loan_active = Loan(
        customer_id=users["aarav@dbi.demo"].id,
        loan_number="LN20260004",
        loan_type="personal",
        principal_amount=3_00_000,
        interest_rate=11.0,
        tenure_months=36,
        outstanding_principal=1_50_000,
        status="active",
        approved_by=users["loan_officer@dbi.demo"].id,
        approved_at=now - timedelta(days=60),
        disbursed_at=now - timedelta(days=55),
    )
    db.add_all([loan_pending, loan_approved, loan_rejected, loan_active])
    db.flush()

    # Loan repayments
    db.add_all(
        [
            LoanRepayment(
                loan_id=loan_active.id,
                installment_number=1,
                principal_component=40_000,
                interest_component=12_000,
                total_amount=52_000,
                due_date=(now - timedelta(days=30)).date(),
                paid_date=(now - timedelta(days=28)).date(),
                payment_status="paid",
            ),
            LoanRepayment(
                loan_id=loan_active.id,
                installment_number=2,
                principal_component=40_000,
                interest_component=11_000,
                total_amount=51_000,
                due_date=(now - timedelta(days=0)).date(),
                paid_date=None,
                payment_status="pending",
            ),
            LoanRepayment(
                loan_id=loan_active.id,
                installment_number=3,
                principal_component=40_000,
                interest_component=10_000,
                total_amount=50_000,
                due_date=(now + timedelta(days=30)).date(),
                paid_date=None,
                payment_status="pending",
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Cards (all statuses)
    # ------------------------------------------------------------------
    db.add_all(
        [
            Card(
                account_id=aarav_savings.id,
                card_number="4000123456789012",
                card_type="debit",
                card_status="active",
                cvv_hash="placeholder",
                pin_hash="placeholder",
                expiry_month=12,
                expiry_year=2028,
                daily_limit_paise=50_00_000,
                activated_at=now - timedelta(days=100),
            ),
            Card(
                account_id=mira_savings.id,
                card_number="4000987654321098",
                card_type="credit",
                card_status="blocked",
                cvv_hash="placeholder",
                pin_hash="placeholder",
                expiry_month=6,
                expiry_year=2027,
                daily_limit_paise=1_00_00_000,
            ),
            Card(
                account_id=ravi_savings.id,
                card_number="4000111122223333",
                card_type="debit",
                card_status="inactive",
                cvv_hash="placeholder",
                pin_hash=None,
                expiry_month=3,
                expiry_year=2026,
                daily_limit_paise=25_00_000,
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Chart of Accounts (Ledger Accounts)
    # ------------------------------------------------------------------
    db.add_all(
        [
            LedgerAccount(
                ledger_code="1001",
                ledger_name="Customer Savings Liability",
                account_type="liability",
                currency="INR",
            ),
            LedgerAccount(
                ledger_code="1002",
                ledger_name="Customer Current Liability",
                account_type="liability",
                currency="INR",
            ),
            LedgerAccount(
                ledger_code="2001",
                ledger_name="Bank Settlement Account",
                account_type="asset",
                currency="INR",
            ),
            LedgerAccount(
                ledger_code="3001",
                ledger_name="Interest Income",
                account_type="income",
                currency="INR",
            ),
            LedgerAccount(
                ledger_code="4001",
                ledger_name="Bank Charges Expense",
                account_type="expense",
                currency="INR",
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Holds (active and released)
    # ------------------------------------------------------------------
    # Active hold on Aarav's account
    hold_txn = _post_txn(
        db,
        kind="hold",
        narration="Hold for pending transfer",
        source=aarav_savings,
        destination=mira_savings,
        amount_paise=1_00_000,
        when=now - timedelta(hours=2),
        initiated_by=users["aarav@dbi.demo"].id,
        status="pending_otp",
    )
    db.add(
        Hold(
            account_id=aarav_savings.id,
            transaction_id=hold_txn.id,
            amount_paise=1_00_000,
            status="active",
            created_at=now - timedelta(hours=2),
        )
    )

    # Released hold
    released_hold_txn = _post_txn(
        db,
        kind="hold_release",
        narration="Released hold",
        source=aarav_savings,
        destination=settlement,
        amount_paise=50_000,
        when=now - timedelta(days=5),
        initiated_by=users["aarav@dbi.demo"].id,
        status="posted",
    )
    db.add(
        Hold(
            account_id=aarav_savings.id,
            transaction_id=released_hold_txn.id,
            amount_paise=50_000,
            status="released",
            created_at=now - timedelta(days=5),
        )
    )
    db.flush()

    # ------------------------------------------------------------------
    # Approvals (pending, approved, rejected)
    # ------------------------------------------------------------------
    high_value_txn = _post_txn(
        db,
        kind="transfer",
        narration="High value transfer pending approval",
        source=priya_savings,
        destination=aarav_savings,
        amount_paise=75_00_000,
        when=now - timedelta(hours=5),
        initiated_by=users["priya@dbi.demo"].id,
        status="pending_approval",
        risk_score=90,
    )
    db.add(
        Approval(
            transaction_id=high_value_txn.id,
            requested_by=users["priya@dbi.demo"].id,
            approver_id=None,
            status="pending",
            reason="Amount exceeds daily limit",
            created_at=now - timedelta(hours=5),
        )
    )

    approved_txn = _post_txn(
        db,
        kind="transfer",
        narration="Previously approved transfer",
        source=mira_savings,
        destination=ravi_savings,
        amount_paise=30_00_000,
        when=now - timedelta(days=2),
        initiated_by=users["mira@dbi.demo"].id,
        status="posted",
        approved_by=users["manager@dbi.demo"].id,
    )
    db.add(
        Approval(
            transaction_id=approved_txn.id,
            requested_by=users["mira@dbi.demo"].id,
            approver_id=users["manager@dbi.demo"].id,
            status="approved",
            reason="Verified and approved",
            created_at=now - timedelta(days=2),
            decided_at=now - timedelta(days=2),
        )
    )

    rejected_txn = _post_txn(
        db,
        kind="transfer",
        narration="Rejected transfer attempt",
        source=neha_savings,
        destination=priya_savings,
        amount_paise=5_00_000,
        when=now - timedelta(days=1),
        initiated_by=users["neha@dbi.demo"].id,
        status="rejected",
    )
    db.add(
        Approval(
            transaction_id=rejected_txn.id,
            requested_by=users["neha@dbi.demo"].id,
            approver_id=users["manager@dbi.demo"].id,
            status="rejected",
            reason="KYC not verified",
            created_at=now - timedelta(days=1),
            decided_at=now - timedelta(days=1),
        )
    )
    db.flush()

    # ------------------------------------------------------------------
    # Fraud Scores
    # ------------------------------------------------------------------
    db.add_all(
        [
            FraudScore(
                transaction_id=high_value_txn.id,
                score=90,
                model_version="rules-v1",
                features={
                    "amount": 75_00_000,
                    "hour": 22,
                    "new_payee": True,
                    "velocity_1h": 2,
                },
                top_factors=[
                    {"key": "amount", "label": "High amount", "weight": 30},
                    {"key": "night_time", "label": "Night transaction", "weight": 15},
                    {"key": "new_payee", "label": "New payee", "weight": 20},
                ],
                action="hold",
            ),
            FraudScore(
                transaction_id=_post_txn(
                    db,
                    kind="transfer",
                    narration="Low risk transfer",
                    source=aarav_savings,
                    destination=mira_savings,
                    amount_paise=50_000,
                    when=now - timedelta(hours=1),
                    initiated_by=users["aarav@dbi.demo"].id,
                ).id,
                score=15,
                model_version="rules-v1",
                features={"amount": 50_000, "hour": 14, "new_payee": False, "velocity_1h": 1},
                top_factors=[
                    {"key": "amount", "label": "Low amount", "weight": 0},
                ],
                action="allow",
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # AML Alerts
    # ------------------------------------------------------------------
    db.add_all(
        [
            AmlAlert(
                account_id=neha_savings.id,
                pattern="structuring",
                evidence={"amounts": [49_000, 49_500, 49_200], "window": "24h"},
                status="open",
            ),
            AmlAlert(
                account_id=priya_savings.id,
                pattern="high_value_international",
                evidence={"counterparty": "Foreign Entity", "amount": 1_00_00_000},
                status="under_review",
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Outbox Events (pending and sent)
    # ------------------------------------------------------------------
    db.add_all(
        [
            OutboxEvent(
                topic="ledger.transaction_reversed",
                aggregate_type="ledger_transaction",
                aggregate_id="pending-reversal-001",
                payload={"transaction_id": "pending-reversal-001", "reason": "Customer request"},
                status="pending",
                attempts=0,
            ),
            OutboxEvent(
                topic="ops.eod_completed",
                aggregate_type="eod_run",
                aggregate_id="eod-001",
                payload={"eod_run_id": "eod-001", "status": "balanced"},
                status="sent",
                attempts=1,
                processed_at=now - timedelta(days=1),
            ),
            OutboxEvent(
                topic="audit.anchor_requested",
                aggregate_type="audit_anchor",
                aggregate_id="anchor-001",
                payload={"anchor_id": "anchor-001", "head": "abc123"},
                status="pending",
                attempts=3,
                last_error="KMS unavailable",
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Audit Anchors
    # ------------------------------------------------------------------
    db.add(
        AuditAnchor(
            head_hash="a" * 64,
            record_count=150,
            note="Daily anchor",
            created_by=users["admin@dbi.demo"].id,
        )
    )
    db.flush()

    # ------------------------------------------------------------------
    # EOD Runs
    # ------------------------------------------------------------------
    db.add_all(
        [
            EodRun(
                business_date=(now - timedelta(days=2)).date(),
                status="balanced",
                details={
                    "trial_balance": {"debits": 10_00_00_000, "credits": 10_00_00_000, "difference": 0},
                    "exception_count": 0,
                },
                created_by=users["admin@dbi.demo"].id,
            ),
            EodRun(
                business_date=(now - timedelta(days=1)).date(),
                status="exception",
                details={
                    "trial_balance": {"debits": 10_00_00_500, "credits": 10_00_00_000, "difference": 500},
                    "exception_count": 1,
                },
                created_by=users["compliance@dbi.demo"].id,
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Interest Configurations
    # ------------------------------------------------------------------
    db.add_all(
        [
            InterestConfiguration(
                account_type="savings",
                annual_rate=3.5,
                compounding_frequency="quarterly",
                effective_from=(now - timedelta(days=365)).date(),
                is_active=True,
            ),
            InterestConfiguration(
                account_type="current",
                annual_rate=0.0,
                compounding_frequency="monthly",
                effective_from=(now - timedelta(days=365)).date(),
                is_active=True,
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Notification Templates
    # ------------------------------------------------------------------
    db.add_all(
        [
            NotificationTemplate(
                template_type="transfer_credit",
                channel="sms",
                subject=None,
                body="Your account {account} has been credited with ₹{amount}.",
                is_active=True,
            ),
            NotificationTemplate(
                template_type="transfer_debit",
                channel="sms",
                subject=None,
                body="Your account {account} has been debited ₹{amount}.",
                is_active=True,
            ),
            NotificationTemplate(
                template_type="otp",
                channel="sms",
                subject=None,
                body="Your OTP is {code}. Valid for 10 minutes.",
                is_active=True,
            ),
        ]
    )
    db.flush()

    # ------------------------------------------------------------------
    # Journal Entries (double-entry)
    # ------------------------------------------------------------------
    je1 = JournalEntry(
        transaction_id=new_id(),
        journal_reference="JE-2026-001",
        posting_date=now.date(),
        status="posted",
        created_at=now,
    )
    db.add(je1)
    db.flush()
    db.add_all(
        [
            JournalLine(
                journal_entry_id=je1.id,
                ledger_account_id=1,  # Customer Savings Liability
                debit_amount=1_00_000,
                credit_amount=0,
                currency="INR",
            ),
            JournalLine(
                journal_entry_id=je1.id,
                ledger_account_id=3,  # Bank Settlement
                debit_amount=0,
                credit_amount=1_00_000,
                currency="INR",
            ),
        ]
    )

    # ------------------------------------------------------------------
    # Audit Logs (seed some)
    # ------------------------------------------------------------------
    append_audit(
        db,
        action="system.seed_comprehensive",
        entity_type="system",
        entity_id="comprehensive-seed",
        details={
            "users": len(users_data),
            "accounts": 11,
            "branches": 3,
            "note": "comprehensive test data for all roles",
        },
        actor_role="system",
    )
    db.commit()

    print("✅ Comprehensive seed data loaded successfully")
    print(f"   Users: {len(users_data)}")
    print(f"   Branches: 3")
    print(f"   Accounts: 11")
    print(f"   Roles covered: customer, teller, manager, compliance, auditor, admin, super_admin, finance_officer, kyc_officer, loan_officer")
    print(f"   Edge cases: frozen, dormant, suspended, low balance, high balance, pending KYC, rejected KYC")