"""Local semantic search over audit rows and transactions.

Embeddings are generated with a small static model (Model2Vec / potion-base-8M).
No external API key is required. Vectors are stored as packed float32 blobs in
SQLite/Postgres and scored in Python with cosine similarity, which keeps the
demo portable (pgvector is not required). On PostgreSQL the same vectors can be
moved to a pgvector column/index later without changing the search contract.
"""

from __future__ import annotations

import hashlib
import math
import re
from array import array
from typing import Iterable

from sqlalchemy import String, cast, select
from sqlalchemy.orm import Session

from app.config import SEMANTIC_FORCE_HASH, SEMANTIC_MODEL, SEMANTIC_SEARCH_ENABLED
from app.models import Account, AuditLog, LedgerTransaction, SearchDocument, utcnow

MODEL_NAME = SEMANTIC_MODEL
MODEL_VERSION = f"{SEMANTIC_MODEL.rsplit('/', 1)[-1]}-v3"
_EMBEDDER = None
# Cached L2-normalized unit vectors keyed by (doc_id, model_version, updated_iso).
_VECTOR_CACHE: dict[tuple[str, str, str], list[float]] = {}
_VECTOR_CACHE_LIMIT = 4096
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _normalize_unit(vector: list[float]) -> list[float]:
    norm = math.sqrt(math.fsum(v * v for v in vector))
    if norm == 0.0:
        return vector
    inv = 1.0 / norm
    return [v * inv for v in vector]


class _HashEmbedder:
    """Deterministic subword + token n-gram embedder when offline."""

    def __init__(self, dimensions: int = 256) -> None:
        self.dimensions = dimensions

    def encode(self, texts: list[str]) -> list[list[float]]:
        result: list[list[float]] = []
        for text in texts:
            vector = [0.0] * self.dimensions
            tokens = _TOKEN_RE.findall(text.lower())
            for token in tokens:
                digest = hashlib.md5(token.encode()).digest()
                index = int.from_bytes(digest[:2], "big") % self.dimensions
                sign = 1.0 if digest[2] % 2 == 0 else -1.0
                vector[index] += sign * 1.4
                # Character 3-grams give fuzzy prefix/morphological recall.
                if len(token) >= 4:
                    for pos in range(len(token) - 2):
                        gram = token[pos : pos + 3]
                        gd = hashlib.md5(gram.encode()).digest()
                        gi = int.from_bytes(gd[:2], "big") % self.dimensions
                        gs = 1.0 if gd[2] % 2 == 0 else -1.0
                        vector[gi] += gs * 0.45
            result.append(_normalize_unit(vector))
        return result


def _embedder():
    global _EMBEDDER
    if _EMBEDDER is None:
        if SEMANTIC_FORCE_HASH or MODEL_NAME == "hash":
            _EMBEDDER = _HashEmbedder()
        else:
            try:
                from model2vec import StaticModel

                try:
                    _EMBEDDER = StaticModel.from_pretrained(MODEL_NAME, force_download=False)
                except TypeError:
                    # Older model2vec releases do not expose force_download.
                    _EMBEDDER = StaticModel.from_pretrained(MODEL_NAME)
            except Exception:
                _EMBEDDER = _HashEmbedder()
    return _EMBEDDER


def model_label() -> str:
    if isinstance(_EMBEDDER, _HashEmbedder) or SEMANTIC_FORCE_HASH or MODEL_NAME == "hash":
        return "hash-embed-v1 (local fallback)"
    return MODEL_NAME


def embed_texts(texts: list[str]) -> list[list[float]]:
    if not texts:
        return []
    vectors = _embedder().encode(texts)
    normalized: list[list[float]] = []
    for vector in vectors:
        if hasattr(vector, "astype"):
            normalized.append([float(x) for x in vector.astype("float32").tolist()])
        elif hasattr(vector, "tolist"):
            normalized.append([float(x) for x in vector.tolist()])
        else:
            normalized.append([float(x) for x in vector])
    return normalized


def pack_vector(vector: Iterable[float]) -> bytes:
    return array("f", [float(value) for value in vector]).tobytes()


def unpack_vector(blob: bytes) -> list[float]:
    values = array("f")
    values.frombytes(blob)
    return values.tolist()


def cosine_similarity(left: list[float], right: list[float]) -> float:
    dot = sum(a * b for a, b in zip(left, right))
    left_norm = math.sqrt(sum(a * a for a in left))
    right_norm = math.sqrt(sum(b * b for b in right))
    if left_norm == 0 or right_norm == 0:
        return 0.0
    return dot / (left_norm * right_norm)


def _upsert_doc(
    db: Session,
    *,
    source_type: str,
    source_id: str,
    title: str,
    content: str,
    metadata: dict,
    embedding: list[float],
) -> None:
    doc = db.scalar(
        select(SearchDocument).where(
            SearchDocument.source_type == source_type,
            SearchDocument.source_id == source_id,
        )
    )
    if doc is None:
        doc = SearchDocument(source_type=source_type, source_id=source_id)
        db.add(doc)
    doc.title = title
    doc.content = content
    doc.doc_metadata = metadata
    doc.embedding = pack_vector(embedding)
    doc.model_version = MODEL_VERSION
    doc.updated_at = utcnow()


def _audit_text(row: AuditLog) -> tuple[str, str, dict]:
    details = row.details or {}
    parts = [
        f"action: {row.action}",
        f"entity: {row.entity_type} {row.entity_id or ''}".strip(),
        f"actor role: {row.actor_role}",
        f"details: {' '.join(f'{k}={v}' for k, v in details.items())}",
    ]
    return row.action, ". ".join(parts), {
        "action": row.action,
        "entity_type": row.entity_type,
        "entity_id": row.entity_id,
        "actor_role": row.actor_role,
        "occurred_at": row.occurred_at.isoformat() if row.occurred_at else None,
    }


def _transaction_text(
    row: LedgerTransaction,
    accounts_by_id: dict[str, Account] | None = None,
) -> tuple[str, str, dict]:
    rupees = row.amount_paise / 100
    amount_text = f"{rupees:.2f} inr ({row.amount_paise} paise)"
    parties: list[str] = []
    if accounts_by_id:
        src = accounts_by_id.get(row.source_account_id or "")
        dst = accounts_by_id.get(row.destination_account_id or "")
        if src:
            parties.append(f"from {src.holder_name} {src.number}")
        if dst:
            parties.append(f"to {dst.holder_name} {dst.number}")

    parts = [
        f"{row.kind.replace('_', ' ')}",
        f"status {row.status.replace('_', ' ')}",
        row.narration,
        *parties,
        f"amount {amount_text}",
    ]
    if row.risk_score is not None:
        parts.append(f"risk score {row.risk_score}")
    if row.decision_reason:
        parts.append(f"decision {row.decision_reason}")
    title = f"{row.kind.replace('_', ' ').title()} {row.status.replace('_', ' ')}"
    return title, ". ".join(parts), {
        "kind": row.kind,
        "status": row.status,
        "amount_paise": row.amount_paise,
        "risk_score": row.risk_score,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def index_audit_row(db: Session, row: AuditLog) -> None:
    if not SEMANTIC_SEARCH_ENABLED:
        return
    title, content, metadata = _audit_text(row)
    vector = embed_texts([content])[0]
    _upsert_doc(
        db,
        source_type="audit",
        source_id=str(row.id),
        title=title,
        content=content,
        metadata=metadata,
        embedding=vector,
    )


def index_transaction(db: Session, row: LedgerTransaction) -> None:
    if not SEMANTIC_SEARCH_ENABLED:
        return
    acct_ids = [aid for aid in (row.source_account_id, row.destination_account_id) if aid]
    accounts_by_id: dict[str, Account] = {}
    if acct_ids:
        for acct in db.scalars(select(Account).where(Account.id.in_(acct_ids))).all():
            accounts_by_id[acct.id] = acct
    title, content, metadata = _transaction_text(row, accounts_by_id)
    vector = embed_texts([content])[0]
    _upsert_doc(
        db,
        source_type="transaction",
        source_id=row.id,
        title=title,
        content=content,
        metadata=metadata,
        embedding=vector,
    )


def reset_embedder_for_tests() -> None:
    global _EMBEDDER
    _EMBEDDER = None
    _VECTOR_CACHE.clear()


def backfill_missing(db: Session, *, limit: int = 500) -> int:
    if not SEMANTIC_SEARCH_ENABLED:
        return 0
    indexed_audit_subq = select(SearchDocument.source_id).where(
        SearchDocument.source_type == "audit",
        SearchDocument.model_version == MODEL_VERSION,
    )
    indexed_txn_subq = select(SearchDocument.source_id).where(
        SearchDocument.source_type == "transaction",
        SearchDocument.model_version == MODEL_VERSION,
    )

    audit_rows = db.scalars(
        select(AuditLog)
        .where(~cast(AuditLog.id, String).in_(indexed_audit_subq))
        .order_by(AuditLog.id.desc())
        .limit(limit)
    ).all()
    txn_rows = db.scalars(
        select(LedgerTransaction)
        .where(~LedgerTransaction.id.in_(indexed_txn_subq))
        .order_by(LedgerTransaction.created_at.desc())
        .limit(limit)
    ).all()

    accounts_by_id: dict[str, Account] = {}
    acct_ids = {
        aid
        for row in txn_rows
        for aid in (row.source_account_id, row.destination_account_id)
        if aid
    }
    if acct_ids:
        for acct in db.scalars(select(Account).where(Account.id.in_(acct_ids))).all():
            accounts_by_id[acct.id] = acct

    pending: list[tuple[str, str, str, str, dict]] = []
    for row in audit_rows:
        title, content, metadata = _audit_text(row)
        pending.append(("audit", str(row.id), title, content, metadata))
    for row in txn_rows:
        title, content, metadata = _transaction_text(row, accounts_by_id)
        pending.append(("transaction", row.id, title, content, metadata))

    if not pending:
        return 0

    vectors = embed_texts([item[3] for item in pending])
    for item, vector in zip(pending, vectors):
        source_type, source_id, title, content, metadata = item
        _upsert_doc(
            db,
            source_type=source_type,
            source_id=source_id,
            title=title,
            content=content,
            metadata=metadata,
            embedding=vector,
        )
    db.commit()
    return len(pending)


def _cached_unit_vector(doc: SearchDocument) -> list[float]:
    updated_key = doc.updated_at.isoformat() if doc.updated_at else ""
    key = (doc.id, doc.model_version, updated_key)
    cached = _VECTOR_CACHE.get(key)
    if cached is not None:
        return cached
    unit = _normalize_unit(unpack_vector(doc.embedding))
    if len(_VECTOR_CACHE) >= _VECTOR_CACHE_LIMIT:
        _VECTOR_CACHE.clear()
    _VECTOR_CACHE[key] = unit
    return unit


def _lexical_score(query_lower: str, query_tokens: list[str], title: str, content: str) -> float:
    if not query_tokens:
        return 0.0
    haystack = f"{title} {content}".lower()
    doc_tokens = set(_TOKEN_RE.findall(haystack))
    if not doc_tokens:
        return 0.0

    exact_hits = sum(1 for qt in query_tokens if qt in doc_tokens)
    prefix_hits = 0
    for qt in query_tokens:
        if qt in doc_tokens:
            prefix_hits += 1
        elif len(qt) >= 3 and any(dt.startswith(qt) or qt.startswith(dt) for dt in doc_tokens if len(dt) >= 3):
            prefix_hits += 0.65

    recall = exact_hits / len(query_tokens)
    fuzzy_recall = prefix_hits / len(query_tokens)
    phrase_bonus = 0.2 if len(query_lower) >= 3 and query_lower in haystack else 0.0
    return min(1.0, 0.55 * recall + 0.35 * fuzzy_recall + phrase_bonus)


def semantic_search(
    db: Session,
    *,
    query: str,
    source_types: set[str] | None = None,
    limit: int = 8,
    visible_transaction_ids: set[str] | None = None,
) -> list[dict]:
    cleaned = query.strip()
    if not cleaned or not SEMANTIC_SEARCH_ENABLED:
        return []
    source_types = source_types or {"audit", "transaction"}

    # Pre-filter by allowed transaction visibility at the query layer when restricted.
    stmt = select(SearchDocument).where(
        SearchDocument.source_type.in_(sorted(source_types)),
        SearchDocument.model_version == MODEL_VERSION,
    )
    if visible_transaction_ids is not None and "transaction" in source_types:
        if "audit" not in source_types and not visible_transaction_ids:
            return []
        if "audit" in source_types:
            stmt = stmt.where(
                (SearchDocument.source_type != "transaction")
                | (SearchDocument.source_id.in_(visible_transaction_ids))
            )
        else:
            stmt = stmt.where(SearchDocument.source_id.in_(visible_transaction_ids))

    docs = db.scalars(stmt).all()
    if not docs:
        return []

    query_lower = cleaned.lower()
    query_tokens = _TOKEN_RE.findall(query_lower)
    query_unit = _normalize_unit(embed_texts([cleaned])[0])

    scored: list[dict] = []
    for doc in docs:
        doc_unit = _cached_unit_vector(doc)
        sem_score = max(0.0, float(math.fsum(a * b for a, b in zip(query_unit, doc_unit))))
        lex_score = _lexical_score(query_lower, query_tokens, doc.title, doc.content)
        if lex_score == 0.0 and sem_score < 0.42:
            continue
        hybrid = min(1.0, max(0.0, 0.52 * sem_score + 0.48 * lex_score))
        if hybrid < 0.18 and lex_score < 0.2:
            continue
        scored.append(
            {
                "source_type": doc.source_type,
                "source_id": doc.source_id,
                "title": doc.title,
                "snippet": doc.content[:240],
                "score": round(hybrid, 4),
                "metadata": doc.doc_metadata,
            }
        )
    scored.sort(key=lambda item: item["score"], reverse=True)
    return scored[:limit]
