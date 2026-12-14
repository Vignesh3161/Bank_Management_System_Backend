"""Google Gemini AI service using the official google-genai Interactions API.

All Gemini calls are grounded strictly in verified ledger & role-scoped database
aggregates, enforce role boundaries, use structured Pydantic JSON outputs, and
fail cleanly back to deterministic computation if offline or disabled.
"""

from __future__ import annotations

import json
import logging
import threading
from typing import Any, Literal

from pydantic import BaseModel, Field

from app import config

logger = logging.getLogger("dbi.gemini")

_CLIENT_LOCK = threading.Lock()
_CACHED_CLIENT: Any = None
_CACHED_KEY: str = ""


class GeminiInsightAnswer(BaseModel):
    answer: str = Field(
        description="Concise, direct 2-4 sentence natural-language answer grounded strictly in the provided INR ledger figures."
    )
    matched_topic: str = Field(
        description="Short lowercase topic tag such as threshold, comparison, upi, category, merchant, anomaly, recurring, forecast, income, or health."
    )
    supporting_facts: list[str] = Field(
        default_factory=list,
        description="Up to 4 crisp bullet strings with exact amounts or counts from the ledger summary.",
    )
    follow_ups: list[str] = Field(
        default_factory=list,
        description="Exactly 3 short natural-language follow-up questions appropriate for the user's role.",
    )


class GeminiRecommendation(BaseModel):
    title: str = Field(description="Short action headline (max 8 words).")
    detail: str = Field(description="1-2 sentence actionable explanation citing exact INR figures or shares.")
    impact: Literal["high", "medium", "positive"] = Field(
        description="Impact severity or positive signal."
    )


class GeminiExecutiveSummary(BaseModel):
    highlights: list[str] = Field(
        default_factory=list,
        description="3 to 5 concise one-line observations citing exact numbers from the report.",
    )
    recommendations: list[GeminiRecommendation] = Field(
        default_factory=list,
        description="2 to 4 prioritized recommendations grounded in the report.",
    )


def is_gemini_active() -> bool:
    """Return True when Gemini API integration is enabled and an API key is configured."""
    return bool(config.GEMINI_ENABLED and config.GEMINI_API_KEY)


def gemini_status() -> dict[str, Any]:
    active = is_gemini_active()
    return {
        "enabled": active,
        "model": config.GEMINI_MODEL if active else "deterministic-rules",
        "provider": "Google Gemini Interactions API" if active else "Deterministic Banking AI",
    }


def _get_client():
    """Lazily construct and reuse the official google.genai.Client."""
    global _CACHED_CLIENT, _CACHED_KEY
    key = config.GEMINI_API_KEY
    if not key:
        return None
    with _CLIENT_LOCK:
        if _CACHED_CLIENT is not None and _CACHED_KEY == key:
            return _CACHED_CLIENT
        from google import genai

        _CACHED_CLIENT = genai.Client(api_key=key)
        _CACHED_KEY = key
        return _CACHED_CLIENT


def _inr_str(paise: int | float) -> str:
    return f"₹{paise / 100:,.2f}"


def _build_grounded_context(
    *,
    report: dict,
    period_items: list[dict],
    fallback: dict,
    viewer_role: str,
) -> dict[str, Any]:
    """Assemble compact, privacy-safe numerical context for Gemini."""
    recent = sorted(
        period_items,
        key=lambda item: str(item.get("occurred_at") or ""),
        reverse=True,
    )[:20]
    upi_items = [item for item in period_items if item.get("kind") == "upi_qr"]
    upi_debits = [item for item in upi_items if item.get("direction") == "D"]
    upi_credits = [item for item in upi_items if item.get("direction") == "C"]

    return {
        "viewer_role": viewer_role,
        "scope": report.get("scope", "personal"),
        "period_days": report.get("period_days", 30),
        "account_count": len(report.get("account_ids", [])),
        "totals_inr": {
            "total_spent": _inr_str(report.get("total_spent_paise", 0)),
            "previous_spent": _inr_str(report.get("previous_spent_paise", 0)),
            "spend_change_pct": report.get("spend_change_pct"),
            "total_received": _inr_str(report.get("total_received_paise", 0)),
            "net_flow": _inr_str(report.get("net_paise", 0)),
            "forecast_next_30d_outflow": _inr_str(report.get("forecast_next_30d_paise", 0)),
            "projected_next_30d_inflow": _inr_str(report.get("projected_inflow_30d_paise", 0)),
            "recurring_commitments": _inr_str(report.get("recurring_paise", 0)),
            "discretionary_outflow": _inr_str(report.get("discretionary_paise", 0)),
            "savings_rate_pct": report.get("savings_rate_pct"),
            "health_score": f"{report.get('health_score', 50)}/100 ({report.get('health_label', 'Balanced')})",
            "upi_qr_debit_count": len(upi_debits),
            "upi_qr_debit_total": _inr_str(sum(i["amount_paise"] for i in upi_debits)),
            "upi_qr_credit_total": _inr_str(sum(i["amount_paise"] for i in upi_credits)),
        },
        "role_context": report.get("role_context", {}),
        "categories": [
            {
                "name": c["name"],
                "spent": _inr_str(c["spent_paise"]),
                "count": c["count"],
                "share_pct": c["share_pct"],
            }
            for c in report.get("categories", [])[:6]
        ],
        "anomalies": [
            {
                "narration": a["narration"],
                "amount": _inr_str(a["amount_paise"]),
                "category": a["category"],
                "severity": a["severity"],
                "reason": a["reason"],
            }
            for a in report.get("anomalies", [])[:4]
        ],
        "recurring_items": [
            {
                "narration": r["narration"],
                "avg_amount": _inr_str(r["avg_paise"]),
                "direction": "Debit" if r["direction"] == "D" else "Credit",
                "occurrences": r["occurrences"],
            }
            for r in report.get("recurring_items", [])[:6]
        ],
        "recent_transactions": [
            {
                "narration": item["narration"],
                "amount": _inr_str(item["amount_paise"]),
                "direction": "Debit" if item["direction"] == "D" else "Credit",
                "kind": item["kind"],
                "category": item["category"],
            }
            for item in recent
        ],
        "deterministic_query_match": {
            "matched_topic": fallback.get("matched_topic"),
            "exact_answer": fallback.get("answer"),
            "supporting_facts": fallback.get("supporting_facts", []),
        },
    }


def _role_system_prompt(viewer_role: str) -> str:
    if viewer_role == "customer":
        persona = (
            "You are the personal banking AI assistant for Digital Bank of India (DBI). "
            "Address the customer warmly in second person ('you', 'your'). Help them track spending, UPI QR transfers, "
            "recurring commitments, savings retention, and upcoming cashflow."
        )
    else:
        persona = (
            f"You are an enterprise banking intelligence copilot for a bank '{viewer_role}' at Digital Bank of India (DBI). "
            "Use objective third-person operational language ('scoped accounts', 'branch outflows', 'monitored customers'). "
            "Focus on risk exposure, approval queues, AML spikes, liquidity pacing, and compliance controls."
        )
    return (
        f"{persona}\n"
        "STRICT RULES:\n"
        "1. Rely ONLY on the supplied JSON ledger context and 'deterministic_query_match'. Never invent transactions, account balances, or numbers.\n"
        "2. Always format currency in Indian Rupees using the '₹' symbol with standard comma grouping.\n"
        "3. Keep 'answer' crisp (2-4 sentences), insightful, and directly responsive to the user's question.\n"
        "4. Populate 'supporting_facts' with up to 4 concise factual chips and 'follow_ups' with 3 relevant next questions."
    )


def ask_banking_assistant(
    *,
    question: str,
    history: list[dict],
    report: dict,
    period_items: list[dict],
    fallback: dict,
    viewer_role: str,
) -> dict | None:
    """Ask Gemini 4 Hydrogen for a structured, grounded banking answer, or return None on fallback."""
    if not is_gemini_active():
        return None

    try:
        client = _get_client()
        if client is None:
            return None

        context_payload = _build_grounded_context(
            report=report,
            period_items=period_items,
            fallback=fallback,
            viewer_role=viewer_role,
        )
        turns_text = ""
        if history:
            recent_turns = history[-6:]
            formatted = "\n".join(
                f"- {str(t.get('role', 'user')).upper()}: {str(t.get('text', '')).strip()[:280]}"
                for t in recent_turns
                if str(t.get("text", "")).strip()
            )
            if formatted:
                turns_text = f"\nRecent conversation:\n{formatted}\n"

        prompt = (
            f"Verified Ledger Context (JSON):\n{json.dumps(context_payload, ensure_ascii=False)}\n"
            f"{turns_text}\n"
            f"Current Question: {question}"
        )

        interaction = client.interactions.create(
            model=config.GEMINI_MODEL,
            input=prompt,
            system_instruction=_role_system_prompt(viewer_role),
            generation_config={"thinking_level": "low"},
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": GeminiInsightAnswer.model_json_schema(),
            },
            store=False,
        )
        raw_text = (interaction.output_text or "").strip()
        if not raw_text:
            return None
        parsed = GeminiInsightAnswer.model_validate_json(raw_text)
        return {
            "question": question.strip(),
            "matched_topic": parsed.matched_topic or fallback.get("matched_topic", "health"),
            "answer": parsed.answer.strip() or fallback["answer"],
            "supporting_facts": (parsed.supporting_facts or fallback.get("supporting_facts", []))[:4],
            "follow_ups": (parsed.follow_ups or fallback.get("follow_ups", []))[:3],
        }
    except Exception as exc:
        logger.warning("gemini_ask_fallback error=%s detail=%s", type(exc).__name__, exc)
        return None


def synthesize_executive_summary(*, report: dict, viewer_role: str) -> dict | None:
    """Optionally enrich executive highlights and recommendations via Gemini."""
    if not is_gemini_active():
        return None
    try:
        client = _get_client()
        if client is None:
            return None

        compact_report = {
            "viewer_role": viewer_role,
            "scope": report.get("scope"),
            "period_days": report.get("period_days"),
            "total_spent": _inr_str(report.get("total_spent_paise", 0)),
            "total_received": _inr_str(report.get("total_received_paise", 0)),
            "net_flow": _inr_str(report.get("net_paise", 0)),
            "spend_change_pct": report.get("spend_change_pct"),
            "savings_rate_pct": report.get("savings_rate_pct"),
            "forecast_30d": _inr_str(report.get("forecast_next_30d_paise", 0)),
            "health_score": report.get("health_score"),
            "health_label": report.get("health_label"),
            "role_context": report.get("role_context", {}),
            "top_categories": [
                {"name": c["name"], "spent": _inr_str(c["spent_paise"]), "share_pct": c["share_pct"]}
                for c in report.get("categories", [])[:4]
            ],
            "anomalies": [
                {"narration": a["narration"], "amount": _inr_str(a["amount_paise"]), "severity": a["severity"]}
                for a in report.get("anomalies", [])[:3]
            ],
        }
        interaction = client.interactions.create(
            model=config.GEMINI_MODEL,
            input=f"Summarize key executive highlights and recommendations for this report:\n{json.dumps(compact_report, ensure_ascii=False)}",
            system_instruction=(
                f"You generate executive highlights and recommendations for a bank '{viewer_role}' dashboard at Digital Bank of India. "
                "Use only numbers present in the JSON. Keep each highlight under 20 words and use ₹ formatting."
            ),
            generation_config={"thinking_level": "low"},
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": GeminiExecutiveSummary.model_json_schema(),
            },
            store=False,
        )
        raw_text = (interaction.output_text or "").strip()
        if not raw_text:
            return None
        parsed = GeminiExecutiveSummary.model_validate_json(raw_text)
        return {
            "highlights": [h.strip() for h in parsed.highlights if h.strip()][:5],
            "recommendations": [r.model_dump() for r in parsed.recommendations][:4],
        }
    except Exception as exc:
        logger.warning("gemini_summary_fallback error=%s detail=%s", type(exc).__name__, exc)
        return None
