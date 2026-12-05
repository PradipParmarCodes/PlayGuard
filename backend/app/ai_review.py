"""Evidence based AI review of stored PlayGuard scan data."""

import json

import httpx

from app.config import settings


class AIReviewError(Exception):
    pass


def review_app_evidence(package_name: str, listing: dict, summary: dict) -> dict:
    if not settings.openai_api_key:
        raise AIReviewError("AI review is not configured. Set OPENAI_API_KEY on the backend.")

    evidence = {
        "package_name": package_name,
        "title": listing.get("title"),
        "short_description": listing.get("short_description"),
        "full_description": listing.get("full_description"),
        "public_store": listing.get("public_store"),
        "detected_sdks": summary.get("detected_sdks"),
        "permissions": summary.get("permissions"),
        "apk_inspected": bool(summary.get("permissions") or summary.get("detected_sdks")),
    }
    instructions = (
        "You are reviewing evidence from an Android app for a developer. Analyze meaning and actual "
        "payment mechanics, not keyword matches. Distinguish virtual game currency and generic purchases "
        "from deposits, stakes, wagering, and cashable prizes. Treat store descriptions as claims, and "
        "SDK presence as circumstantial. Never invent gameplay, policy violations, legal requirements, "
        "or country restrictions. If evidence is insufficient, use uncertain. Return one JSON object with "
        "classification (non_gambling, simulated_gambling, real_money_gambling, uncertain), "
        "confidence (low, medium, high), explanation (string), problems (array of objects with "
        "issue, evidence, action), missing_evidence (array of strings), and country_action "
        "(no_change or verify_eligibility). Quote only exact evidence present in the supplied data. "
        "Do not recommend disabling individual countries without verified licenses and market policy data."
    )
    try:
        with httpx.Client(timeout=35) as client:
            response = client.post(
                "https://api.openai.com/v1/responses",
                headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                json={
                    "model": settings.openai_review_model,
                    "instructions": instructions,
                    "input": json.dumps(evidence, ensure_ascii=False)[:20000],
                    "text": {"format": {"type": "json_object"}},
                    "store": False,
                },
            )
            response.raise_for_status()
            payload = response.json()
        output = "".join(
            part.get("text", "")
            for item in payload.get("output", [])
            for part in item.get("content", [])
            if part.get("type") == "output_text"
        )
        result = json.loads(output)
        if result.get("classification") not in {"non_gambling", "simulated_gambling", "real_money_gambling", "uncertain"}:
            raise ValueError("Invalid AI classification")
        if result.get("country_action") not in {"no_change", "verify_eligibility"}:
            raise ValueError("Invalid country action")
        if result.get("confidence") not in {"low", "medium", "high"} or not isinstance(result.get("explanation"), str):
            raise ValueError("Invalid AI explanation")
        if not isinstance(result.get("problems"), list) or not isinstance(result.get("missing_evidence"), list):
            raise ValueError("Invalid AI evidence")
        if any(not isinstance(item, dict) or not all(isinstance(item.get(key), str) for key in ("issue", "evidence", "action")) for item in result["problems"]):
            raise ValueError("Invalid AI problem")
        if any(not isinstance(item, str) for item in result["missing_evidence"]):
            raise ValueError("Invalid missing evidence")
        result["source"] = "AI review of stored Play Console listing and scan evidence"
        return result
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        raise AIReviewError("AI review failed. Check the API key, model, and connection, then retry.") from exc
