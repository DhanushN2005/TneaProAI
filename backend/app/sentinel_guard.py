"""SentinelLayer integration for the RAG app (thin httpx client, no SDK install needed).

Env vars:
    SENTINEL_URL        gateway base URL (default http://localhost:8001)
    SENTINEL_KEY        API key; if unset, the guard is DISABLED (everything passes)
    SENTINEL_FAIL_MODE  "closed" (default): gateway unreachable -> block. "open": let the request through.
"""
import os
from dataclasses import dataclass, field
from typing import Any, List, Optional

import httpx

SENTINEL_URL = os.getenv("SENTINEL_URL", "http://localhost:8001").rstrip("/")
SENTINEL_KEY = os.getenv("SENTINEL_KEY")
FAIL_MODE = os.getenv("SENTINEL_FAIL_MODE", "closed").lower()
TIMEOUT = float(os.getenv("SENTINEL_TIMEOUT", "15"))

ENABLED = bool(SENTINEL_KEY)


@dataclass
class Verdict:
    blocked: bool = False
    text: Optional[str] = None          # sanitized text (or the original when nothing changed)
    decision: str = "allow"
    findings: List[Any] = field(default_factory=list)
    reason: str = ""


def _post(path: str, body: dict) -> dict:
    r = httpx.post(
        f"{SENTINEL_URL}/api/v1{path}",
        json=body,
        headers={"Authorization": f"Bearer {SENTINEL_KEY}"},
        timeout=TIMEOUT,
    )
    if r.status_code == 403:  # policy block
        return {"decision": "block", "findings": r.json().get("sentinel", {}).get("findings", [])}
    r.raise_for_status()
    return r.json()


def _scan(path: str, text: str) -> Verdict:
    if not ENABLED:
        return Verdict(text=text, decision="disabled")
    if not text or not text.strip():  # the gateway rejects empty text (422); nothing to scan
        return Verdict(text=text or "", decision="empty")
    try:
        data = _post(path, {"text": text})
    except Exception as e:  # gateway down, timeout, 5xx
        print(f"[sentinel] gateway error on {path}: {e}")
        if FAIL_MODE == "open":
            return Verdict(text=text, decision="unscanned", reason=str(e))
        return Verdict(blocked=True, decision="gateway_error", reason="security service unavailable")
    decision = data.get("decision", "allow")
    findings = data.get("findings", [])
    types = ", ".join(sorted({f.get("type", "?") for f in findings}))
    if decision == "block":
        return Verdict(blocked=True, decision=decision, findings=findings, reason=types)
    return Verdict(text=data.get("sanitized_text") or text, decision=decision, findings=findings, reason=types)


def check_input(text: str) -> Verdict:
    """Scan a user query: blocks prompt injection, redacts secrets/PII."""
    return _scan("/scan/input", text)


def check_output(text: str) -> Verdict:
    """Scan an LLM answer: blocks/redacts leaked secrets, PII and unsafe HTML/JS."""
    return _scan("/scan/output", text)


def check_document(content: str, source: str, source_type: str = "upload") -> Verdict:
    """Scan a document/chunk before it is indexed. blocked=True means do NOT index it."""
    if not ENABLED:
        return Verdict(text=content, decision="disabled")
    try:
        data = _post("/scan/document", {"content": content, "source": source, "source_type": source_type})
    except Exception as e:
        print(f"[sentinel] gateway error on /scan/document: {e}")
        if FAIL_MODE == "open":
            return Verdict(text=content, decision="unscanned", reason=str(e))
        return Verdict(blocked=True, decision="gateway_error", reason="security service unavailable")
    decision = data.get("decision", "allow")
    findings = data.get("findings", [])
    # "review" = suspicious (poisoned) -> keep out of the index until a human looks
    bad = decision in ("block", "review") or data.get("trust_level") == "untrusted"
    return Verdict(blocked=bad, text=content, decision=decision, findings=findings,
                   reason=", ".join(sorted({f.get("type", "?") for f in findings})))
