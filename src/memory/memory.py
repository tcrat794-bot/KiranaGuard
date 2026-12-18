"""
memory.py — The ONLY module in KiranaGuard that talks to Geniffy (server-side).

Follows the PS-06 Geniffy integration contract:
  - One shared Geniffy client per process reading GENIFFY_API_KEY from env
  - Per-user isolated spaces: client.space(f"user_{user_id}")
  - Core functions: space_for, recall, remember, forget
  - Visibility & correction helpers: inspect_memory (uses context + list), correct_memory, wait_for_source
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv
from geniffy import Geniffy, GeniffyError, NotFoundError

load_dotenv(Path(__file__).resolve().parents[2] / ".env")

logger = logging.getLogger("kiranaguard.memory")

_client: Optional[Geniffy] = None


def _read_geniffy_api_key() -> str:
    return (os.getenv("GENIFFY_API_KEY") or os.getenv("Geniffy_API_Key") or "").strip()


def _get_client() -> Geniffy:
    """Return a single shared Geniffy client per process."""
    global _client
    if _client is None:
        api_key = _read_geniffy_api_key()
        if not api_key:
            raise RuntimeError(
                "GENIFFY_API_KEY is not set. Add it to your .env file on the server."
            )
        _client = Geniffy(api_key=api_key)
    return _client


def is_configured() -> bool:
    """Return True if GENIFFY_API_KEY is present in the environment."""
    return bool(_read_geniffy_api_key())


def _log_geniffy_error(action: str, exc: GeniffyError) -> str:
    """Log Geniffy errors with X-Request-ID when available."""
    request_id = getattr(exc, "request_id", None) or getattr(exc, "x_request_id", None)
    logger.error(
        "Geniffy %s failed (X-Request-ID=%s): %s",
        action,
        request_id or "n/a",
        exc,
    )
    return f"Geniffy error during {action} (X-Request-ID: {request_id or 'n/a'}): {exc}"


def space_for(user_id: str) -> Geniffy:
    """Return the isolated Geniffy memory space for a signed-in shop/user."""
    clean_id = user_id.strip() or "default_shop"
    return _get_client().space(f"user_{clean_id}")


def recall(user_id: str, cue: str) -> str:
    """
    Recall pre-compiled memory briefing for a user/shop before the app acts.
    Returns 'Nothing is known about this user yet.' if empty.
    """
    try:
        result = space_for(user_id).briefing(cue=cue)
        return result.strip() if result and result.strip() else "Nothing is known about this user yet."
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("recall/briefing", exc)) from exc


def remember(user_id: str, user_message: str, title: Optional[str] = None) -> dict[str, Any]:
    """
    Save a user action, observation, or outcome to Geniffy.
    Only saves user-submitted facts/outcomes — never AI guesses.
    """
    try:
        source = space_for(user_id).memories.add(
            messages=[{"role": "user", "content": user_message}],
            title=title,
        )
        return {
            "source_id": getattr(source, "id", None),
            "status": getattr(source, "status", "queued"),
        }
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("remember/add", exc)) from exc


def inspect_memory(user_id: str, question: str = "What do you remember about customers, credit history, and suppliers?") -> dict[str, Any]:
    """
    Make memory visible for the 'What do you remember?' view using context() and memories.list().
    """
    try:
        mem = space_for(user_id)
        summary = mem.context(question)
        page = mem.memories.list(limit=30)
        items = []
        for m in getattr(page, "items", []) or getattr(page, "memories", []) or []:
            items.append(
                {
                    "id": getattr(m, "id", None),
                    "text": getattr(m, "text", None) or getattr(m, "content", str(m)),
                    "kind": getattr(m, "kind", None),
                }
            )
        return {
            "context": summary or "No memories stored yet for this shop.",
            "items": items,
        }
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("inspect_memory", exc)) from exc


def correct_memory(user_id: str, memory_id: int, new_text: str) -> dict[str, Any]:
    """Correct an inaccurate or outdated memory in place."""
    try:
        return space_for(user_id).memories.correct(memory_id=memory_id, text=new_text)
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("correct_memory", exc)) from exc


def delete_memory(user_id: str, memory_id: int) -> None:
    """Delete a single memory item by ID (e.g., after a credit log is settled)."""
    try:
        space_for(user_id).memories.delete(memory_id=memory_id)
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("delete_memory", exc)) from exc


def forget(user_id: str) -> None:
    """Erase all memories in the user's isolated space ('Forget me')."""
    _RECENT_LEDGER_CACHE.pop(user_id, None)
    try:
        clean_id = user_id.strip() or "default_shop"
        _get_client().forget_space(f"user_{clean_id}")
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("forget_space", exc)) from exc


def wait_for_source(user_id: str, source_id: str, timeout: float = 90.0) -> Any:
    """Wait until Geniffy finishes indexing a source (used in integration tests)."""
    try:
        return space_for(user_id).sources.wait(source_id=source_id, timeout=timeout)
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("sources.wait", exc)) from exc


LEDGER_PATH = "/db/ledger.json"
AUTH_SPACE = "_kg_auth_registry"
AUTH_STATE_PATH = "/db/auth_state.json"
_RECENT_LEDGER_CACHE: dict[str, list[dict[str, Any]]] = {}


def _read_ledger_raw(user_id: str) -> list[dict[str, Any]]:
    try:
        f = space_for(user_id).files.get(LEDGER_PATH)
        data = json.loads(f.text or "[]")
        return data if isinstance(data, list) else []
    except NotFoundError:
        return []
    except json.JSONDecodeError:
        return []
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("files.get", exc)) from exc


def save_ledger_entry(
    user_id: str,
    category: str,
    entity_name: str,
    outcome_text: str,
    actor_gmail: str,
    shop_type: str = "Retail Shop",
) -> dict[str, Any]:
    """
    Persist a shop outcome to BOTH Geniffy semantic memory (memories.add)
    and Geniffy's per-shop structured JSON file (/db/ledger.json).
    """
    if category == "credit":
        note = f"[{shop_type} · credit] Customer {entity_name} (logged by {actor_gmail}): {outcome_text}"
        title = f"{shop_type} credit log: {entity_name}"
    else:
        note = f"[{shop_type} · supplier] Supplier {entity_name} (logged by {actor_gmail}): {outcome_text}"
        title = f"{shop_type} supplier log: {entity_name}"

    mem_res = remember(user_id, user_message=note, title=title)

    entry = {
        "id": uuid.uuid4().hex[:10],
        "shop_type": shop_type,
        "category": category,
        "entity_name": entity_name,
        "outcome_text": outcome_text,
        "logged_by": actor_gmail,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        records = _read_ledger_raw(user_id)
        records.insert(0, entry)
        space_for(user_id).files.put(
            LEDGER_PATH,
            json.dumps(records[:200], indent=2),
            labels={"kind": "ledger"},
        )
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("files.put", exc)) from exc

    cached = [e for e in _RECENT_LEDGER_CACHE.get(user_id, []) if e.get("id") != entry["id"]]
    cached.insert(0, entry)
    _RECENT_LEDGER_CACHE[user_id] = cached[:50]
    return {"saved_note": note, "entry": entry, "geniffy": mem_res}


def list_ledger_entries(
    user_id: str, category: Optional[str] = None, limit: int = 50
) -> list[dict[str, Any]]:
    """Read structured shop ledger entries stored in Geniffy (/db/ledger.json)."""
    records = _read_ledger_raw(user_id)
    if category:
        records = [r for r in records if r.get("category") == category]
    return records[:limit]


def delete_ledger_entry(user_id: str, entry_id: str) -> bool:
    """Remove a settled record from Geniffy's structured ledger (/db/ledger.json)."""
    if user_id in _RECENT_LEDGER_CACHE:
        _RECENT_LEDGER_CACHE[user_id] = [
            r for r in _RECENT_LEDGER_CACHE[user_id] if r.get("id") != entry_id
        ]
    records = _read_ledger_raw(user_id)
    filtered = [r for r in records if r.get("id") != entry_id]
    if len(filtered) == len(records):
        return False
    try:
        space_for(user_id).files.put(
            LEDGER_PATH,
            json.dumps(filtered, indent=2),
            labels={"kind": "ledger"},
        )
        return True
    except GeniffyError as exc:
        raise RuntimeError(_log_geniffy_error("files.put", exc)) from exc


def recall_with_ledger(user_id: str, cue: str, category: str, entity_name: str) -> str:
    """
    Recall Geniffy briefing() and instantly merge any matching structured ledger entries
    (from in-memory write-through cache or /db/ledger.json) so newly logged outcomes
    take effect immediately without waiting 2-5s for async semantic indexing.
    """
    recalled = recall(user_id, cue=cue)
    target = (entity_name or "").strip().lower()
    if not target:
        return recalled

    candidates: list[dict[str, Any]] = list(_RECENT_LEDGER_CACHE.get(user_id, []))
    recalled_low = recalled.lower()
    needs_cloud_ledger = (
        "nothing is known about this user yet" in recalled_low
        or target not in recalled_low
    )
    if needs_cloud_ledger and is_configured():
        try:
            cloud_entries = _read_ledger_raw(user_id)
            seen_ids = {c.get("id") for c in candidates if c.get("id")}
            for item in cloud_entries:
                if item.get("id") not in seen_ids:
                    candidates.append(item)
        except Exception as exc:
            logger.debug("Ledger fallback skipped for %s: %s", user_id, exc)

    extra_lines: list[str] = []
    for entry in candidates:
        if entry.get("category") != category:
            continue
        ent = (entry.get("entity_name") or "").strip().lower()
        if not ent or (target not in ent and ent not in target):
            continue
        outcome = (entry.get("outcome_text") or "").strip()
        if not outcome:
            continue
        snippet = outcome[:28].lower()
        if snippet in recalled_low:
            continue
        shop_lbl = entry.get("shop_type") or "Shop"
        line = f"- [{shop_lbl} · {category}] {entry.get('entity_name')}: {outcome}"
        if line.lower() not in [x.lower() for x in extra_lines]:
            extra_lines.append(line)

    if not extra_lines:
        return recalled
    if "nothing is known about this user yet" in recalled_low:
        return "\n".join(extra_lines)
    return recalled.rstrip() + "\n" + "\n".join(extra_lines)


def load_auth_state() -> Optional[dict[str, Any]]:
    """Restore persisted users & active sessions from Geniffy cloud (/db/auth_state.json)."""
    if not is_configured():
        return None
    try:
        f = space_for(AUTH_SPACE).files.get(AUTH_STATE_PATH)
        data = json.loads(f.text or "{}")
        return data if isinstance(data, dict) else None
    except NotFoundError:
        return None
    except Exception as exc:
        logger.warning("Geniffy auth restore failed: %s", exc)
        return None


def save_auth_state(state: dict[str, Any]) -> bool:
    """Persist users & active sessions snapshot to Geniffy cloud (/db/auth_state.json)."""
    if not is_configured():
        return False
    try:
        space_for(AUTH_SPACE).files.put(
            AUTH_STATE_PATH,
            json.dumps(state),
            labels={"kind": "auth_state"},
        )
        return True
    except Exception as exc:
        logger.warning("Geniffy auth backup failed: %s", exc)
        return False
