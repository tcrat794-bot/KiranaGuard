"""
auth.py — Multi-device Gmail authentication, permissions, and Terms & Conditions
for KiranaGuard using local SQLite persistence.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import logging
import os
import re
import secrets
import socket
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

logger = logging.getLogger("kiranaguard.auth")

_DEFAULT_DATA_DIR = Path("/tmp/kiranaguard_data") if os.getenv("VERCEL") else (Path(__file__).resolve().parents[2] / "data")
DB_PATH = Path(os.getenv("KIRANAGUARD_DB_PATH", str(_DEFAULT_DATA_DIR / "kiranaguard.db")))


def get_excel_path() -> Path:
    return DB_PATH.parent / "users_registry.xlsx"

TERMS_VERSION = "2026.1"

TERMS_AND_CONDITIONS = {
    "version": TERMS_VERSION,
    "effective_date": "December 16, 2026",
    "title": "KiranaGuard Terms & Conditions and Gmail Access Policy",
    "sections": [
        {
            "heading": "1. Purpose & Eligibility",
            "body": (
                "KiranaGuard is a counter-operations tool for shopkeepers and authorized staff to track "
                "informal credit (udhaar), customer brand preferences, and supplier delivery reliability."
            ),
        },
        {
            "heading": "2. Gmail Identity & Permission Access",
            "body": (
                "By registering with your Gmail address and granting Gmail access permission, you authorize "
                "KiranaGuard to use your Gmail address to identify your account, synchronize sessions across "
                "multiple devices simultaneously, and let your Shop Owner approve or revoke your counter access. "
                "KiranaGuard never reads your personal Gmail inbox or sends emails without explicit action."
            ),
        },
        {
            "heading": "3. Multi-Device & Account Security",
            "body": (
                "You are responsible for keeping your KiranaGuard password confidential. Active sessions are "
                "tracked per device and can be viewed or signed out from the Access & Terms panel at any time."
            ),
        },
        {
            "heading": "4. Consented Shop Data & Geniffy Memory",
            "body": (
                "Only store consented business notes and test data. Each shop is isolated in its own Geniffy "
                "memory space (user_<shop_id>). Shop owners may inspect, correct, delete individual logs, or "
                "permanently erase all shop memories via 'Forget Me'."
            ),
        },
        {
            "heading": "5. Advisory Decisions Only",
            "body": (
                "Credit caps and supplier warnings are decision-support aids based on previously logged shop "
                "notes. Final lending and purchasing decisions remain the responsibility of the shop owner."
            ),
        },
    ],
}

GMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@gmail\.com$", re.IGNORECASE)
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,30}$")
SHOP_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{2,40}$")
SUPPORTED_LANGUAGES = ("en", "bn", "hi")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: Optional[datetime] = None) -> str:
    return (dt or _utc_now()).isoformat()


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _cloud_auth_enabled() -> bool:
    return bool(os.getenv("VERCEL") or os.getenv("KIRANAGUARD_CLOUD_AUTH_SYNC") == "1")


_RESTORED_DB_PATHS: set[str] = set()


def _sync_auth_to_cloud() -> None:
    if not _cloud_auth_enabled():
        return
    try:
        from src.memory import memory

        if not memory.is_configured():
            return
        now_iso = _utc_iso()
        with _connect() as conn:
            users = [dict(r) for r in conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()]
            sessions = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM sessions WHERE expires_at >= ?", (now_iso,)
                ).fetchall()
            ]
        memory.save_auth_state({"users": users, "sessions": sessions})
    except Exception as exc:
        logger.warning("Cloud auth sync skipped: %s", exc)


def _restore_auth_from_cloud_if_empty(conn: sqlite3.Connection) -> None:
    if not _cloud_auth_enabled():
        return
    db_key = str(DB_PATH)
    if db_key in _RESTORED_DB_PATHS:
        return
    _RESTORED_DB_PATHS.add(db_key)
    try:
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count > 0:
            return
        from src.memory import memory

        state = memory.load_auth_state()
        if not state:
            return
        for u in state.get("users", []):
            conn.execute(
                """
                INSERT OR IGNORE INTO users (
                    id, full_name, username, gmail, password_hash, shop_id, role,
                    permission_status, gmail_permission_granted, gmail_permission_at,
                    terms_accepted, terms_version, terms_accepted_at, language, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    u.get("id"),
                    u.get("full_name", ""),
                    u.get("username"),
                    u.get("gmail", ""),
                    u.get("password_hash", ""),
                    u.get("shop_id", ""),
                    u.get("role", "staff"),
                    u.get("permission_status", "pending"),
                    u.get("gmail_permission_granted", 1),
                    u.get("gmail_permission_at"),
                    u.get("terms_accepted", 1),
                    u.get("terms_version", TERMS_VERSION),
                    u.get("terms_accepted_at"),
                    u.get("language", "en"),
                    u.get("created_at", _utc_iso()),
                ),
            )
        now_iso = _utc_iso()
        for s in state.get("sessions", []):
            if (s.get("expires_at") or "") < now_iso:
                continue
            conn.execute(
                """
                INSERT OR IGNORE INTO sessions (
                    token, user_id, device_name, ip_address, created_at, last_seen_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    s.get("token"),
                    s.get("user_id"),
                    s.get("device_name", "Browser Device"),
                    s.get("ip_address", ""),
                    s.get("created_at", now_iso),
                    s.get("last_seen_at", now_iso),
                    s.get("expires_at", now_iso),
                ),
            )
    except Exception as exc:
        logger.warning("Cloud auth restore skipped: %s", exc)


def init_db() -> None:
    with _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                username TEXT,
                gmail TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                shop_id TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'staff',
                permission_status TEXT NOT NULL DEFAULT 'pending',
                gmail_permission_granted INTEGER NOT NULL DEFAULT 0,
                gmail_permission_at TEXT,
                terms_accepted INTEGER NOT NULL DEFAULT 0,
                terms_version TEXT,
                terms_accepted_at TEXT,
                language TEXT NOT NULL DEFAULT 'en',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                device_name TEXT NOT NULL,
                ip_address TEXT,
                created_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "username" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN username TEXT")
            conn.execute("UPDATE users SET username = 'user_' || id WHERE username IS NULL")
        if "language" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN language TEXT NOT NULL DEFAULT 'en'")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)")
        _restore_auth_from_cloud_if_empty(conn)


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    salt_bytes = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 120_000)
    return f"{salt_bytes.hex()}:{digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, digest_hex = stored_hash.split(":", 1)
        expected = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000
        ).hex()
        return hmac.compare_digest(expected, digest_hex)
    except Exception:
        return False


def validate_gmail(gmail: str) -> str:
    clean = gmail.strip().lower()
    if not GMAIL_RE.fullmatch(clean):
        raise ValueError("Please enter a valid @gmail.com address.")
    return clean


def validate_username(username: str) -> str:
    clean = username.strip().lstrip("@").lower()
    if not USERNAME_RE.fullmatch(clean):
        raise ValueError("Username must be 3–30 characters (lowercase letters, numbers, _, ., -).")
    return clean


def validate_language(language: Optional[str]) -> str:
    clean = (language or "en").strip().lower()
    if clean not in SUPPORTED_LANGUAGES:
        raise ValueError("Language must be 'en' (English), 'bn' (Bengali), or 'hi' (Hindi).")
    return clean


def is_username_available(username: str) -> dict[str, Any]:
    init_db()
    try:
        clean = validate_username(username)
    except ValueError as exc:
        return {"available": False, "valid": False, "username": username, "reason": str(exc)}
    with _connect() as conn:
        exists = conn.execute("SELECT id FROM users WHERE username = ?", (clean,)).fetchone()
    if exists:
        return {"available": False, "valid": True, "username": clean, "reason": f"Username '{clean}' is already taken."}
    return {"available": True, "valid": True, "username": clean, "reason": f"Username '{clean}' is available."}


def _generate_unique_username(conn: sqlite3.Connection, clean_gmail: str) -> str:
    base = re.sub(r"[^a-z0-9_.-]+", "_", clean_gmail.split("@", 1)[0].lower()).strip("_.-") or "user"
    base = base[:24]
    if len(base) < 3:
        base = (base + "usr")[:3]
    candidate = base
    suffix = 1
    while conn.execute("SELECT id FROM users WHERE username = ?", (candidate,)).fetchone():
        candidate = f"{base[:24]}_{suffix}"
        suffix += 1
    return candidate


def _derive_shop_id(gmail: str, requested_shop_id: Optional[str]) -> str:
    if requested_shop_id and requested_shop_id.strip():
        clean_shop = requested_shop_id.strip().lower()
        if not SHOP_ID_RE.fullmatch(clean_shop):
            raise ValueError("Shop ID must be 2–40 characters (letters, numbers, _ or -).")
        return clean_shop
    local_part = gmail.split("@", 1)[0]
    slug = re.sub(r"[^a-z0-9_-]+", "_", local_part.lower()).strip("_-")
    return (slug[:28] or "kirana_shop") + "_shop"


def register_user(
    full_name: str,
    gmail: str,
    password: str,
    shop_id: Optional[str],
    grant_gmail_permission: bool,
    accept_terms: bool,
    username: Optional[str] = None,
    language: str = "en",
) -> dict[str, Any]:
    init_db()
    clean_gmail = validate_gmail(gmail)
    clean_lang = validate_language(language)
    clean_username = validate_username(username) if (username and username.strip()) else None

    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if not grant_gmail_permission:
        raise ValueError("Gmail access permission must be granted to create an account.")
    if not accept_terms:
        raise ValueError("You must accept the Terms & Conditions to register.")

    target_shop = _derive_shop_id(clean_gmail, shop_id)
    now = _utc_iso()
    pw_hash = hash_password(password)

    with _connect() as conn:
        existing = conn.execute("SELECT id FROM users WHERE gmail = ?", (clean_gmail,)).fetchone()
        if existing:
            raise ValueError("An account with this Gmail already exists. Please sign in.")

        if clean_username:
            taken = conn.execute("SELECT id FROM users WHERE username = ?", (clean_username,)).fetchone()
            if taken:
                raise ValueError(f"Username '{clean_username}' is already taken. Please choose another.")
        else:
            clean_username = _generate_unique_username(conn, clean_gmail)

        shop_owner = conn.execute(
            "SELECT id FROM users WHERE shop_id = ? AND role = 'owner' LIMIT 1",
            (target_shop,),
        ).fetchone()

        # First user on a shop becomes the approved Owner; subsequent new users join as pending staff
        # until the shop owner grants Gmail access permission (or sets them approved/read_only).
        if shop_owner is None:
            role = "owner"
            permission_status = "approved"
        else:
            role = "staff"
            permission_status = "pending"

        cur = conn.execute(
            """
            INSERT INTO users (
                full_name, username, gmail, password_hash, shop_id, role, permission_status,
                gmail_permission_granted, gmail_permission_at,
                terms_accepted, terms_version, terms_accepted_at, language, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 1, ?, ?, ?, ?)
            """,
            (
                full_name.strip(),
                clean_username,
                clean_gmail,
                pw_hash,
                target_shop,
                role,
                permission_status,
                now,
                TERMS_VERSION,
                now,
                clean_lang,
                now,
            ),
        )
        user_id = cur.lastrowid
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    sync_users_to_excel()
    _sync_auth_to_cloud()
    return _public_user(row)


def authenticate_user(gmail: str, password: str) -> dict[str, Any]:
    init_db()
    ident = gmail.strip().lstrip("@").lower()
    with _connect() as conn:
        if "@" in gmail:
            clean_gmail = validate_gmail(gmail)
            row = conn.execute("SELECT * FROM users WHERE gmail = ?", (clean_gmail,)).fetchone()
        else:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (ident,)).fetchone()
    if row is None or not verify_password(password, row["password_hash"]):
        raise ValueError("Invalid Gmail/username or password.")
    if not row["terms_accepted"] or not row["gmail_permission_granted"]:
        raise ValueError("Account requires Gmail permission and Terms acceptance.")
    return _public_user(row)


def update_user_language(user_id: int, language: str) -> dict[str, Any]:
    init_db()
    clean_lang = validate_language(language)
    with _connect() as conn:
        conn.execute("UPDATE users SET language = ? WHERE id = ?", (clean_lang, user_id))
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    sync_users_to_excel()
    _sync_auth_to_cloud()
    return _public_user(row)


def create_session(user_id: int, device_name: str, ip_address: Optional[str]) -> str:
    init_db()
    token = secrets.token_urlsafe(32)
    now = _utc_now()
    expires = now + timedelta(days=30)
    clean_device = (device_name or "Browser Device").strip()[:80]
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO sessions (token, user_id, device_name, ip_address, created_at, last_seen_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (token, user_id, clean_device, ip_address or "", _utc_iso(now), _utc_iso(now), _utc_iso(expires)),
        )
    _sync_auth_to_cloud()
    return token


def get_session_user(token: Optional[str]) -> Optional[dict[str, Any]]:
    if not token:
        return None
    init_db()
    now_iso = _utc_iso()
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT u.*, s.token AS session_token, s.expires_at AS session_expires_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
        if row is None:
            return None
        if row["session_expires_at"] < now_iso:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            return None
        conn.execute("UPDATE sessions SET last_seen_at = ? WHERE token = ?", (now_iso, token))
    return _public_user(row)


def revoke_session(token: str) -> None:
    init_db()
    with _connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
    _sync_auth_to_cloud()


def revoke_user_session_by_prefix(user_id: int, token_prefix: str) -> bool:
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token LIKE ?",
            (user_id, f"{token_prefix}%"),
        )
        changed = cur.rowcount > 0
    if changed:
        _sync_auth_to_cloud()
    return changed


def list_user_sessions(user_id: int, current_token: Optional[str]) -> list[dict[str, Any]]:
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT token, device_name, ip_address, created_at, last_seen_at
            FROM sessions
            WHERE user_id = ?
            ORDER BY last_seen_at DESC
            """,
            (user_id,),
        ).fetchall()
    return [
        {
            "token_prefix": r["token"][:10],
            "device_name": r["device_name"],
            "ip_address": r["ip_address"] or "local",
            "created_at": r["created_at"],
            "last_seen_at": r["last_seen_at"],
            "is_current": r["token"] == current_token,
        }
        for r in rows
    ]


def list_shop_users(shop_id: str) -> list[dict[str, Any]]:
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, full_name, username, gmail, shop_id, role, permission_status,
                   gmail_permission_granted, terms_accepted, terms_version, language, created_at
            FROM users
            WHERE shop_id = ?
            ORDER BY CASE WHEN role = 'owner' THEN 0 ELSE 1 END, created_at ASC
            """,
            (shop_id,),
        ).fetchall()
    return [_public_user(r) for r in rows]


def set_gmail_permission(owner_user: dict[str, Any], target_gmail: str, permission_status: str) -> dict[str, Any]:
    if owner_user["role"] != "owner":
        raise PermissionError("Only the shop owner can manage Gmail access permissions.")
    if permission_status not in ("approved", "read_only", "pending", "revoked"):
        raise ValueError("Invalid permission status.")

    clean_gmail = validate_gmail(target_gmail)
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE gmail = ? AND shop_id = ?",
            (clean_gmail, owner_user["shop_id"]),
        ).fetchone()
        if row is None:
            raise ValueError(f"No user with Gmail {clean_gmail} found for shop {owner_user['shop_id']}.")
        if row["role"] == "owner" and permission_status != "approved":
            raise ValueError("Shop owner cannot revoke their own owner access.")

        conn.execute(
            "UPDATE users SET permission_status = ? WHERE id = ?",
            (permission_status, row["id"]),
        )
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
    sync_users_to_excel()
    _sync_auth_to_cloud()
    return _public_user(updated)


def delete_user_account(user_id: int) -> Optional[dict[str, Any]]:
    """Permanently delete a registered user account and update the Excel registry."""
    init_db()
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            return None
        deleted_info = _public_user(row)
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    sync_users_to_excel()
    _sync_auth_to_cloud()
    return deleted_info


def build_users_excel_bytes(shop_id: Optional[str] = None) -> bytes:
    """Build a formatted .xlsx workbook of registered users (never including password hashes)."""
    init_db()
    with _connect() as conn:
        if shop_id:
            rows = conn.execute(
                """
                SELECT id, full_name, username, gmail, shop_id, role, permission_status,
                       gmail_permission_granted, terms_accepted, terms_version, language, created_at
                FROM users
                WHERE shop_id = ?
                ORDER BY id ASC
                """,
                (shop_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, full_name, username, gmail, shop_id, role, permission_status,
                       gmail_permission_granted, terms_accepted, terms_version, language, created_at
                FROM users
                ORDER BY id ASC
                """
            ).fetchall()

    wb = Workbook()
    ws = wb.active
    ws.title = "KiranaGuard Users"

    headers = [
        "ID",
        "Full Name",
        "Gmail",
        "Username",
        "Language",
        "Shop ID",
        "Role",
        "Permission Status",
        "Gmail Permission",
        "Terms Accepted",
        "Terms Version",
        "Registered At (UTC)",
    ]
    ws.append(headers)

    header_fill = PatternFill(start_color="047857", end_color="047857", fill_type="solid")
    header_font = Font(bold=True, color="FFFFFF")
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font

    for r in rows:
        ws.append(
            [
                r["id"],
                r["full_name"],
                r["gmail"],
                r["username"] or "",
                r["language"] or "en",
                r["shop_id"],
                r["role"],
                r["permission_status"],
                "Yes" if r["gmail_permission_granted"] else "No",
                "Yes" if r["terms_accepted"] else "No",
                r["terms_version"] or "",
                r["created_at"],
            ]
        )

    ws.freeze_panes = "A2"
    for col in ws.columns:
        max_len = max((len(str(c.value or "")) for c in col), default=10)
        ws.column_dimensions[col[0].column_letter].width = min(max_len + 4, 42)

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def sync_users_to_excel() -> Optional[Path]:
    """
    Auto-update data/users_registry.xlsx whenever a user signs up or permissions change.
    If Microsoft Excel currently locks the file, writes a fallback copy instead of failing.
    """
    excel_path = get_excel_path()
    excel_path.parent.mkdir(parents=True, exist_ok=True)
    data = build_users_excel_bytes()
    try:
        excel_path.write_bytes(data)
        return excel_path
    except PermissionError:
        fallback = excel_path.with_name("users_registry_latest.xlsx")
        logger.warning("users_registry.xlsx is open in Excel; wrote latest snapshot to %s", fallback)
        fallback.write_bytes(data)
        return fallback


def get_lan_ips() -> list[str]:
    """Return non-loopback IPv4 addresses for LAN access."""
    ips: list[str] = []
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def get_lan_urls(port: int = 8000, scheme: str = "http") -> list[str]:
    """Return local network URLs so other devices on Wi-Fi can open the app."""
    ips = get_lan_ips()
    if not ips:
        return [f"{scheme}://127.0.0.1:{port}"]
    return [f"{scheme}://{ip}:{port}" for ip in ips]


def _public_user(row: sqlite3.Row) -> dict[str, Any]:
    keys = row.keys()
    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "username": row["username"] if "username" in keys else None,
        "gmail": row["gmail"],
        "shop_id": row["shop_id"],
        "role": row["role"],
        "permission_status": row["permission_status"],
        "gmail_permission_granted": bool(row["gmail_permission_granted"]),
        "terms_accepted": bool(row["terms_accepted"]),
        "terms_version": row["terms_version"],
        "language": row["language"] if "language" in keys and row["language"] else "en",
        "created_at": row["created_at"],
    }
