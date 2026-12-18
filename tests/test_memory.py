"""
Tests for KiranaGuard: multi-device Gmail auth, permissions, Terms & Conditions, and Geniffy memory.
"""

import os
import uuid
import pytest
from fastapi.testclient import TestClient

from src.server import auth
from src.server.app import app, _evaluate_credit_from_memory, _evaluate_supplier_from_memory
from src.memory import memory


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    db_file = tmp_path / "test_kg.db"
    monkeypatch.setattr(auth, "DB_PATH", db_file)
    auth.init_db()
    return db_file


def test_registration_requires_gmail_permission_and_terms(isolated_db):
    client = TestClient(app)

    res_no_terms = client.post(
        "/api/auth/register",
        json={
            "full_name": "Sayan Kundu",
            "gmail": "sayan.test@gmail.com",
            "password": "Password123!",
            "grant_gmail_permission": True,
            "accept_terms": False,
        },
    )
    assert res_no_terms.status_code == 400
    assert "Terms" in res_no_terms.json()["detail"]

    res_no_perm = client.post(
        "/api/auth/register",
        json={
            "full_name": "Sayan Kundu",
            "gmail": "sayan.test@gmail.com",
            "password": "Password123!",
            "grant_gmail_permission": False,
            "accept_terms": True,
        },
    )
    assert res_no_perm.status_code == 400
    assert "Gmail access permission" in res_no_perm.json()["detail"]


def test_simultaneous_multi_device_and_owner_gmail_permissions(isolated_db):
    # Unauthenticated credit check is blocked
    anon = TestClient(app)
    assert anon.get("/").status_code == 200
    assert anon.post(
        "/api/credit/check",
        json={"customer_name": "Ramesh", "amount_inr": 2500, "use_memory": False},
    ).status_code == 401

    # Owner signs up on Device 1
    dev1 = TestClient(app)
    reg = dev1.post(
        "/api/auth/register",
        json={
            "full_name": "Sayan Kundu",
            "gmail": "owner.sayan@gmail.com",
            "password": "StrongPassword99",
            "shop_id": "sharma_kirana",
            "grant_gmail_permission": True,
            "accept_terms": True,
            "device_name": "Counter PC",
        },
    )
    assert reg.status_code == 200
    assert reg.json()["user"]["role"] == "owner"
    assert reg.json()["user"]["permission_status"] == "approved"

    # Same user logs in simultaneously on Device 2 (Phone)
    dev2 = TestClient(app)
    login2 = dev2.post(
        "/api/auth/login",
        json={
            "gmail": "owner.sayan@gmail.com",
            "password": "StrongPassword99",
            "device_name": "Phone Browser",
        },
    )
    assert login2.status_code == 200

    # Both devices can work at the same time
    r1 = dev1.post(
        "/api/credit/check",
        json={"customer_name": "Ramesh", "amount_inr": 2500, "use_memory": False},
    )
    r2 = dev2.post(
        "/api/credit/check",
        json={"customer_name": "Ramesh", "amount_inr": 2500, "use_memory": False},
    )
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["evaluation"]["decision"] == "Memory Paused · Standard Check"

    # Verify 2 active sessions exist simultaneously
    me = dev1.get("/api/auth/me").json()
    assert len(me["sessions"]) == 2

    # New staff user signs up to join the same shop -> starts pending until owner grants Gmail access
    staff_client = TestClient(app)
    staff_reg = staff_client.post(
        "/api/auth/register",
        json={
            "full_name": "Raju Helper",
            "gmail": "raju.helper@gmail.com",
            "password": "StaffPassword99",
            "shop_id": "sharma_kirana",
            "grant_gmail_permission": True,
            "accept_terms": True,
            "device_name": "Helper Phone",
        },
    )
    assert staff_reg.status_code == 200
    assert staff_reg.json()["user"]["permission_status"] == "pending"

    # Staff is blocked until owner grants permission
    blocked = staff_client.post(
        "/api/credit/check",
        json={"customer_name": "Ramesh", "amount_inr": 500, "use_memory": False},
    )
    assert blocked.status_code == 403

    # Owner grants read_only Gmail permission to staff
    perm = dev1.post(
        "/api/auth/permissions",
        json={"target_gmail": "raju.helper@gmail.com", "permission_status": "read_only"},
    )
    assert perm.status_code == 200
    assert perm.json()["updated_user"]["permission_status"] == "read_only"

    # Staff can now read/check credit, but cannot write/log outcomes while read_only
    allowed_read = staff_client.post(
        "/api/credit/check",
        json={"customer_name": "Ramesh", "amount_inr": 500, "use_memory": False},
    )
    assert allowed_read.status_code == 200
    blocked_write = staff_client.post(
        "/api/log",
        json={"category": "credit", "entity_name": "Ramesh", "outcome_text": "Paid on time"},
    )
    assert blocked_write.status_code == 403


def test_https_security_headers_and_secure_cookie(isolated_db):
    client = TestClient(app)
    res = client.get("/", headers={"X-Forwarded-Proto": "https"})
    assert res.status_code == 200
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert "max-age=31536000" in res.headers["strict-transport-security"]

    reg = client.post(
        "/api/auth/register",
        headers={"X-Forwarded-Proto": "https"},
        json={
            "full_name": "HTTPS Test",
            "gmail": "https.test@gmail.com",
            "password": "Password123!",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    assert reg.status_code == 200
    assert "; Secure" in reg.headers.get("set-cookie", "")


def test_static_files_and_favicon_no_404(isolated_db):
    client = TestClient(app)
    home = client.get("/")
    assert home.status_code == 200
    assert '<video id="bgVideo"' not in home.text

    assert client.get("/static/favicon.svg").status_code == 200
    assert client.get("/favicon.ico").status_code == 200


def test_geniffy_ledger_backend_endpoints(isolated_db, monkeypatch):
    from types import SimpleNamespace
    from geniffy import NotFoundError

    store = {}
    added_notes = []

    class FakeFiles:
        def get(self, path):
            if path not in store:
                raise NotFoundError("not found", status=404)
            return SimpleNamespace(path=path, text=store[path])

        def put(self, path, text, labels=None):
            store[path] = text
            return SimpleNamespace(path=path, size=len(text))

    class FakeMemories:
        def add(self, messages=None, title=None, **kwargs):
            added_notes.append((title, messages))
            return SimpleNamespace(id="src_1", status="queued")

    fake_space = SimpleNamespace(files=FakeFiles(), memories=FakeMemories())
    monkeypatch.setattr(memory, "space_for", lambda uid: fake_space)

    client = TestClient(app)
    client.post(
        "/api/auth/register",
        json={
            "full_name": "Sayan Kundu",
            "gmail": "sayan.ledger@gmail.com",
            "password": "Password123!",
            "shop_id": "ledger_shop",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )

    log_res = client.post(
        "/api/log",
        json={
            "category": "credit",
            "entity_name": "Ramesh",
            "outcome_text": "Cleared ₹2,000 14 days late",
        },
    )
    assert log_res.status_code == 200
    assert len(added_notes) == 2
    assert added_notes[0][0].startswith("Signup:")
    assert "credit log: Ramesh" in added_notes[1][0]

    # Browser/HTTP clients cannot access raw DB endpoints
    assert client.get("/api/ledger").status_code == 404
    assert client.get("/api/auth/users/export.xlsx").status_code == 404

    # Server-side handler/developer still has full access via memory.py
    records = memory.list_ledger_entries("ledger_shop")
    assert len(records) == 1
    assert records[0]["entity_name"] == "Ramesh"


def test_excel_auto_sync_on_signup_server_only(isolated_db):
    from openpyxl import load_workbook

    client = TestClient(app)
    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Sayan Kundu",
            "gmail": "excel.owner@gmail.com",
            "password": "Password123!",
            "shop_id": "excel_shop",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    assert reg.status_code == 200

    # HTTP export is disabled for end users
    assert client.get("/api/auth/users/export.xlsx").status_code == 404

    # Local Excel file on server is updated for developer/app handler
    excel_path = auth.get_excel_path()
    assert excel_path.exists()
    wb = load_workbook(excel_path)
    ws = wb.active
    emails = [row[2] for row in ws.iter_rows(min_row=2, values_only=True)]
    assert "excel.owner@gmail.com" in emails


def test_delete_account_removes_user_and_updates_excel(isolated_db):
    from openpyxl import load_workbook

    client = TestClient(app)
    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Temp User",
            "gmail": "temp.delete@gmail.com",
            "password": "Password123!",
            "shop_id": "del_shop",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    assert reg.status_code == 200

    wb_before = load_workbook(auth.get_excel_path())
    emails_before = [row[2] for row in wb_before.active.iter_rows(min_row=2, values_only=True)]
    assert "temp.delete@gmail.com" in emails_before

    del_res = client.delete("/api/auth/account")
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "deleted"

    # Session and login no longer work
    assert client.get("/api/auth/me").status_code == 401
    assert client.post(
        "/api/auth/login",
        json={"gmail": "temp.delete@gmail.com", "password": "Password123!"},
    ).status_code == 401

    # Excel sheet no longer contains the deleted user's details
    wb_after = load_workbook(auth.get_excel_path())
    emails_after = [row[2] for row in wb_after.active.iter_rows(min_row=2, values_only=True)]
    assert "temp.delete@gmail.com" not in emails_after


def test_credit_fails_without_geniffy_and_caps_with_geniffy():
    off_res = _evaluate_credit_from_memory(
        customer_name="Ramesh",
        amount_inr=2500,
        items_note="Rice and oil",
        memory_notes="",
        use_memory=False,
    )
    assert off_res["decision"] == "Memory Paused · Standard Check"
    assert off_res["recommended_cap_inr"] == 2500

    on_res = _evaluate_credit_from_memory(
        customer_name="Ramesh",
        amount_inr=2500,
        items_note="Rice and oil",
        memory_notes="- Cleared ₹2,000 bill 14 days late. Prefers India Gate Basmati.",
        use_memory=True,
    )
    assert on_res["decision"] == "Friendly Udhaar Limit"
    assert on_res["limit_label"] == "Suggested Udhaar Comfort Limit"
    assert on_res["ai_tip"]
    assert on_res["recommended_cap_inr"] == 1000.0
    assert any("India Gate Basmati" in p for p in on_res["preferences"])

    from src.server import shop_profiles
    tailor_res = _evaluate_credit_from_memory(
        customer_name="Ananya",
        amount_inr=3000,
        items_note="Bridal blouse",
        memory_notes="- Cleared ₹2,000 balance 14 days late.",
        use_memory=True,
        shop_profile=shop_profiles.detect_shop_profile("sharma_tailor"),
    )
    assert tailor_res["decision"] == "Take Advance First"
    assert tailor_res["limit_label"] == "Suggested Advance Comfort Limit"


def test_supplier_warns_with_geniffy_memory():
    on_res = _evaluate_supplier_from_memory(
        supplier_name="Gupta Wholesale",
        item_name="Basmati Rice 25kg",
        quantity="10 bags",
        delivery_day="Tuesday",
        memory_notes="- Tuesday rice delivery was 2kg short per bag.",
        use_memory=True,
    )
    assert on_res["badge"] == "red"
    assert any("Tuesday" in a for a in on_res["alerts"])


def test_shop_keywords_and_adaptive_board(isolated_db):
    from src.server import shop_profiles

    samples = [
        ("sharma_tailor", "tailor_boutique", "tailor"),
        ("city_grocery", "grocery", "grocery"),
        ("raju_grocerry", "grocery", "grocerry"),
        ("modern_paint", "paint", "paint"),
        ("metro_departmentstore", "grocery", "departmentstore"),
        ("royal_jwellery", "jewellery", "jwellery"),
        ("sen_jeweler", "jewellery", "jeweler"),
        ("aroma_cafe", "cafe_confectionery", "cafe"),
        ("sweet_confectionery", "cafe_confectionery", "confectionery"),
        ("priya_dress", "tailor_boutique", "dress"),
        ("oak_furniture", "furniture_bedding", "furniture"),
        ("corner_kiosk", "grocery", "kiosk"),
        ("cozy_bedding", "furniture_bedding", "bedding"),
        ("panipat_beddinghouse", "furniture_bedding", "beddinghouse"),
        ("campus_stationery", "books_print_cyber", "stationery"),
        ("fresh_supermarket", "grocery", "supermarket"),
        ("zara_brand", "brand_store", "brand"),
        ("mega_wholesaler", "wholesaler", "wholesaler"),
        ("green_vegetable", "grocery", "vegetable"),
        ("oxford_bookshop", "books_print_cyber", "bookshop"),
        ("kalyani_boutique", "tailor_boutique", "boutique"),
        ("nisha_boutiq", "tailor_boutique", "boutiq"),
        ("anita_boutik", "tailor_boutique", "boutik"),
        ("style_bootik", "tailor_boutique", "bootik"),
        ("fun_toyshop", "toys", "toyshop"),
        ("kiddo_toys", "toys", "toys"),
        ("jio_telecom", "telecom", "telecom"),
        ("net_cybercafe", "books_print_cyber", "cybercafe"),
        ("fast_xerox", "books_print_cyber", "xerox"),
        ("nike_store", "brand_store", "store"),
    ]
    for shop_id, expected_key, expected_kw in samples:
        prof = shop_profiles.detect_shop_profile(shop_id)
        assert prof["key"] == expected_key
        assert prof["matched_keyword"] == expected_kw

    # Domain-specific supplier risk works for paint & tailor
    paint_prof = shop_profiles.detect_shop_profile("modern_paint")
    paint_eval = _evaluate_supplier_from_memory(
        "Berger Depot",
        "WeatherCoat 20L",
        "10 buckets",
        "Tuesday",
        "- Tuesday batch had dented lids and wrong shade.",
        use_memory=True,
        shop_profile=paint_prof,
    )
    assert paint_eval["badge"] == "red"

    # Signing up as sharma_tailor renders Tailor UI & preview endpoint works
    client = TestClient(app)
    preview = client.get("/api/shop/profile?shop_id=sharma_tailor")
    assert preview.status_code == 200
    assert preview.json()["label"] == "Tailor Shop"

    client.post(
        "/api/auth/register",
        json={
            "full_name": "Sharma Ji",
            "gmail": "sharma.tailor@gmail.com",
            "password": "Password123!",
            "shop_id": "sharma_tailor",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    home = client.get("/")
    assert home.status_code == 200
    assert "Sharma Tailor" in home.text
    assert "1. Customer Credit &amp; Fitting" in home.text
    assert "2. Fabric &amp; Mill PO Guard" in home.text


def test_unique_username_and_excel_columns(isolated_db):
    from openpyxl import load_workbook

    xlsx_path = auth.get_excel_path()

    client = TestClient(app)

    # Check availability before registration
    avail = client.get("/api/auth/check-username?username=Ramesh_Shop1")
    assert avail.status_code == 200
    assert avail.json()["available"] is True
    assert avail.json()["username"] == "ramesh_shop1"

    # Invalid format rejected by check-username and register
    bad = client.get("/api/auth/check-username?username=ab")
    assert bad.status_code == 200
    assert bad.json()["valid"] is False
    assert bad.json()["available"] is False

    # First user registers with unique username
    r1 = client.post(
        "/api/auth/register",
        json={
            "full_name": "Ramesh Das",
            "username": "Ramesh_Shop1",
            "gmail": "ramesh.shop1@gmail.com",
            "password": "Password123!",
            "shop_id": "ramesh_grocery",
            "language": "bn",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    assert r1.status_code == 200
    assert r1.json()["user"]["username"] == "ramesh_shop1"
    assert r1.json()["user"]["language"] == "bn"

    # Now availability check reports taken
    taken = client.get("/api/auth/check-username?username=ramesh_shop1")
    assert taken.status_code == 200
    assert taken.json()["valid"] is True
    assert taken.json()["available"] is False

    # Second user trying same username (different case) gets 400
    r2 = client.post(
        "/api/auth/register",
        json={
            "full_name": "Other Owner",
            "username": "RAMESH_SHOP1",
            "gmail": "other.owner@gmail.com",
            "password": "Password123!",
            "shop_id": "other_store",
            "language": "hi",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    assert r2.status_code == 400
    assert "username" in r2.json()["detail"].lower()

    # Sign out and sign back in using username instead of Gmail
    client.post("/api/auth/logout")
    login_res = client.post(
        "/api/auth/login",
        json={
            "gmail": "ramesh_shop1",
            "password": "Password123!",
            "device_name": "Counter Phone",
        },
    )
    assert login_res.status_code == 200
    assert login_res.json()["user"]["username"] == "ramesh_shop1"

    # Verify Excel file contains Username and Language columns cleanly
    assert xlsx_path.exists()
    wb = load_workbook(xlsx_path)
    ws = wb.active
    headers = [cell.value for cell in ws[1]]
    assert "Username" in headers
    assert "Language" in headers
    row_vals = [cell.value for cell in ws[2]]
    assert row_vals[headers.index("Gmail")] == "ramesh.shop1@gmail.com"
    assert row_vals[headers.index("Username")] == "ramesh_shop1"
    assert row_vals[headers.index("Language")] == "bn"


def test_trilingual_support_en_bn_hi(isolated_db, monkeypatch):
    monkeypatch.setattr(
        memory,
        "recall",
        lambda shop_id, cue, top_k=5: "Ramesh paid 2000 INR 14 days late last month. Prefers Fortune Oil 5L.",
    )

    client = TestClient(app)

    # Register in Bengali (bn)
    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Ananya Roy",
            "username": "ananya_boutique",
            "gmail": "ananya.roy@gmail.com",
            "password": "Password123!",
            "shop_id": "ananya_boutique",
            "language": "bn",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    assert reg.status_code == 200

    home_bn = client.get("/")
    assert home_bn.status_code == 200
    assert 'let currentLang = "bn"' in home_bn.text
    assert "সাইন আউট".encode("unicode_escape").decode("ascii") in home_bn.text

    # Credit & supplier API responses are localized in Bengali
    cred_bn = client.post(
        "/api/credit/check",
        json={"customer_name": "Ramesh", "amount_inr": 2500, "use_memory": True},
    )
    assert cred_bn.status_code == 200
    assert any(0x0980 <= ord(ch) <= 0x09FF for ch in cred_bn.json()["evaluation"]["decision"])

    sup_bn = client.post(
        "/api/supplier/check",
        json={
            "supplier_name": "Metro Traders",
            "item_name": "Silk",
            "quantity": "4 rolls",
            "delivery_day": "Tuesday",
            "use_memory": True,
        },
    )
    assert sup_bn.status_code == 200
    assert any(0x0980 <= ord(ch) <= 0x09FF for ch in sup_bn.json()["evaluation"]["status"])

    # Switch language to Hindi (hi)
    sw = client.post("/api/auth/language", json={"language": "hi"})
    assert sw.status_code == 200
    assert sw.json()["user"]["language"] == "hi"

    home_hi = client.get("/")
    assert home_hi.status_code == 200
    assert 'let currentLang = "hi"' in home_hi.text

    cred_hi = client.post(
        "/api/credit/check",
        json={"customer_name": "Ramesh", "amount_inr": 2500, "use_memory": True},
    )
    assert cred_hi.status_code == 200
    assert any(0x0900 <= ord(ch) <= 0x097F for ch in cred_hi.json()["evaluation"]["decision"])

    sup_hi = client.post(
        "/api/supplier/check",
        json={
            "supplier_name": "Metro Traders",
            "item_name": "Silk",
            "quantity": "4 rolls",
            "delivery_day": "Tuesday",
            "use_memory": True,
        },
    )
    assert sup_hi.status_code == 200
    assert any(0x0900 <= ord(ch) <= 0x097F for ch in sup_hi.json()["evaluation"]["status"])


def test_dynamic_credit_limits_and_ai_brain_screen(isolated_db, monkeypatch):
    from src.server import shop_profiles

    late_notes = "- Paid ₹2,000 bill 14 days late last month."
    grocery_prof = shop_profiles.detect_shop_profile("sharma_grocery")
    jewellery_prof = shop_profiles.detect_shop_profile("royal_jwellery")

    # Different purchases produce different credit limits (not stuck at 1000)
    perishable = _evaluate_credit_from_memory(
        customer_name="Ramesh",
        amount_inr=2500,
        items_note="Milk and bread",
        memory_notes=late_notes,
        use_memory=True,
        shop_profile=grocery_prof,
    )
    bulk = _evaluate_credit_from_memory(
        customer_name="Ramesh",
        amount_inr=5000,
        items_note="Monthly wholesale bulk ration",
        memory_notes=late_notes,
        use_memory=True,
        shop_profile=grocery_prof,
    )
    jewellery = _evaluate_credit_from_memory(
        customer_name="Mrs Sen",
        amount_inr=25000,
        items_note="22K Gold Chain",
        memory_notes=late_notes,
        use_memory=True,
        shop_profile=jewellery_prof,
    )
    trusted = _evaluate_credit_from_memory(
        customer_name="Anil",
        amount_inr=2500,
        items_note="Rice and oil",
        memory_notes="- Always pays on time and cleared early.",
        use_memory=True,
        shop_profile=grocery_prof,
    )

    assert perishable["recommended_cap_inr"] != bulk["recommended_cap_inr"]
    assert perishable["recommended_cap_inr"] < 1000.0
    assert bulk["recommended_cap_inr"] > 2000.0
    assert jewellery["recommended_cap_inr"] >= 10000.0
    assert trusted["recommended_cap_inr"] >= 3000.0

    # Gemini AI Brain JSON override dynamically drives /api/credit/check + screen HTML
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setattr(memory, "recall", lambda shop_id, cue, top_k=5: late_notes)

    class _FakeGeminiResp:
        status_code = 200

        def json(self):
            return {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": (
                                        '{"recommended_cap_inr": 4200, "badge": "amber", '
                                        '"decision": "Split Payment Suggested", '
                                        '"reasons": ["Bulk ration needs higher cap than daily milk.", '
                                        '"Keep balance under 4200 based on past delay."], '
                                        '"ai_tip": "Collect ₹1,800 upfront and hold ₹4,200 credit on bulk ration."}'
                                    )
                                }
                            ]
                        }
                    }
                ]
            }

    import httpx
    monkeypatch.setattr(httpx, "post", lambda *a, **kw: _FakeGeminiResp())

    client = TestClient(app)
    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Demo Owner",
            "username": "demo_kirana_ai",
            "gmail": "demo.ai@gmail.com",
            "password": "Password123!",
            "shop_id": "demo_grocery",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    assert reg.status_code == 200

    home = client.get("/")
    assert home.status_code == 200
    assert 'id="screenCreditLimit"' in home.text

    res = client.post(
        "/api/credit/check",
        json={
            "customer_name": "Ramesh",
            "amount_inr": 6000,
            "items_note": "Monthly bulk ration & oil",
            "use_memory": True,
        },
    )
    assert res.status_code == 200
    ev = res.json()["evaluation"]
    assert ev["recommended_cap_inr"] == 4200.0
    assert ev["decision"] == "Split Payment Suggested"
    assert ev["ai_engine"] == "Gemini AI Brain + Geniffy Memory"


def test_signup_records_geniffy_memory_request(isolated_db, monkeypatch):
    recorded = []
    monkeypatch.setattr(memory, "is_configured", lambda: True)
    monkeypatch.setattr(
        memory,
        "remember",
        lambda shop_id, msg, title=None: recorded.append((shop_id, msg, title)) or {"source_id": "src_signup_1"},
    )

    client = TestClient(app)
    res = client.post(
        "/api/auth/register",
        json={
            "full_name": "Neha Sharma",
            "username": "neha_cafe",
            "gmail": "neha.cafe@gmail.com",
            "password": "Password123!",
            "shop_id": "neha_cafe",
            "language": "hi",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    assert res.status_code == 200
    assert res.json()["geniffy_synced"] is True
    assert len(recorded) == 1
    assert recorded[0][0] == "neha_cafe"
    assert "@neha_cafe" in recorded[0][1]


def test_cloud_auth_persists_across_vercel_cold_starts(isolated_db, monkeypatch):
    from types import SimpleNamespace
    from geniffy import NotFoundError

    cloud_files = {}

    class FakeFiles:
        def get(self, path):
            if path not in cloud_files:
                raise NotFoundError("not found", status=404)
            return SimpleNamespace(path=path, text=cloud_files[path])

        def put(self, path, text, labels=None):
            cloud_files[path] = text
            return SimpleNamespace(path=path, size=len(text))

    class FakeMemories:
        def add(self, **kwargs):
            return SimpleNamespace(id="src_cold", status="queued")

    fake_space = SimpleNamespace(files=FakeFiles(), memories=FakeMemories())
    monkeypatch.setenv("KIRANAGUARD_CLOUD_AUTH_SYNC", "1")
    monkeypatch.setattr(memory, "is_configured", lambda: True)
    monkeypatch.setattr(memory, "space_for", lambda uid: fake_space)

    client = TestClient(app)
    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Cloud Owner",
            "username": "cloud_kirana",
            "gmail": "cloud.owner@gmail.com",
            "password": "Password123!",
            "shop_id": "cloud_kirana_shop",
            "language": "bn",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )
    assert reg.status_code == 200
    assert memory.AUTH_STATE_PATH in cloud_files

    # Simulate Vercel cold start: brand-new empty SQLite path + reset restore guard
    cold_db = isolated_db.parent / "cold_start_kg.db"
    monkeypatch.setattr(auth, "DB_PATH", cold_db)
    auth._RESTORED_DB_PATHS.clear()

    # Session cookie + username login both recover seamlessly from Geniffy cloud
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["username"] == "cloud_kirana"
    assert me.json()["user"]["language"] == "bn"

    fresh_client = TestClient(app)
    login = fresh_client.post(
        "/api/auth/login",
        json={"gmail": "cloud_kirana", "password": "Password123!"},
    )
    assert login.status_code == 200
    assert login.json()["user"]["shop_id"] == "cloud_kirana_shop"


def test_instant_recall_without_waiting_for_geniffy_indexing(isolated_db, monkeypatch):
    from types import SimpleNamespace
    from geniffy import NotFoundError

    store = {}

    class FakeFiles:
        def get(self, path):
            if path not in store:
                raise NotFoundError("not found", status=404)
            return SimpleNamespace(path=path, text=store[path])

        def put(self, path, text, labels=None):
            store[path] = text
            return SimpleNamespace(path=path, size=len(text))

    class FakeMemories:
        def add(self, **kwargs):
            return SimpleNamespace(id="src_inst", status="queued")

    fake_space = SimpleNamespace(files=FakeFiles(), memories=FakeMemories())
    monkeypatch.setattr(memory, "is_configured", lambda: True)
    monkeypatch.setattr(memory, "space_for", lambda uid: fake_space)
    # Simulate Geniffy semantic briefing still indexing (returning empty yet)
    monkeypatch.setattr(memory, "recall", lambda shop_id, cue: "Nothing is known about this user yet.")

    client = TestClient(app)
    client.post(
        "/api/auth/register",
        json={
            "full_name": "Fast Shop",
            "username": "fast_shop",
            "gmail": "fast.shop@gmail.com",
            "password": "Password123!",
            "shop_id": "fast_grocery",
            "grant_gmail_permission": True,
            "accept_terms": True,
        },
    )

    log_res = client.post(
        "/api/log",
        json={
            "category": "credit",
            "entity_name": "Vikram",
            "outcome_text": "Cleared ₹3,000 bill 14 days late",
        },
    )
    assert log_res.status_code == 200

    # Immediate check catches the newly logged late payment without any indexing delay
    chk = client.post(
        "/api/credit/check",
        json={"customer_name": "Vikram", "amount_inr": 4000, "items_note": "Rice and oil", "use_memory": True},
    )
    assert chk.status_code == 200
    ev = chk.json()["evaluation"]
    assert ev["badge"] == "red"
    assert ev["recommended_cap_inr"] == 1600.0
    assert "Vikram" in chk.json()["recalled_memory"]


@pytest.mark.skipif(
    not os.getenv("GENIFFY_API_KEY"),
    reason="GENIFFY_API_KEY not set; skipping live Geniffy round-trip test.",
)
def test_geniffy_round_trip_remember_wait_recall_forget():
    test_shop = f"test_shop_{uuid.uuid4().hex[:8]}"
    try:
        res = memory.remember(
            test_shop,
            "Customer Ramesh (udhaar/credit log): Paid 2000 INR 14 days late and only buys India Gate Basmati.",
            title="Test credit log",
        )
        source_id = res.get("source_id")
        if source_id:
            memory.wait_for_source(test_shop, source_id, timeout=90.0)

        briefing = memory.recall(test_shop, cue="Ramesh credit history and brand preference")
        assert "Ramesh" in briefing or "14 days late" in briefing or "India Gate" in briefing
    finally:
        memory.forget(test_shop)
