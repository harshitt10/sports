"""User Auth (email/pw + Emergent session endpoints) + Checkout (demo mode) + Admin Orders tests."""
import os
import uuid
import pytest
import requests

BASE_URL = os.environ.get("REACT_APP_BACKEND_URL", "https://sports-supply-vmg.preview.emergentagent.com").rstrip("/")
API = f"{BASE_URL}/api"

ADMIN_EMAIL = "admin@vmgenterprises.com"
ADMIN_PASSWORD = "VmgAdmin@2026"
EXISTING_USER_EMAIL = "test1@example.com"
EXISTING_USER_PASSWORD = "test1234"


@pytest.fixture(scope="module")
def admin_headers():
    r = requests.post(f"{API}/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


# ---------------- USER AUTH (email/password) ----------------
class TestUserAuth:
    def test_existing_user_login(self):
        s = requests.Session()
        r = s.post(f"{API}/user/login", json={"email": EXISTING_USER_EMAIL, "password": EXISTING_USER_PASSWORD})
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["email"] == EXISTING_USER_EMAIL
        assert data.get("user_id")
        # Verify cookie set
        set_cookie = r.headers.get("set-cookie", "")
        assert "user_token" in set_cookie
        assert "HttpOnly" in set_cookie or "httponly" in set_cookie.lower()
        # GET /user/me
        me = s.get(f"{API}/user/me")
        assert me.status_code == 200
        assert me.json()["email"] == EXISTING_USER_EMAIL

    def test_login_invalid_password(self):
        r = requests.post(f"{API}/user/login", json={"email": EXISTING_USER_EMAIL, "password": "wrongwrong"})
        assert r.status_code == 401

    def test_signup_new_unique_email(self):
        email = f"TEST_signup_{uuid.uuid4().hex[:8]}@example.com"
        s = requests.Session()
        r = s.post(f"{API}/user/register", json={"name": "Test Signup", "email": email, "password": "SignupPass1!"})
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["email"].lower() == email.lower()
        assert data["role"] == "customer"
        assert data["user_id"].startswith("user_")
        # /user/me
        me = s.get(f"{API}/user/me")
        assert me.status_code == 200, me.text
        assert me.json()["email"].lower() == email.lower()

    def test_signup_duplicate_email(self):
        r = requests.post(f"{API}/user/register", json={"name": "dup", "email": EXISTING_USER_EMAIL, "password": "whatever1"})
        assert r.status_code == 400
        detail = (r.json().get("detail") or "").lower()
        assert "already" in detail and "exists" in detail

    def test_user_me_unauthenticated(self):
        r = requests.get(f"{API}/user/me")
        assert r.status_code == 401

    def test_user_logout(self):
        s = requests.Session()
        s.post(f"{API}/user/login", json={"email": EXISTING_USER_EMAIL, "password": EXISTING_USER_PASSWORD})
        r = s.post(f"{API}/user/logout")
        assert r.status_code == 200
        me = s.get(f"{API}/user/me")
        assert me.status_code == 401

    def test_auth_session_bad_id_returns_401(self):
        # Ensures the endpoint exists and rejects invalid session_id (Emergent returns non-200)
        r = requests.post(f"{API}/auth/session", json={"session_id": "invalid_" + uuid.uuid4().hex})
        assert r.status_code == 401


# ---------------- CHECKOUT (DEMO MODE) ----------------
class TestCheckout:
    def test_checkout_config_demo_mode(self):
        r = requests.get(f"{API}/checkout/config")
        assert r.status_code == 200
        data = r.json()
        assert data["razorpay_enabled"] is False
        assert data["key_id"] == ""

    def test_guest_create_order_and_demo_confirm(self, admin_headers):
        # Fetch a real product
        prods = requests.get(f"{API}/products").json()
        p = prods[0]
        payload = {
            "items": [{"product_id": p["id"], "name": p["name"], "brand": p["brand"], "quantity": 3, "price": p["price"]}],
            "shipping": {"name": "TEST Guest", "email": "TEST_guest@example.com", "phone": "9999999999",
                         "address": "1 Test St", "city": "Delhi", "state": "DL", "pincode": "110001", "country": "India"},
        }
        r = requests.post(f"{API}/checkout/create-order", json=payload)
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["demo"] is True
        assert data["amount"] == round(3 * p["price"], 2)
        order_id = data["order_id"]
        assert order_id.startswith("vmg_")

        # Demo confirm
        c = requests.post(f"{API}/checkout/demo-confirm", json={"order_id": order_id})
        assert c.status_code == 200
        cdata = c.json()
        assert cdata["status"] == "paid"
        assert cdata["demo"] is True

        # Verify appears in admin/orders
        adm = requests.get(f"{API}/admin/orders", headers=admin_headers)
        assert adm.status_code == 200
        found = next((o for o in adm.json() if o["order_id"] == order_id), None)
        assert found is not None, f"Order {order_id} not found in admin orders"
        assert found["status"] == "paid"
        assert found["payment_method"] == "demo"
        assert found["amount"] == round(3 * p["price"], 2)
        assert found["shipping"]["name"] == "TEST Guest"
        assert len(found["items"]) == 1
        assert found["items"][0]["product_id"] == p["id"]

    def test_logged_in_create_order_associates_user(self):
        s = requests.Session()
        r = s.post(f"{API}/user/login", json={"email": EXISTING_USER_EMAIL, "password": EXISTING_USER_PASSWORD})
        assert r.status_code == 200
        uid = r.json()["user_id"]

        prods = requests.get(f"{API}/products").json()
        p = prods[1]
        payload = {
            "items": [{"product_id": p["id"], "name": p["name"], "brand": p["brand"], "quantity": 2, "price": p["price"]}],
            "shipping": {"name": "TEST Loggedin", "email": EXISTING_USER_EMAIL, "phone": "9999999998",
                         "address": "2 Test St", "city": "Mumbai", "state": "MH", "pincode": "400001", "country": "India"},
        }
        cr = s.post(f"{API}/checkout/create-order", json=payload)
        assert cr.status_code == 200, cr.text
        order_id = cr.json()["order_id"]
        s.post(f"{API}/checkout/demo-confirm", json={"order_id": order_id})

        # /user/orders returns the order
        my = s.get(f"{API}/user/orders")
        assert my.status_code == 200
        ids = [o["order_id"] for o in my.json()]
        assert order_id in ids
        found = next(o for o in my.json() if o["order_id"] == order_id)
        assert found["user_id"] == uid

    def test_create_order_empty_cart(self):
        payload = {"items": [], "shipping": {"name": "x", "email": "TEST_x@x.com", "phone": "1",
                                             "address": "a", "city": "b", "pincode": "1"}}
        r = requests.post(f"{API}/checkout/create-order", json=payload)
        assert r.status_code == 400

    def test_demo_confirm_missing_order(self):
        r = requests.post(f"{API}/checkout/demo-confirm", json={"order_id": "vmg_doesnotexist999"})
        assert r.status_code == 404

    def test_admin_orders_requires_auth(self):
        r = requests.get(f"{API}/admin/orders")
        assert r.status_code == 401

    def test_user_orders_requires_auth(self):
        r = requests.get(f"{API}/user/orders")
        assert r.status_code == 401


# ---------------- CLEANUP ----------------
@pytest.fixture(scope="module", autouse=True)
def cleanup_test_users_and_orders():
    yield
    # Best-effort cleanup via mongo direct isn't available here; leave TEST_ data — signup tests use unique emails.
    # Orders remain in DB by design (no delete endpoint). This is intentional; report notes it.
