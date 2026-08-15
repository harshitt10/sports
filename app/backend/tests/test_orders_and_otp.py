"""Tests for iter 4: My Orders, owner email alerts (inquiry+order), Twilio OTP ready-state."""
import os, uuid, time
import pytest, requests

BASE = os.environ["REACT_APP_BACKEND_URL"].rstrip("/")


@pytest.fixture(scope="module")
def user_session():
    s = requests.Session()
    r = s.post(f"{BASE}/api/user/login", json={"email": "test1@example.com", "password": "test1234"})
    assert r.status_code == 200, r.text
    return s


# ---- OTP ready-state ----
class TestOtpReadyState:
    def test_otp_config_disabled(self):
        r = requests.get(f"{BASE}/api/user/otp-config")
        assert r.status_code == 200
        assert r.json() == {"otp_enabled": False}

    def test_send_otp_returns_400_not_configured(self):
        r = requests.post(f"{BASE}/api/user/send-otp", json={"phone": "+919999999999"})
        assert r.status_code == 400
        assert "not configured" in r.json().get("detail", "").lower()

    def test_verify_otp_returns_400_not_configured(self):
        r = requests.post(f"{BASE}/api/user/verify-otp", json={"phone": "+919999999999", "code": "123456"})
        assert r.status_code == 400
        assert "not configured" in r.json().get("detail", "").lower()


# ---- My Orders ----
class TestMyOrders:
    def test_orders_requires_auth(self):
        r = requests.get(f"{BASE}/api/user/orders")
        assert r.status_code == 401

    def test_my_orders_returns_list(self, user_session):
        r = user_session.get(f"{BASE}/api/user/orders")
        assert r.status_code == 200
        data = r.json()
        assert isinstance(data, list)

    def test_place_order_and_appears_in_my_orders(self, user_session):
        # Get a product
        prods = requests.get(f"{BASE}/api/products").json()
        assert len(prods) > 0
        p = prods[0]
        items = [{"product_id": p.get("id") or p.get("_id"), "name": p["name"],
                  "brand": p.get("brand", ""), "price": p["price"], "quantity": 1,
                  "image_url": p.get("image_url", "")}]
        shipping = {"name": "Test User", "email": "test1@example.com", "phone": "+911234567890",
                    "address": "1 Test St", "city": "Mumbai", "state": "MH", "pincode": "400001"}
        r = user_session.post(f"{BASE}/api/checkout/create-order",
                              json={"items": items, "shipping": shipping})
        assert r.status_code == 200, r.text
        order_id = r.json()["order_id"]
        r2 = user_session.post(f"{BASE}/api/checkout/demo-confirm", json={"order_id": order_id})
        assert r2.status_code == 200
        assert r2.json().get("status") == "paid"
        # small delay in case of async notify
        time.sleep(1)
        # Check My Orders lists it
        orders = user_session.get(f"{BASE}/api/user/orders").json()
        ids = [o["order_id"] for o in orders]
        assert order_id in ids
        placed = next(o for o in orders if o["order_id"] == order_id)
        assert placed["status"] == "paid"
        assert placed["amount"] == p["price"]
        assert len(placed["items"]) == 1


# ---- Inquiry alert fire (only asserting 200) ----
class TestInquiryAlertTrigger:
    def test_create_inquiry_returns_200(self):
        payload = {
            "name": "QA Tester",
            "email": "qa@example.com",
            "phone": "+911234567890",
            "company": f"TEST_iter4_{uuid.uuid4().hex[:6]}",
            "message": "Iter4 owner-alert trigger test",
            "items": [],
        }
        r = requests.post(f"{BASE}/api/inquiries", json=payload)
        assert r.status_code == 200, r.text
        assert r.json().get("inquiry_id") or r.json().get("id")
