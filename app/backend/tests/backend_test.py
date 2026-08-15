"""VMG Enterprises backend API test suite."""
import os
import pytest
import requests

BASE_URL = os.environ.get("REACT_APP_BACKEND_URL", "https://sports-supply-vmg.preview.emergentagent.com").rstrip("/")
API = f"{BASE_URL}/api"

ADMIN_EMAIL = "admin@vmgenterprises.com"
ADMIN_PASSWORD = "VmgAdmin@2026"


@pytest.fixture(scope="session")
def session():
    s = requests.Session()
    s.headers.update({"Content-Type": "application/json"})
    return s


@pytest.fixture(scope="session")
def admin_token(session):
    r = session.post(f"{API}/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert r.status_code == 200, f"Admin login failed: {r.status_code} {r.text}"
    data = r.json()
    assert "token" in data
    return data["token"]


@pytest.fixture(scope="session")
def auth_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"}


# ---------------- Meta ----------------
def test_meta(session):
    r = session.get(f"{API}/meta")
    assert r.status_code == 200
    data = r.json()
    assert len(data["categories"]) == 12
    assert len(data["brands"]) == 12
    slugs = {c["slug"] for c in data["categories"]}
    assert {"cricket", "basketball", "football", "merchandise", "awards", "lawn-tennis", "karate", "gym-equipment", "athletics"}.issubset(slugs)
    brand_names = {b["name"] for b in data["brands"]}
    assert "Shiv Naresh" in brand_names


# ---------------- Public products ----------------
def test_list_products(session):
    r = session.get(f"{API}/products")
    assert r.status_code == 200
    products = r.json()
    assert len(products) >= 52, f"Expected >=52 products, got {len(products)}"
    p = products[0]
    for f in ["id", "name", "category", "brand", "price", "moq"]:
        assert f in p


def test_filter_by_category(session):
    r = session.get(f"{API}/products", params={"category": "cricket"})
    assert r.status_code == 200
    for p in r.json():
        assert p["category"] == "cricket"


def test_filter_by_brand(session):
    r = session.get(f"{API}/products", params={"brand": "Shiv Naresh"})
    assert r.status_code == 200
    prods = r.json()
    assert len(prods) > 0
    for p in prods:
        assert p["brand"] == "Shiv Naresh"


def test_awards_category_has_8(session):
    r = session.get(f"{API}/products", params={"category": "awards"})
    assert r.status_code == 200
    prods = r.json()
    assert len(prods) == 8, f"Expected 8 awards products, got {len(prods)}"
    names = {p["name"] for p in prods}
    expected = {"Gold Championship Trophy", "Winner's Cup (Large)", "Gold/Silver/Bronze Medal Set",
                "Ribboned Sports Medal", "Wooden Memento Plaque", "Wooden Award Shield",
                "Achievement Certificate (Pack)", "Prize & Reward Combo Kit"}
    assert expected.issubset(names), f"Missing: {expected - names}"


def test_filter_by_brand_sg_yonex(session):
    for brand in ["SG", "Yonex"]:
        r = session.get(f"{API}/products", params={"brand": brand})
        assert r.status_code == 200, f"{brand}: {r.status_code}"
        prods = r.json()
        assert len(prods) > 0, f"No products for brand {brand}"
        for p in prods:
            assert p["brand"] == brand


def test_search(session):
    r = session.get(f"{API}/products", params={"search": "cricket"})
    assert r.status_code == 200
    assert len(r.json()) > 0


def test_featured(session):
    r = session.get(f"{API}/products", params={"featured": "true"})
    assert r.status_code == 200
    for p in r.json():
        assert p["featured"] is True


def test_get_product_by_id(session):
    products = session.get(f"{API}/products").json()
    pid = products[0]["id"]
    r = session.get(f"{API}/products/{pid}")
    assert r.status_code == 200
    assert r.json()["id"] == pid


# ---------------- Auth ----------------
def test_login_invalid(session):
    r = session.post(f"{API}/auth/login", json={"email": ADMIN_EMAIL, "password": "wrong"})
    assert r.status_code == 401


def test_login_httponly_cookie(session):
    r = requests.post(f"{API}/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert r.status_code == 200
    # Cookie should be set
    cookies = r.cookies.get_dict()
    # Might be set via Set-Cookie header
    set_cookie = r.headers.get("set-cookie", "")
    assert "access_token" in set_cookie or "access_token" in cookies
    assert "HttpOnly" in set_cookie or "httponly" in set_cookie.lower()


def test_me_endpoint(session, auth_headers):
    r = session.get(f"{API}/auth/me", headers=auth_headers)
    assert r.status_code == 200
    data = r.json()
    assert data["email"] == ADMIN_EMAIL
    assert data["role"] == "admin"


def test_admin_route_unauthenticated(session):
    r = requests.get(f"{API}/admin/stats")
    assert r.status_code == 401


def test_admin_products_unauthenticated(session):
    r = requests.post(f"{API}/admin/products", json={"name": "x", "category": "cricket", "brand": "Cosco", "price": 1})
    assert r.status_code == 401


# ---------------- Admin CRUD ----------------
@pytest.fixture(scope="module")
def created_product_id(auth_headers):
    payload = {"name": "TEST_Playwright Ball", "category": "cricket", "brand": "Cosco",
               "price": 99.5, "moq": 5, "description": "Test", "image": "https://x.com/img.jpg"}
    r = requests.post(f"{API}/admin/products", json=payload, headers=auth_headers)
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    yield pid
    requests.delete(f"{API}/admin/products/{pid}", headers=auth_headers)


def test_create_product(created_product_id, auth_headers):
    r = requests.get(f"{API}/products/{created_product_id}")
    assert r.status_code == 200
    assert r.json()["name"] == "TEST_Playwright Ball"
    assert r.json()["price"] == 99.5


def test_update_product(created_product_id, auth_headers):
    r = requests.put(f"{API}/admin/products/{created_product_id}",
                     json={"price": 149.0, "name": "TEST_Updated Ball"}, headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["price"] == 149.0
    # Verify persisted
    g = requests.get(f"{API}/products/{created_product_id}")
    assert g.json()["price"] == 149.0
    assert g.json()["name"] == "TEST_Updated Ball"


def test_delete_product(auth_headers):
    payload = {"name": "TEST_DeleteMe", "category": "tennis", "brand": "Vega", "price": 10, "moq": 5}
    r = requests.post(f"{API}/admin/products", json=payload, headers=auth_headers)
    pid = r.json()["id"]
    d = requests.delete(f"{API}/admin/products/{pid}", headers=auth_headers)
    assert d.status_code == 200
    g = requests.get(f"{API}/products/{pid}")
    assert g.status_code == 404


# ---------------- Inquiries ----------------
@pytest.fixture(scope="module")
def created_inquiry_id(auth_headers):
    products = requests.get(f"{API}/products").json()
    p = products[0]
    payload = {
        "name": "TEST John Doe", "email": "TEST_john@example.com", "phone": "+91-9999999999",
        "company": "Test Co", "country": "IN", "message": "Bulk inquiry",
        "items": [{"product_id": p["id"], "name": p["name"], "brand": p["brand"],
                   "quantity": 50, "price": p["price"]}]
    }
    r = requests.post(f"{API}/inquiries", json=payload)
    assert r.status_code == 200, r.text
    iid = r.json()["id"]
    yield iid
    requests.delete(f"{API}/admin/inquiries/{iid}", headers=auth_headers)


def test_create_inquiry(created_inquiry_id):
    assert created_inquiry_id


def test_list_inquiries(created_inquiry_id, auth_headers):
    r = requests.get(f"{API}/admin/inquiries", headers=auth_headers)
    assert r.status_code == 200
    ids = [i["id"] for i in r.json()]
    assert created_inquiry_id in ids


def test_update_inquiry_status(created_inquiry_id, auth_headers):
    r = requests.patch(f"{API}/admin/inquiries/{created_inquiry_id}",
                       json={"status": "contacted"}, headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["status"] == "contacted"


def test_stats(auth_headers):
    r = requests.get(f"{API}/admin/stats", headers=auth_headers)
    assert r.status_code == 200
    data = r.json()
    assert data["total_products"] >= 52
    assert "total_inquiries" in data
    assert "new_inquiries" in data


def test_inquiry_invalid_email():
    r = requests.post(f"{API}/inquiries", json={"name": "x", "email": "not-an-email", "phone": "1"})
    assert r.status_code == 422
