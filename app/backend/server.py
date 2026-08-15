from dotenv import load_dotenv
from pathlib import Path

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

import os
import logging
import asyncio
import jwt
import bcrypt
import uuid
import secrets
import requests
import razorpay
import hmac
import hashlib
import re
import ipaddress
import httpx
from html import escape
from html.parser import HTMLParser
from urllib.parse import urlparse
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Annotated, Any

from fastapi import FastAPI, APIRouter, HTTPException, Request, Response, Depends, Query
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from twilio.rest import Client as TwilioClient
from bson import ObjectId
from pydantic import BaseModel, Field, ConfigDict, BeforeValidator, EmailStr

# ------------------------------------------------------------------ DB
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

app = FastAPI(title="VMG Enterprises API")
api_router = APIRouter(prefix="/api")

JWT_ALGORITHM = "HS256"

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("vmg")

# ================================================================== EMAIL (Resend managed)
EMAIL_BASE_URL = "https://integrations.emergentagent.com"
EMAIL_KEY = os.environ.get("EMERGENT_EMAIL_KEY", "")
EMAIL_FROM_NAME = os.environ.get("EMAIL_FROM_NAME", "VMG Enterprises")
OWNER_EMAIL = os.environ.get("OWNER_EMAIL", "")

# WhatsApp alerts (Twilio) — ready-state, activates when configured
WA_SID = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
WA_TOKEN = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
WA_FROM = os.environ.get("TWILIO_WHATSAPP_FROM", "").strip()
WA_TO = os.environ.get("OWNER_WHATSAPP", "").strip()
WA_ENABLED = bool(WA_SID and WA_TOKEN and WA_FROM and WA_TO)

async def send_whatsapp_owner(text: str) -> None:
    if not WA_ENABLED:
        return
    try:
        client = TwilioClient(WA_SID, WA_TOKEN)
        await asyncio.to_thread(lambda: client.messages.create(from_=WA_FROM, to=WA_TO, body=text))
        logger.info("Owner WhatsApp alert sent")
    except Exception as e:
        logger.error(f"WhatsApp alert failed: {e}")

_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "goo.gl", "rebrand.ly")
_CRED_ASK = ("reply with your password", "reply with the code", "send your password", "cvv",
             "send us your password", "enter your password below", "confirm your card number",
             "your full card number", "seed phrase", "recovery phrase", "verify your card",
             "social security number", "confirm your bank details")
_HOSTISH = re.compile(r"\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", re.I)

def _host_ok(host: str) -> bool:
    if not host or "xn--" in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    return not any(host == s or host.endswith("." + s) for s in _SHORTENERS)

def _same_site(shown: str, real: str) -> bool:
    return shown == real or real.endswith("." + shown) or shown.endswith("." + real)

class _EmailScan(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.urls, self.anchors = set(), [], []
        self._href, self._text = None, []
    def handle_starttag(self, tag, attrs):
        self.tags.add(tag.lower())
        self.urls += [v for k, v in attrs if k.lower() in ("href", "src") and v]
        if tag.lower() == "a":
            self._href = dict((k.lower(), v) for k, v in attrs).get("href")
            self._text = []
    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)
    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.anchors.append((self._href, "".join(self._text)))
            self._href, self._text = None, []

def _assert_safe_email(subject: str, html: str) -> None:
    scan = _EmailScan(); scan.feed(html)
    if scan.tags & {"form", "input", "textarea", "select"}:
        raise ValueError("No forms or input fields in email (G2)")
    body = f"{subject}\n{html}".lower()
    for p in _CRED_ASK:
        if p in body:
            raise ValueError(f"Email asks the recipient for credentials: {p!r} (G2)")
    for url in scan.urls:
        low = url.strip().lower()
        if low.startswith(("mailto:", "tel:", "cid:", "#")):
            continue
        if not low.startswith("https://"):
            raise ValueError(f"Email links/assets must be absolute https: {url!r} (G3)")
        host = urlparse(low).hostname or ""
        if not _host_ok(host) or urlparse(low).username is not None:
            raise ValueError(f"Shortened, numeric-host or credential-bearing URL: {url!r} (G3)")
    for href, text in scan.anchors:
        real = urlparse(href.strip().lower()).hostname or ""
        if not real:
            continue
        for m in _HOSTISH.finditer(text):
            if not _same_site(m.group(1).lower(), real):
                raise ValueError(f"Anchor text {m.group(1)!r} != real link host {real!r} (G3)")

async def send_email(*, to: str, subject: str, html: str) -> Optional[str]:
    _assert_safe_email(subject, html)
    payload = {"to": [to], "subject": subject, "html": html, "from_name": EMAIL_FROM_NAME}
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.post(f"{EMAIL_BASE_URL}/api/v1/email/send",
                                 headers={"X-Email-Key": EMAIL_KEY}, json=payload)
    resp.raise_for_status()
    return resp.json().get("id")

async def send_owner_alert(subject: str, html: str) -> None:
    if not (EMAIL_KEY and OWNER_EMAIL):
        return
    try:
        await send_email(to=OWNER_EMAIL, subject=subject, html=html)
        logger.info("Owner alert email sent")
    except Exception as e:
        logger.error(f"Owner alert email failed: {e}")

def _email_wrap(title: str, rows_html: str) -> str:
    return (f'<table role="presentation" width="100%" style="background:#050505"><tr><td style="padding:24px;'
            f'font-family:Arial,sans-serif;color:#f5f5f5">'
            f'<h2 style="margin:0 0 12px;color:#DFFF00">{escape(title)}</h2>{rows_html}'
            f'<p style="font-size:12px;color:#888;margin-top:20px">Sent by {escape(EMAIL_FROM_NAME)}. '
            f'We never ask for your password or card details by email.</p></td></tr></table>')

async def _notify_order(order_id: str) -> None:
    o = await db.orders.find_one({"order_id": order_id}, {"_id": 0})
    if not o:
        return
    sh = o.get("shipping", {})
    items_html = "".join(f"<li>{escape(str(i.get('quantity')))} × {escape(i.get('name',''))} ({escape(i.get('brand',''))})</li>" for i in o.get("items", []))
    # Owner alert
    owner_html = _email_wrap("New Order Received", (
        f"<p>Order <strong>{escape(order_id)}</strong> — <strong>₹{escape(str(o.get('amount')))}</strong> "
        f"({escape(o.get('status',''))}, {escape(o.get('payment_method',''))})</p>"
        f"<p>{escape(sh.get('name',''))} · {escape(sh.get('phone',''))} · {escape(str(sh.get('email','')))}</p>"
        f"<p>{escape(sh.get('address',''))}, {escape(sh.get('city',''))}, {escape(sh.get('state',''))} {escape(sh.get('pincode',''))}</p>"
        f"<ul>{items_html}</ul>"))
    await send_owner_alert("New order received — VMG Enterprises", owner_html)
    await send_whatsapp_owner(f"🛒 New VMG order {order_id} — ₹{o.get('amount')} from {sh.get('name','')} ({sh.get('city','')}, {sh.get('pincode','')}). Items: {len(o.get('items', []))}.")
    # Customer confirmation
    cust_email = sh.get("email", "")
    if EMAIL_KEY and cust_email:
        cust_html = _email_wrap("Your VMG order is confirmed", (
            f"<p>Hi {escape(sh.get('name',''))}, thank you for your order!</p>"
            f"<p>Your order <strong>{escape(order_id)}</strong> for <strong>₹{escape(str(o.get('amount')))}</strong> "
            f"is confirmed and will be shipped to:</p>"
            f"<p>{escape(sh.get('address',''))}, {escape(sh.get('city',''))}, {escape(sh.get('state',''))} {escape(sh.get('pincode',''))}, "
            f"{escape(sh.get('country','India'))}</p>"
            f"<p>Items:</p><ul>{items_html}</ul>"
            f"<p>Our team will reach out with dispatch details. Questions? Reply to this email.</p>"))
        try:
            await send_email(to=cust_email, subject="Your VMG Enterprises order is confirmed", html=cust_html)
            logger.info("Customer confirmation email sent")
        except Exception as e:
            logger.error(f"Customer confirmation email failed: {e}")



# ------------------------------------------------------------------ Helpers / Models
def _validate_object_id(v: Any) -> str:
    if isinstance(v, ObjectId):
        return str(v)
    return str(v)

PyObjectId = Annotated[str, BeforeValidator(_validate_object_id)]


class BaseDocument(BaseModel):
    model_config = ConfigDict(populate_by_name=True, arbitrary_types_allowed=True)
    id: Optional[PyObjectId] = Field(default=None)

    @classmethod
    def from_mongo(cls, doc: dict):
        if not doc:
            return None
        doc = dict(doc)
        if "_id" in doc:
            doc["id"] = str(doc.pop("_id"))
        return cls(**doc)

    def to_mongo(self) -> dict:
        data = self.model_dump(exclude_none=True)
        data.pop("id", None)
        data.pop("_id", None)
        return data


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False

def get_jwt_secret() -> str:
    return os.environ["JWT_SECRET"]

def create_access_token(user_id: str, email: str) -> str:
    payload = {"sub": user_id, "email": email, "exp": datetime.now(timezone.utc) + timedelta(hours=12), "type": "access"}
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)


async def get_current_admin(request: Request) -> dict:
    token = request.cookies.get("access_token")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "access":
            raise HTTPException(status_code=401, detail="Invalid token type")
        user = await db.users.find_one({"_id": ObjectId(payload["sub"])})
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        user["_id"] = str(user["_id"])
        user.pop("password_hash", None)
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")


# ------------------- Product / Inquiry / Order models
class ProductBase(BaseModel):
    name: str
    category: str
    brand: str
    price: float
    unit: str = "per piece"
    moq: int = 10  # minimum order quantity for wholesale
    description: str = ""
    image: str = ""
    images: List[str] = []
    featured: bool = False
    in_stock: bool = True

class ProductCreate(ProductBase):
    pass

class ProductUpdate(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    brand: Optional[str] = None
    price: Optional[float] = None
    unit: Optional[str] = None
    moq: Optional[int] = None
    description: Optional[str] = None
    image: Optional[str] = None
    images: Optional[List[str]] = None
    featured: Optional[bool] = None
    in_stock: Optional[bool] = None

class Product(BaseDocument, ProductBase):
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class InquiryItem(BaseModel):
    product_id: str
    name: str
    brand: str
    quantity: int
    price: float

class InquiryCreate(BaseModel):
    name: str
    email: EmailStr
    phone: str
    company: Optional[str] = ""
    country: Optional[str] = ""
    message: Optional[str] = ""
    items: List[InquiryItem] = []

class Inquiry(BaseDocument, InquiryCreate):
    status: str = "new"
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class InquiryStatusUpdate(BaseModel):
    status: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


# ------------------------------------------------------------------ Auth routes
@api_router.post("/auth/login")
async def login(payload: LoginRequest, response: Response):
    email = payload.email.lower()
    user = await db.users.find_one({"email": email})
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    token = create_access_token(str(user["_id"]), email)
    response.set_cookie(key="access_token", value=token, httponly=True, secure=True,
                        samesite="none", max_age=43200, path="/")
    return {"id": str(user["_id"]), "email": user["email"], "name": user.get("name", "Admin"), "role": user.get("role", "admin"), "token": token}

@api_router.post("/auth/logout")
async def logout(response: Response, admin: dict = Depends(get_current_admin)):
    response.delete_cookie("access_token", path="/")
    return {"message": "Logged out"}

@api_router.get("/auth/me")
async def me(admin: dict = Depends(get_current_admin)):
    return {"id": admin["_id"], "email": admin["email"], "name": admin.get("name", "Admin"), "role": admin.get("role", "admin")}


# ================================================================== PUBLIC USER AUTH
class UserRegister(BaseModel):
    name: str
    email: EmailStr
    password: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class SessionRequest(BaseModel):
    session_id: str


def create_user_token(user_id: str, email: str) -> str:
    payload = {"sub": user_id, "email": email, "exp": datetime.now(timezone.utc) + timedelta(days=7), "type": "user"}
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)


def _public_user(doc: dict) -> dict:
    return {"user_id": doc.get("user_id"), "email": doc.get("email"), "name": doc.get("name", ""),
            "picture": doc.get("picture", ""), "role": doc.get("role", "customer")}


async def get_current_user(request: Request) -> dict:
    # 1) Emergent Google session
    session_token = request.cookies.get("session_token")
    if not session_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            session_token = auth_header[7:]
    if session_token:
        sess = await db.user_sessions.find_one({"session_token": session_token}, {"_id": 0})
        if sess:
            expires_at = sess["expires_at"]
            if isinstance(expires_at, str):
                expires_at = datetime.fromisoformat(expires_at)
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at >= datetime.now(timezone.utc):
                user = await db.users.find_one({"user_id": sess["user_id"]}, {"_id": 0})
                if user:
                    return _public_user(user)
    # 2) Email/password JWT (user_token)
    token = request.cookies.get("user_token")
    if token:
        try:
            payload = jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
            if payload.get("type") == "user":
                user = await db.users.find_one({"user_id": payload["sub"]}, {"_id": 0})
                if user:
                    return _public_user(user)
        except jwt.InvalidTokenError:
            pass
    raise HTTPException(status_code=401, detail="Not authenticated")


async def get_optional_user(request: Request) -> Optional[dict]:
    try:
        return await get_current_user(request)
    except HTTPException:
        return None


@api_router.post("/user/register")
async def user_register(payload: UserRegister, response: Response):
    email = payload.email.lower()
    if await db.users.find_one({"email": email}):
        raise HTTPException(status_code=400, detail="An account with this email already exists")
    user_id = f"user_{uuid.uuid4().hex[:12]}"
    await db.users.insert_one({
        "user_id": user_id, "email": email, "name": payload.name,
        "password_hash": hash_password(payload.password), "role": "customer",
        "picture": "", "created_at": datetime.now(timezone.utc).isoformat(),
    })
    token = create_user_token(user_id, email)
    response.set_cookie("user_token", token, httponly=True, secure=True, samesite="none", max_age=604800, path="/")
    return {"user_id": user_id, "email": email, "name": payload.name, "role": "customer"}


@api_router.post("/user/login")
async def user_login(payload: UserLogin, response: Response):
    email = payload.email.lower()
    user = await db.users.find_one({"email": email})
    if not user or not user.get("password_hash") or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not user.get("user_id"):
        raise HTTPException(status_code=401, detail="Please sign in from the admin console")
    token = create_user_token(user["user_id"], email)
    response.set_cookie("user_token", token, httponly=True, secure=True, samesite="none", max_age=604800, path="/")
    return _public_user(user)


@api_router.post("/auth/session")
async def emergent_session(payload: SessionRequest, response: Response):
    # Exchange Emergent session_id for user data (called from backend only)
    r = requests.get("https://demobackend.emergentagent.com/auth/v1/env/oauth/session-data",
                     headers={"X-Session-ID": payload.session_id}, timeout=15)
    if r.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid session")
    data = r.json()
    email = data["email"].lower()
    existing = await db.users.find_one({"email": email})
    if existing and existing.get("user_id"):
        user_id = existing["user_id"]
        await db.users.update_one({"user_id": user_id}, {"$set": {"name": data.get("name", existing.get("name", "")), "picture": data.get("picture", "")}})
    elif existing:
        user_id = f"user_{uuid.uuid4().hex[:12]}"
        await db.users.update_one({"email": email}, {"$set": {"user_id": user_id, "picture": data.get("picture", ""), "role": existing.get("role", "customer")}})
    else:
        user_id = f"user_{uuid.uuid4().hex[:12]}"
        await db.users.insert_one({"user_id": user_id, "email": email, "name": data.get("name", ""),
                                   "picture": data.get("picture", ""), "role": "customer",
                                   "created_at": datetime.now(timezone.utc).isoformat()})
    session_token = data["session_token"]
    await db.user_sessions.insert_one({"user_id": user_id, "session_token": session_token,
                                       "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
                                       "created_at": datetime.now(timezone.utc).isoformat()})
    response.set_cookie("session_token", session_token, httponly=True, secure=True, samesite="none", max_age=604800, path="/")
    user = await db.users.find_one({"user_id": user_id}, {"_id": 0})
    return _public_user(user)


@api_router.get("/user/me")
async def user_me(user: dict = Depends(get_current_user)):
    return user


@api_router.post("/user/logout")
async def user_logout(request: Request, response: Response):
    session_token = request.cookies.get("session_token")
    if session_token:
        await db.user_sessions.delete_one({"session_token": session_token})
    response.delete_cookie("session_token", path="/")
    response.delete_cookie("user_token", path="/")
    return {"message": "Logged out"}


# ------------------- Phone OTP (Twilio Verify)
TWILIO_SID = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
TWILIO_TOKEN = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
TWILIO_VERIFY = os.environ.get("TWILIO_VERIFY_SERVICE", "").strip()
TWILIO_ENABLED = bool(TWILIO_SID and TWILIO_TOKEN and TWILIO_VERIFY)
_twilio = TwilioClient(TWILIO_SID, TWILIO_TOKEN) if TWILIO_ENABLED else None

class SendOtpRequest(BaseModel):
    phone: str

class VerifyOtpRequest(BaseModel):
    phone: str
    code: str
    name: Optional[str] = ""


@api_router.get("/user/otp-config")
async def otp_config():
    return {"otp_enabled": TWILIO_ENABLED}


@api_router.post("/user/send-otp")
async def send_otp(payload: SendOtpRequest):
    if not TWILIO_ENABLED:
        raise HTTPException(status_code=400, detail="Phone OTP login is not configured yet")
    try:
        v = _twilio.verify.v2.services(TWILIO_VERIFY).verifications.create(to=payload.phone, channel="sms")
        return {"status": v.status}
    except Exception as e:
        logger.error(f"OTP send failed: {e}")
        raise HTTPException(status_code=400, detail="Could not send OTP. Check the phone number (use +country code).")


@api_router.post("/user/verify-otp")
async def verify_otp(payload: VerifyOtpRequest, response: Response):
    if not TWILIO_ENABLED:
        raise HTTPException(status_code=400, detail="Phone OTP login is not configured yet")
    try:
        check = _twilio.verify.v2.services(TWILIO_VERIFY).verification_checks.create(to=payload.phone, code=payload.code)
    except Exception as e:
        logger.error(f"OTP verify failed: {e}")
        raise HTTPException(status_code=400, detail="Verification failed")
    if check.status != "approved":
        raise HTTPException(status_code=400, detail="Invalid or expired code")
    user = await db.users.find_one({"phone": payload.phone})
    if user and user.get("user_id"):
        user_id = user["user_id"]
    else:
        user_id = f"user_{uuid.uuid4().hex[:12]}"
        await db.users.insert_one({"user_id": user_id, "phone": payload.phone, "name": payload.name or "VMG Customer",
                                   "email": f"{user_id}@phone.vmg", "role": "customer", "picture": "",
                                   "created_at": datetime.now(timezone.utc).isoformat()})
    token = create_user_token(user_id, payload.phone)
    response.set_cookie("user_token", token, httponly=True, secure=True, samesite="none", max_age=604800, path="/")
    doc = await db.users.find_one({"user_id": user_id}, {"_id": 0})
    return _public_user(doc)


# ================================================================== CHECKOUT / ORDERS
RAZORPAY_KEY_ID = os.environ.get("RAZORPAY_KEY_ID", "").strip()
RAZORPAY_KEY_SECRET = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
RAZORPAY_ENABLED = bool(RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET)
_rzp_client = razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET)) if RAZORPAY_ENABLED else None


class ShippingInfo(BaseModel):
    name: str
    email: EmailStr
    phone: str
    address: str
    city: str
    state: str = ""
    pincode: str
    country: str = "India"

class OrderItem(BaseModel):
    product_id: str
    name: str
    brand: str
    quantity: int
    price: float

class CreateOrderRequest(BaseModel):
    items: List[OrderItem]
    shipping: ShippingInfo

class VerifyPaymentRequest(BaseModel):
    order_id: str
    razorpay_order_id: str
    razorpay_payment_id: str
    razorpay_signature: str

class DemoConfirmRequest(BaseModel):
    order_id: str


@api_router.get("/checkout/config")
async def checkout_config():
    return {"razorpay_enabled": RAZORPAY_ENABLED, "key_id": RAZORPAY_KEY_ID if RAZORPAY_ENABLED else ""}


@api_router.post("/checkout/create-order")
async def create_order(payload: CreateOrderRequest, user: Optional[dict] = Depends(get_optional_user)):
    if not payload.items:
        raise HTTPException(status_code=400, detail="Cart is empty")
    amount = round(sum(i.quantity * i.price for i in payload.items), 2)
    order_id = f"vmg_{uuid.uuid4().hex[:14]}"
    doc = {
        "order_id": order_id,
        "user_id": user["user_id"] if user else None,
        "items": [i.model_dump() for i in payload.items],
        "shipping": payload.shipping.model_dump(),
        "amount": amount,
        "currency": "INR",
        "status": "created",
        "payment_method": "razorpay" if RAZORPAY_ENABLED else "demo",
        "razorpay_order_id": None,
        "razorpay_payment_id": None,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    if RAZORPAY_ENABLED:
        rzp_order = _rzp_client.order.create({"amount": int(amount * 100), "currency": "INR",
                                              "receipt": order_id[:40], "payment_capture": 1})
        doc["razorpay_order_id"] = rzp_order["id"]
        await db.orders.insert_one(doc)
        return {"demo": False, "order_id": order_id, "razorpay_order_id": rzp_order["id"],
                "amount": amount, "key_id": RAZORPAY_KEY_ID}
    await db.orders.insert_one(doc)
    return {"demo": True, "order_id": order_id, "amount": amount}


@api_router.post("/checkout/verify")
async def verify_payment(payload: VerifyPaymentRequest):
    if not RAZORPAY_ENABLED:
        raise HTTPException(status_code=400, detail="Live payments are not enabled")
    generated = hmac.new(RAZORPAY_KEY_SECRET.encode(),
                         f"{payload.razorpay_order_id}|{payload.razorpay_payment_id}".encode(),
                         hashlib.sha256).hexdigest()
    if generated != payload.razorpay_signature:
        await db.orders.update_one({"order_id": payload.order_id}, {"$set": {"status": "failed"}})
        raise HTTPException(status_code=400, detail="Payment verification failed")
    await db.orders.update_one({"order_id": payload.order_id},
                               {"$set": {"status": "paid", "razorpay_payment_id": payload.razorpay_payment_id}})
    asyncio.create_task(_notify_order(payload.order_id))
    return {"status": "paid", "order_id": payload.order_id}


@api_router.post("/checkout/demo-confirm")
async def demo_confirm(payload: DemoConfirmRequest):
    order = await db.orders.find_one({"order_id": payload.order_id})
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    await db.orders.update_one({"order_id": payload.order_id},
                               {"$set": {"status": "paid", "payment_method": "demo"}})
    asyncio.create_task(_notify_order(payload.order_id))
    return {"status": "paid", "order_id": payload.order_id, "demo": True}


@api_router.get("/user/orders")
async def my_orders(user: dict = Depends(get_current_user)):
    docs = await db.orders.find({"user_id": user["user_id"]}, {"_id": 0}).sort("created_at", -1).to_list(200)
    return docs


@api_router.get("/admin/orders")
async def admin_orders(admin: dict = Depends(get_current_admin)):
    docs = await db.orders.find({}, {"_id": 0}).sort("created_at", -1).to_list(500)
    return docs



# ------------------------------------------------------------------ Catalog meta
@api_router.get("/meta")
async def get_meta():
    return {"categories": CATEGORIES, "brands": BRANDS}


# ------------------------------------------------------------------ Public product routes
@api_router.get("/products", response_model=List[Product])
async def list_products(category: Optional[str] = None, brand: Optional[str] = None,
                        featured: Optional[bool] = None, search: Optional[str] = None):
    q: dict = {}
    if category:
        q["category"] = category
    if brand:
        q["brand"] = brand
    if featured is not None:
        q["featured"] = featured
    if search:
        q["name"] = {"$regex": search, "$options": "i"}
    docs = await db.products.find(q).sort("created_at", -1).to_list(1000)
    return [Product.from_mongo(d) for d in docs]

@api_router.get("/products/{product_id}", response_model=Product)
async def get_product(product_id: str):
    doc = await db.products.find_one({"_id": ObjectId(product_id)})
    if not doc:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product.from_mongo(doc)


# ------------------------------------------------------------------ Admin product routes
@api_router.post("/admin/products", response_model=Product)
async def create_product(payload: ProductCreate, admin: dict = Depends(get_current_admin)):
    product = Product(**payload.model_dump())
    doc = product.to_mongo()
    res = await db.products.insert_one(doc)
    doc["_id"] = str(res.inserted_id)
    return Product.from_mongo(doc)

@api_router.put("/admin/products/{product_id}", response_model=Product)
async def update_product(product_id: str, payload: ProductUpdate, admin: dict = Depends(get_current_admin)):
    updates = {k: v for k, v in payload.model_dump(exclude_none=True).items()}
    if updates:
        await db.products.update_one({"_id": ObjectId(product_id)}, {"$set": updates})
    doc = await db.products.find_one({"_id": ObjectId(product_id)})
    if not doc:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product.from_mongo(doc)

@api_router.delete("/admin/products/{product_id}")
async def delete_product(product_id: str, admin: dict = Depends(get_current_admin)):
    res = await db.products.delete_one({"_id": ObjectId(product_id)})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Product not found")
    return {"message": "Deleted"}


# ------------------------------------------------------------------ Inquiry routes
@api_router.post("/inquiries", response_model=Inquiry)
async def create_inquiry(payload: InquiryCreate):
    inquiry = Inquiry(**payload.model_dump())
    doc = inquiry.to_mongo()
    res = await db.inquiries.insert_one(doc)
    doc["_id"] = str(res.inserted_id)
    logger.info(f"New inquiry from {payload.email} with {len(payload.items)} items")
    items_html = "".join(f"<li>{escape(str(i.quantity))} × {escape(i.name)} ({escape(i.brand)})</li>" for i in payload.items)
    alert_html = _email_wrap("New Wholesale Inquiry", (
        f"<p><strong>{escape(payload.name)}</strong> ({escape(str(payload.email))}, {escape(payload.phone)})"
        f"{' · ' + escape(payload.company) if payload.company else ''}"
        f"{' · ' + escape(payload.country) if payload.country else ''}</p>"
        f"{('<p>' + escape(payload.message) + '</p>') if payload.message else ''}"
        f"<ul>{items_html or '<li>No items listed</li>'}</ul>"))
    asyncio.create_task(send_owner_alert("New wholesale inquiry — VMG Enterprises", alert_html))
    return Inquiry.from_mongo(doc)

@api_router.get("/admin/inquiries", response_model=List[Inquiry])
async def list_inquiries(admin: dict = Depends(get_current_admin)):
    docs = await db.inquiries.find().sort("created_at", -1).to_list(1000)
    return [Inquiry.from_mongo(d) for d in docs]

@api_router.patch("/admin/inquiries/{inquiry_id}", response_model=Inquiry)
async def update_inquiry_status(inquiry_id: str, payload: InquiryStatusUpdate, admin: dict = Depends(get_current_admin)):
    await db.inquiries.update_one({"_id": ObjectId(inquiry_id)}, {"$set": {"status": payload.status}})
    doc = await db.inquiries.find_one({"_id": ObjectId(inquiry_id)})
    if not doc:
        raise HTTPException(status_code=404, detail="Inquiry not found")
    return Inquiry.from_mongo(doc)

@api_router.delete("/admin/inquiries/{inquiry_id}")
async def delete_inquiry(inquiry_id: str, admin: dict = Depends(get_current_admin)):
    await db.inquiries.delete_one({"_id": ObjectId(inquiry_id)})
    return {"message": "Deleted"}


@api_router.get("/admin/stats")
async def stats(admin: dict = Depends(get_current_admin)):
    total_products = await db.products.count_documents({})
    total_inquiries = await db.inquiries.count_documents({})
    new_inquiries = await db.inquiries.count_documents({"status": "new"})
    return {"total_products": total_products, "total_inquiries": total_inquiries, "new_inquiries": new_inquiries}


# ------------------------------------------------------------------ Seed data
CATEGORIES = [
    {"slug": "cricket", "name": "Cricket", "image": "https://images.pexels.com/photos/4747325/pexels-photo-4747325.jpeg"},
    {"slug": "basketball", "name": "Basketball", "image": "https://images.pexels.com/photos/15828942/pexels-photo-15828942.jpeg"},
    {"slug": "football", "name": "Football", "image": "https://images.pexels.com/photos/16826135/pexels-photo-16826135.jpeg"},
    {"slug": "volleyball", "name": "Volleyball", "image": "https://images.pexels.com/photos/17582301/pexels-photo-17582301.jpeg"},
    {"slug": "tennis", "name": "Tennis", "image": "https://images.unsplash.com/photo-1542144582-1ba00456b5e3"},
    {"slug": "badminton", "name": "Badminton", "image": "https://images.unsplash.com/photo-1721760886493-61c47c1caec9?crop=entropy&cs=srgb&fm=jpg&q=85"},
    {"slug": "lawn-tennis", "name": "Lawn Tennis", "image": "https://images.unsplash.com/photo-1542144582-1ba00456b5e3"},
    {"slug": "karate", "name": "Karate", "image": "https://images.pexels.com/photos/8038021/pexels-photo-8038021.jpeg?auto=compress&cs=tinysrgb&dpr=2&h=650&w=940"},
    {"slug": "judo", "name": "Judo", "image": "https://static.prod-images.emergentagent.com/jobs/0c787171-a56b-4875-b4b1-2b07c011da5c/images/41f6b025f90552302f29b9dbfb1f1046ae6f77b60c547f82c42034af328ace06.jpeg"},
    {"slug": "taekwondo", "name": "Taekwondo", "image": "https://static.prod-images.emergentagent.com/jobs/0c787171-a56b-4875-b4b1-2b07c011da5c/images/6169ab44ab73b8e9c46fec33bab170f840c4b147d575352b0ab8f72b1fb699a7.jpeg"},
    {"slug": "gym-equipment", "name": "Gym Equipment", "image": "https://images.unsplash.com/photo-1541534741688-6078c6bfb5c5?crop=entropy&cs=srgb&fm=jpg&q=85"},
    {"slug": "athletics", "name": "Athletics", "image": "https://images.unsplash.com/photo-1517838277536-f5f99be501cd?crop=entropy&cs=srgb&fm=jpg&q=85"},
    {"slug": "awards", "name": "Awards & Trophies", "image": "https://images.unsplash.com/photo-1578269174936-2709b6aeb913?crop=entropy&cs=srgb&fm=jpg&q=85"},
    {"slug": "merchandise", "name": "Merchandise", "image": "https://images.unsplash.com/photo-1649520937981-763d6a14de7d?crop=entropy&cs=srgb&fm=jpg&q=85"},
]

BRANDS = [
    {"name": "Shiv Naresh", "tagline": "Flagship performance brand", "flagship": True},
    {"name": "SG", "tagline": "Legendary cricket gear", "flagship": False},
    {"name": "SS", "tagline": "Sareen Sports · cricket icons", "flagship": False},
    {"name": "Sportson", "tagline": "Professional grade gear", "flagship": False},
    {"name": "Forvo", "tagline": "Precision engineered", "flagship": False},
    {"name": "Vega", "tagline": "Protective & durable", "flagship": False},
    {"name": "Yonex", "tagline": "Racket sports specialist", "flagship": False},
    {"name": "Watts", "tagline": "Court & shuttle range", "flagship": False},
    {"name": "Fath", "tagline": "Everyday athletics", "flagship": False},
    {"name": "Sougya", "tagline": "Value wholesale line", "flagship": False},
    {"name": "Nivia", "tagline": "Trusted team sports", "flagship": False},
    {"name": "Cosco", "tagline": "Classic all-rounder", "flagship": False},
]

_CAT_IMG = {c["slug"]: c["image"] for c in CATEGORIES}

_GEN = "https://static.prod-images.emergentagent.com/jobs/0c787171-a56b-4875-b4b1-2b07c011da5c/images/"
PRODUCT_IMAGES = {
    # Cricket
    "English Willow Cricket Bat": _GEN + "2e06cc901771becf0901a41760edb4f8eeab9892d8afc09628f32ddbb68ca1bd.jpeg",
    "Kashmir Willow Bat": _GEN + "61cde2beb2539958b872450547fb86c37fe8c2284f4b782eb0b3d6cc30bac347.jpeg",
    "Leather Cricket Ball (Pack)": "https://images.unsplash.com/photo-1587385789097-0197a7fbd179?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Batting Pads Pro": _GEN + "d54a5fc28f9b72b2c005016b7193859322312037ae79310f534df63acfc8e15c.jpeg",
    "Wicket Keeping Gloves": _GEN + "0f5c58382cff25c9641aa8be9db9a0a131313f45b36837b6f1862e50af92f78d.jpeg",
    "SG Players English Willow Bat": _GEN + "2e06cc901771becf0901a41760edb4f8eeab9892d8afc09628f32ddbb68ca1bd.jpeg",
    "SS Ton Gutsy Bat": _GEN + "61cde2beb2539958b872450547fb86c37fe8c2284f4b782eb0b3d6cc30bac347.jpeg",
    "SG Batting Gloves": _GEN + "0f5c58382cff25c9641aa8be9db9a0a131313f45b36837b6f1862e50af92f78d.jpeg",
    "SS Cricket Helmet": "https://images.unsplash.com/photo-1776229705264-6b437229654b?crop=entropy&cs=srgb&fm=jpg&q=85",
    # Basketball
    "Composite Basketball Size 7": "https://images.unsplash.com/photo-1627627256672-027a4613d028?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Rubber Basketball Size 6": "https://images.unsplash.com/photo-1677693728465-909e03d95a69?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Basketball Hoop & Net Set": "https://images.unsplash.com/photo-1518063319789-7217e6706b04?crop=entropy&cs=srgb&fm=jpg&q=85",
    # Football
    "Hand-Stitched Football Size 5": "https://images.unsplash.com/photo-1486286701208-1d58e9338013?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Training Football (Bulk)": "https://images.unsplash.com/photo-1589487391730-58f20eb2c308?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Goalkeeper Gloves": "https://images.unsplash.com/photo-1760177379284-b68471fdd217?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Shin Guards Pair": _GEN + "b527412846d60cd844b50e962a0133957ace9a1c30998f4f0170ad390f1b98d4.jpeg",
    # Volleyball
    "Volleyball Match Ball": _GEN + "90245c3ee6941cbb6abe8a8977e141489d85838144d530a481a8d6d1a533a4a9.jpeg",
    "Volleyball Net (Pro)": "https://images.unsplash.com/photo-1745357228744-9b6a9e6ed827?crop=entropy&cs=srgb&fm=jpg&q=85",
    # Tennis / Lawn tennis
    "Graphite Tennis Racket": "https://images.unsplash.com/photo-1557493680-99ae26025be8?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Tennis Balls Can (3)": "https://images.unsplash.com/photo-1560012057-4372e14c5085?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Lawn Tennis Net": _GEN + "790ae26b6c4df6ff0d3687816da07db4ef8ccbc624587622098a4a6fdc2ab8eb.jpeg",
    "Lawn Tennis Racket Junior": "https://images.unsplash.com/photo-1557493680-99ae26025be8?crop=entropy&cs=srgb&fm=jpg&q=85",
    # Badminton
    "Carbon Badminton Racket": _GEN + "c744bf232339639f268e522edd68164d8a4157566b5f6d218588659f1ff24a0b.jpeg",
    "Nylon Shuttlecocks (Tube 6)": _GEN + "3efb021d5172d67414b5474742fb6e6ade5458f583c8802e7f77b525abad688a.jpeg",
    "Feather Shuttlecocks (Tube 12)": _GEN + "3efb021d5172d67414b5474742fb6e6ade5458f583c8802e7f77b525abad688a.jpeg",
    "Yonex Graphite Racket": _GEN + "c744bf232339639f268e522edd68164d8a4157566b5f6d218588659f1ff24a0b.jpeg",
    "Watts Badminton Net": _GEN + "790ae26b6c4df6ff0d3687816da07db4ef8ccbc624587622098a4a6fdc2ab8eb.jpeg",
    # Karate
    "Karate Gi Uniform": _GEN + "fc1ec4386aaa519c462663187126e786962d5e220785e13048185f59497801ab.jpeg",
    "Karate Sparring Gloves": _GEN + "2cd36b570aa34ac12c1b8b8900976a67fb4c723517920adb317f34a620b6b4dc.jpeg",
    "Head Guard Protector": _GEN + "016b1d1401212de7eb21193717c44d35ef8f69748468277fb52e0b5b2d97eab1.jpeg",
    # Judo
    "Judo Gi (Double Weave)": _GEN + "41f6b025f90552302f29b9dbfb1f1046ae6f77b60c547f82c42034af328ace06.jpeg",
    "Coloured Belt Set": _GEN + "8945d1109ac2957938e222bac75f7ff53ff544445769b127fe52dddfb95ec0a5.jpeg",
    "Judo Training Mat": _GEN + "e40713182def73741856beb1d676472cfc9cb099a5de42da36ba090e7570020d.jpeg",
    # Taekwondo
    "Taekwondo Dobok Uniform": _GEN + "6169ab44ab73b8e9c46fec33bab170f840c4b147d575352b0ab8f72b1fb699a7.jpeg",
    "Chest Guard (Hogu)": _GEN + "e0e2249fd3ccbaeaf921cbb2e0a46a538894cbd010381c992259aaa6c3ac18b1.jpeg",
    "Foot Protector Pair": _GEN + "92b46571f5a114be4227314f40ab3c3bcb6be1609feab61086690ebbf44f6841.jpeg",
    "Taekwondo Head Guard": _GEN + "016b1d1401212de7eb21193717c44d35ef8f69748468277fb52e0b5b2d97eab1.jpeg",
    # Track & Field
    "Competition Javelin": _GEN + "a94da908fa3889d16c40dc767c393e8a432cfcaf8440bae0eb608a2c8980a691.jpeg",
    "Discus Throw": _GEN + "b69b61c33bf92a38124a1c5250dab807e346ceb40ca843737b096c9170e743b3.jpeg",
    "Adjustable Hurdle": _GEN + "2fc4d726801a3a97e6da20ba2b18e7ee82c7325043db913fa5354dc410472fcc.jpeg",
    "Sprint Starting Blocks": _GEN + "a04a658513dd290992757a8173626a6d36e28ffeb7155e6616d5f9ed6a5f5df2.jpeg",
    # Gym
    "Adjustable Dumbbell Set": "https://images.unsplash.com/photo-1685633224688-6a77675eb119?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Olympic Barbell 20kg": "https://images.unsplash.com/photo-1672344048213-76b6e77304bd?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Rubber Weight Plates (Set)": "https://images.unsplash.com/photo-1734630341082-0fec0e10126c?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Skipping Rope (Bulk)": _GEN + "8073427062d7b1cf68aeece04ef1266d42c097cd55d5f438a563d105fbc0f276.jpeg",
    # Athletics
    "Running Spikes": "https://images.unsplash.com/photo-1573717500278-b79410ddef66?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Athletic Track Suit": "https://customer-assets-7cd3h4nn.emergentagent.net/job_sports-supply-vmg/artifacts/h0un3h1m_images%20%2825%29.jpeg",
    "Relay Baton Set": _GEN + "f9d089570fde94fcf8d17e1966f44422dfcc54e134f7713f69b75422ad7cda81.jpeg",
    "Shot Put 4kg": _GEN + "a76f95acec44b0d380bc8cfb2775b2c590fd9795e285fd0422644debde142a0f.jpeg",
    # Awards
    "Gold Championship Trophy": "https://images.unsplash.com/photo-1578269174936-2709b6aeb913?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Winner's Cup (Large)": "https://images.unsplash.com/photo-1637635753380-20bf6f46ede0?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Gold/Silver/Bronze Medal Set": "https://images.pexels.com/photos/7267538/pexels-photo-7267538.jpeg?auto=compress&cs=tinysrgb&dpr=2&h=650&w=940",
    "Ribboned Sports Medal": "https://images.pexels.com/photos/16288648/pexels-photo-16288648.jpeg?auto=compress&cs=tinysrgb&dpr=2&h=650&w=940",
    "Wooden Memento Plaque": "https://images.unsplash.com/photo-1579711869674-0581d1bd1f6c?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Wooden Award Shield": "https://images.pexels.com/photos/6565248/pexels-photo-6565248.jpeg?auto=compress&cs=tinysrgb&dpr=2&h=650&w=940",
    "Achievement Certificate (Pack)": "https://images.unsplash.com/photo-1589330694653-ded6df03f754?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Prize & Reward Combo Kit": "https://images.unsplash.com/photo-1642104744809-14b986179927?crop=entropy&cs=srgb&fm=jpg&q=85",
    # Merchandise
    "Team Jersey (Custom)": "https://images.unsplash.com/photo-1600364769293-40c659a6c3c0?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Sports Track Pants": _GEN + "f4a90084f2e18b727b082daafde0903b4eb5a96236fe3561789641bf3f6cfaf9.jpeg",
    "Cricket Whites Set": _GEN + "179bcef7d91ee3994fa5e8db9e11ef69bdfdc8bdcf4596bd52c370606918ffe1.jpeg",
    "Sports Backpack": "https://images.unsplash.com/photo-1661529219695-816a1fadfda0?crop=entropy&cs=srgb&fm=jpg&q=85",
    "Cotton Sports Socks (Dozen)": _GEN + "5036b60c3bd9317ee47e0f8ddcf48e53f0b541aa4a7399d2fbfb60a437f80e4f.jpeg",
    "Branded Cap & Wristband Kit": "https://images.unsplash.com/photo-1588850561407-ed78c282e89b?crop=entropy&cs=srgb&fm=jpg&q=85",
}

def _seed_products():
    P = []
    gallery = {
        "Athletic Track Suit": [
            "https://customer-assets-7cd3h4nn.emergentagent.net/job_sports-supply-vmg/artifacts/h0un3h1m_images%20%2825%29.jpeg",
            "https://customer-assets-7cd3h4nn.emergentagent.net/job_sports-supply-vmg/artifacts/n0f0pi9u_images%20%2826%29.jpeg",
            "https://customer-assets-7cd3h4nn.emergentagent.net/job_sports-supply-vmg/artifacts/gi3k5wrp_-original-imagxfcxngzktvye.jpeg",
            "https://customer-assets-7cd3h4nn.emergentagent.net/job_sports-supply-vmg/artifacts/img1w5xf_71u2s-RHlBL._AC_UY1100_.jpg",
            "https://customer-assets-7cd3h4nn.emergentagent.net/job_sports-supply-vmg/artifacts/0lp6xq2v_1773908973_banner_mobile_tracksuit%20mobile.jpg",
        ],
    }
    def add(name, cat, brand, price, moq, desc, featured=False, img=None):
        P.append({"name": name, "category": cat, "brand": brand, "price": price, "unit": "per piece",
                  "moq": moq, "description": desc, "image": PRODUCT_IMAGES.get(name) or img or _CAT_IMG[cat],
                  "images": gallery.get(name, []), "featured": featured, "in_stock": True})


    add("English Willow Cricket Bat", "cricket", "Shiv Naresh", 3499, 20, "Grade-A English willow, hand-crafted with 10-12 grains. Ideal for professional and club matches.", True)
    add("Kashmir Willow Bat", "cricket", "Cosco", 1299, 50, "Durable Kashmir willow bat, tournament ready and value-priced for bulk supply.")
    add("Leather Cricket Ball (Pack)", "cricket", "Sportson", 349, 100, "4-piece hand-stitched alum tanned leather ball. Red & white options.")
    add("Batting Pads Pro", "cricket", "Vega", 899, 30, "Lightweight high-density foam batting pads with reinforced knee roll.")
    add("Wicket Keeping Gloves", "cricket", "Forvo", 749, 30, "Premium leather palm keeping gloves with extra cushioning.")
    add("SG Players English Willow Bat", "cricket", "SG", 4299, 15, "SG Players Grade-1 English willow bat, hand-selected for professionals.", True)
    add("SS Ton Gutsy Bat", "cricket", "SS", 3799, 15, "SS Ton Gutsy Kashmir willow bat with big edges and powerful profile.")
    add("SG Batting Gloves", "cricket", "SG", 899, 30, "SG multi-layer foam batting gloves with sweat-absorbent lining.")
    add("SS Cricket Helmet", "cricket", "SS", 1499, 20, "SS steel-grille cricket helmet, lightweight ABS shell, adjustable fit.")

    add("Composite Basketball Size 7", "basketball", "Nivia", 799, 40, "Indoor/outdoor composite leather basketball, superior grip and bounce.", True)
    add("Rubber Basketball Size 6", "basketball", "Cosco", 499, 60, "All-weather rubber basketball for training and schools.")
    add("Basketball Hoop & Net Set", "basketball", "Sportson", 2499, 15, "Heavy-duty steel ring with pro nylon net, all-weather finish.")

    add("Hand-Stitched Football Size 5", "football", "Nivia", 649, 50, "32-panel PU hand-stitched match football with butyl bladder.", True)
    add("Training Football (Bulk)", "football", "Sougya", 299, 100, "Machine-stitched training football, economical for academies.")
    add("Goalkeeper Gloves", "football", "Vega", 599, 40, "Latex palm goalkeeper gloves with wrist strap protection.")
    add("Shin Guards Pair", "football", "Fath", 249, 60, "Lightweight molded shin guards with ankle protection.")

    add("Volleyball Match Ball", "volleyball", "Cosco", 549, 50, "18-panel soft-touch volleyball, FIVB-style construction.", True)
    add("Volleyball Net (Pro)", "volleyball", "Sportson", 999, 20, "Full-size nylon volleyball net with steel cable and side bands.")

    add("Graphite Tennis Racket", "tennis", "Forvo", 1899, 20, "Graphite composite frame, 100 sq inch head, pre-strung.", True)
    add("Tennis Balls Can (3)", "tennis", "Vega", 299, 80, "Pressurised felt tennis balls, ITF-approved bounce.")
    add("Lawn Tennis Net", "lawn-tennis", "Sportson", 1499, 15, "Full-size lawn tennis net, double-braided nylon, weatherproof.", True)
    add("Lawn Tennis Racket Junior", "lawn-tennis", "Fath", 899, 30, "Lightweight aluminium racket ideal for juniors and academies.")

    add("Carbon Badminton Racket", "badminton", "Forvo", 1199, 30, "Full carbon-graphite shaft, head-light balance for fast play.", True)
    add("Nylon Shuttlecocks (Tube 6)", "badminton", "Cosco", 349, 100, "Durable nylon shuttlecocks, consistent flight for training.")
    add("Feather Shuttlecocks (Tube 12)", "badminton", "Sportson", 899, 60, "Premium goose-feather shuttlecocks for tournament play.")
    add("Yonex Graphite Racket", "badminton", "Yonex", 2499, 20, "Yonex full-graphite badminton racket, isometric head for a bigger sweet spot.", True)
    add("Watts Badminton Net", "badminton", "Watts", 799, 25, "Watts full-size badminton net, weatherproof braided nylon with steel cable.")

    add("Karate Gi Uniform", "karate", "Shiv Naresh", 1299, 25, "8oz cotton-poly karate gi with belt. Sizes 2-6 available.", True)
    add("Karate Sparring Gloves", "karate", "Vega", 649, 40, "PU foam sparring gloves, WKF-style approved fit.")
    add("Head Guard Protector", "karate", "Fath", 799, 30, "Dipped foam head guard with adjustable strap.")

    add("Judo Gi (Double Weave)", "judo", "Shiv Naresh", 1899, 20, "Heavy double-weave judo gi, competition-grade cotton with reinforced stitching.", True)
    add("Coloured Belt Set", "judo", "Vega", 349, 50, "Full set of coloured judo/karate belts — white to black, colour-fast cotton.")
    add("Judo Training Mat", "judo", "Sportson", 1499, 15, "Interlocking tatami-texture judo mat, high-density shock absorption.")

    add("Taekwondo Dobok Uniform", "taekwondo", "Shiv Naresh", 1299, 25, "WT-style taekwondo dobok with V-neck collar, lightweight poly-cotton.", True)
    add("Chest Guard (Hogu)", "taekwondo", "Vega", 1199, 20, "Reversible red/blue taekwondo chest protector, EVA foam core.")
    add("Foot Protector Pair", "taekwondo", "Fath", 649, 40, "Taekwondo foot protectors with padded instep, breathable fit.")
    add("Taekwondo Head Guard", "taekwondo", "Forvo", 799, 30, "Dipped-foam taekwondo head guard, WT-approved style.")

    add("Adjustable Dumbbell Set", "gym-equipment", "Sportson", 2999, 10, "Quick-lock adjustable dumbbells 2.5-24kg per hand.", True, "https://images.unsplash.com/photo-1685633224688-6a77675eb119?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Olympic Barbell 20kg", "gym-equipment", "Forvo", 5499, 8, "Knurled Olympic barbell, 700lb capacity, chrome finish.", False, "https://images.unsplash.com/photo-1672344048213-76b6e77304bd?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Rubber Weight Plates (Set)", "gym-equipment", "Vega", 3999, 8, "Bumper rubber-coated weight plates, low-noise drop-safe.", False, "https://images.unsplash.com/photo-1734630341082-0fec0e10126c?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Skipping Rope (Bulk)", "gym-equipment", "Sougya", 149, 200, "Speed skipping ropes with ball-bearing handles.")

    add("Running Spikes", "athletics", "Shiv Naresh", 2199, 20, "Lightweight sprint spikes with 8-pin plate for track events.", True, "https://images.unsplash.com/photo-1573717500278-b79410ddef66?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Athletic Track Suit", "athletics", "Shiv Naresh", 1799, 25, "Moisture-wicking poly track suit, team customisation available.", True, "https://images.unsplash.com/photo-1560966729-abb11cfabb61?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Relay Baton Set", "athletics", "Cosco", 399, 50, "Aluminium relay batons, standard IAAF dimensions.")
    add("Shot Put 4kg", "athletics", "Forvo", 899, 20, "Solid iron shot put, competition-grade balance.", False, "https://images.unsplash.com/photo-1517838277536-f5f99be501cd?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Competition Javelin", "athletics", "Forvo", 2499, 15, "IAAF-spec competition javelin, aerodynamic alloy shaft with steel tip.", True)
    add("Discus Throw", "athletics", "Cosco", 1099, 20, "Competition discus, metal rim with balanced wooden centre plate.")
    add("Adjustable Hurdle", "athletics", "Sportson", 1799, 15, "Adjustable-height athletics hurdle, tip-over safe steel frame.")
    add("Sprint Starting Blocks", "athletics", "Forvo", 2299, 12, "Adjustable sprint starting blocks with anti-slip rubber pedals.")

    add("Gold Championship Trophy", "awards", "Sportson", 899, 20, "Classic gold-finish championship cup with engravable base — perfect for tournament winners.", True, "https://images.unsplash.com/photo-1578269174936-2709b6aeb913?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Winner's Cup (Large)", "awards", "Sportson", 1299, 15, "Tall two-handle winner's trophy with marble base for premier events.", True, "https://images.unsplash.com/photo-1637635753380-20bf6f46ede0?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Gold/Silver/Bronze Medal Set", "awards", "Vega", 249, 100, "Metal medals with tri-colour ribbon — sold as gold, silver & bronze sets for podium finishes.", True, "https://images.pexels.com/photos/7267538/pexels-photo-7267538.jpeg?auto=compress&cs=tinysrgb&dpr=2&h=650&w=940")
    add("Ribboned Sports Medal", "awards", "Vega", 149, 200, "Custom-embossed sports medal with printed neck ribbon, ideal for schools & academies.", False, "https://images.pexels.com/photos/16288648/pexels-photo-16288648.jpeg?auto=compress&cs=tinysrgb&dpr=2&h=650&w=940")
    add("Wooden Memento Plaque", "awards", "Forvo", 399, 30, "Polished wooden memento with metal engraving plate — a classic keepsake for felicitations.", True, "https://images.unsplash.com/photo-1579711869674-0581d1bd1f6c?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Wooden Award Shield", "awards", "Forvo", 549, 25, "Handcrafted wooden shield trophy, customisable with logo, name & event details.", False, "https://images.pexels.com/photos/6565248/pexels-photo-6565248.jpeg?auto=compress&cs=tinysrgb&dpr=2&h=650&w=940")
    add("Achievement Certificate (Pack)", "awards", "Sougya", 99, 200, "Premium printed award certificates with gold border — bulk packs for tournaments & events.", False, "https://images.unsplash.com/photo-1589330694653-ded6df03f754?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Prize & Reward Combo Kit", "awards", "Sportson", 1999, 10, "Ready-to-award kit: trophy + medals + certificates + wooden memento for full tournament prizing.", False, "https://images.unsplash.com/photo-1642104744809-14b986179927?crop=entropy&cs=srgb&fm=jpg&q=85")

    add("Team Jersey (Custom)", "merchandise", "Shiv Naresh", 599, 50, "Sublimated polyester team jersey, full custom name/number printing.", True, "https://images.unsplash.com/photo-1600364769293-40c659a6c3c0?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Sports Track Pants", "merchandise", "Fath", 449, 60, "Slim-fit poly track pants with zip pockets, bulk pricing.", False, "https://images.unsplash.com/photo-1560966729-abb11cfabb61?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Cricket Whites Set", "merchandise", "Sportson", 999, 30, "Cricket whites shirt + trouser combo, breathable fabric.", False, "https://images.pexels.com/photos/4747325/pexels-photo-4747325.jpeg")
    add("Sports Backpack", "merchandise", "Vega", 749, 40, "Heavy-duty sports kit backpack with shoe compartment.", False, "https://images.unsplash.com/photo-1661529219695-816a1fadfda0?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Cotton Sports Socks (Dozen)", "merchandise", "Sougya", 399, 100, "Cushioned cotton sports socks, dozen pack for teams.", False, "https://images.unsplash.com/photo-1649520937981-763d6a14de7d?crop=entropy&cs=srgb&fm=jpg&q=85")
    add("Branded Cap & Wristband Kit", "merchandise", "Nivia", 299, 80, "Team cap with matching wristbands, custom logo option.", False, "https://images.unsplash.com/photo-1588850561407-ed78c282e89b?crop=entropy&cs=srgb&fm=jpg&q=85")

    # Auto-build a small variant gallery for every product from same-category photos
    cat_imgs = {}
    for p in P:
        cat_imgs.setdefault(p["category"], [])
        if p["image"] not in cat_imgs[p["category"]]:
            cat_imgs[p["category"]].append(p["image"])
    for p in P:
        if p.get("images"):  # keep curated galleries (e.g. tracksuit)
            continue
        others = [img for img in cat_imgs[p["category"]] if img != p["image"]]
        # also blend the category hero image for variety
        cat_hero = _CAT_IMG.get(p["category"])
        if cat_hero and cat_hero not in others and cat_hero != p["image"]:
            others.append(cat_hero)
        p["images"] = others[:3]
    return P

async def seed_data():
    admin_email = os.environ.get("ADMIN_EMAIL", "admin@example.com").lower()
    admin_password = os.environ.get("ADMIN_PASSWORD", "admin123")
    existing = await db.users.find_one({"email": admin_email})
    if existing is None:
        await db.users.insert_one({"email": admin_email, "password_hash": hash_password(admin_password),
                                   "name": "VMG Admin", "role": "admin", "created_at": datetime.now(timezone.utc).isoformat()})
        logger.info("Seeded admin user")
    elif not verify_password(admin_password, existing["password_hash"]):
        await db.users.update_one({"email": admin_email}, {"$set": {"password_hash": hash_password(admin_password)}})

    if await db.products.count_documents({}) == 0:
        products = _seed_products()
        for p in products:
            p["created_at"] = datetime.now(timezone.utc).isoformat()
        await db.products.insert_many(products)
        logger.info(f"Seeded {len(products)} products")


@app.on_event("startup")
async def on_startup():
    await db.users.create_index("email", unique=True)
    await seed_data()

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()


app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)
