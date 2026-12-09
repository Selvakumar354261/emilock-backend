from fastapi import FastAPI, HTTPException, Depends, Header, Request, Body
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from contextlib import asynccontextmanager
import psycopg2
import os
import json
import secrets
import hmac
import hashlib
import time
from datetime import datetime, timezone
from dotenv import load_dotenv
import firebase_admin
from firebase_admin import credentials, messaging
from sqlalchemy import create_engine, text

from models import Base

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL environment variable is not set")


def init_firebase():
    """Initialise Firebase Admin from FIREBASE_SERVICE_ACCOUNT_JSON.

    The variable holds the service account JSON itself (for Docker / servers),
    or a path to the JSON file (handy for local development).
    Firebase is optional: without it the API still runs, it just can't send FCM.
    """
    raw = os.getenv("FIREBASE_SERVICE_ACCOUNT_JSON")
    if not raw:
        print("FIREBASE_SERVICE_ACCOUNT_JSON not set; FCM disabled")
        return
    raw = raw.strip()
    cert = json.loads(raw) if raw.startswith("{") else raw
    firebase_admin.initialize_app(credentials.Certificate(cert))


init_firebase()

# Shared secret the EmiLock app sends in the X-Device-Key header.
DEVICE_API_KEY = os.getenv("DEVICE_API_KEY")
if not DEVICE_API_KEY:
    print("DEVICE_API_KEY not set; all /api/devices requests will be rejected")


# Admin-only secret for lock/unlock and device listing, sent as X-Admin-Key.
# Must differ from DEVICE_API_KEY and must never be built into the Android app:
# the APK is public, so anything in it is public.
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY")
if not ADMIN_API_KEY:
    print("ADMIN_API_KEY not set; all /api/admin requests will be rejected")
elif ADMIN_API_KEY == DEVICE_API_KEY:
    raise RuntimeError("ADMIN_API_KEY must be different from DEVICE_API_KEY")


def _key_matches(provided: Optional[str], expected: Optional[str]) -> bool:
    """Constant-time compare. Fails closed when the expected key isn't configured."""
    return bool(expected) and bool(provided) and secrets.compare_digest(
        provided.encode(), expected.encode()
    )


def require_device_key(x_device_key: Optional[str] = Header(default=None)):
    """Reject device requests whose X-Device-Key header doesn't match DEVICE_API_KEY."""
    if not _key_matches(x_device_key, DEVICE_API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing device key")


def require_admin_key(x_admin_key: Optional[str] = Header(default=None)):
    """Reject admin requests whose X-Admin-Key header doesn't match ADMIN_API_KEY."""
    if not _key_matches(x_admin_key, ADMIN_API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing admin key")

engine = create_engine(DATABASE_URL, pool_pre_ping=True)

# Idempotent column additions for tables that predate models.py.
SCHEMA_UPGRADES = [
    "ALTER TABLE lock_commands ADD COLUMN IF NOT EXISTS status VARCHAR(10)",
    "ALTER TABLE lock_commands ADD COLUMN IF NOT EXISTS error TEXT",
    "ALTER TABLE devices ADD COLUMN IF NOT EXISTS unlock_secret TEXT",
    # Registration approval. Devices that existed before this column are treated as approved.
    "ALTER TABLE devices ADD COLUMN IF NOT EXISTS approval_status VARCHAR(10)",
    "UPDATE devices SET approval_status = 'approved' WHERE approval_status IS NULL",
    # SHA-256 of the app install's random install_id, bound on first contact.
    "ALTER TABLE devices ADD COLUMN IF NOT EXISTS install_id_hash TEXT",
    # Whether the unlock secret has reached the device. Secrets issued before this
    # column existed were returned at creation, so count them as delivered. New rows
    # always set it explicitly, so this backfill only touches pre-existing rows.
    "ALTER TABLE devices ADD COLUMN IF NOT EXISTS secret_delivered BOOLEAN",
    "UPDATE devices SET secret_delivered = (unlock_secret IS NOT NULL) WHERE secret_delivered IS NULL",
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create any missing tables. Existing tables are left untouched.
    Base.metadata.create_all(bind=engine)
    # create_all never alters existing tables, so add newer columns explicitly.
    with engine.begin() as conn:
        for stmt in SCHEMA_UPGRADES:
            conn.execute(text(stmt))
    yield
    engine.dispose()


app = FastAPI(lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

def get_conn():
    return psycopg2.connect(DATABASE_URL)

@app.get("/")
def health_check():
    return {"status": "emilock backend running"}

@app.get("/db-test")
def db_test():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT table_name FROM information_schema.tables WHERE table_schema='public';")
    tables = [row[0] for row in cur.fetchall()]
    cur.close()
    conn.close()
    return {"tables": tables}

# ---------- Customer ----------

class CustomerCreate(BaseModel):
    name: str
    phone: str
    alt_phone: Optional[str] = None
    address: Optional[str] = None
    id_proof_type: Optional[str] = None
    id_proof_number: Optional[str] = None
    photo_url: Optional[str] = None

@app.post("/api/customers")
def create_customer(customer: CustomerCreate):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO customers (name, phone, alt_phone, address, id_proof_type, id_proof_number, photo_url)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING id
    """, (customer.name, customer.phone, customer.alt_phone, customer.address,
          customer.id_proof_type, customer.id_proof_number, customer.photo_url))
    customer_id = cur.fetchone()[0]
    conn.commit()
    cur.close()
    conn.close()
    return {"id": customer_id, "status": "created"}

@app.get("/api/customers")
def list_customers():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, name, phone, alt_phone, address, id_proof_type, id_proof_number FROM customers ORDER BY id DESC")
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return [
        {"id": r[0], "name": r[1], "phone": r[2], "alt_phone": r[3],
         "address": r[4], "id_proof_type": r[5], "id_proof_number": r[6]}
        for r in rows
    ]

@app.get("/api/customers/{customer_id}")
def get_customer(customer_id: int):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, name, phone, alt_phone, address, id_proof_type, id_proof_number FROM customers WHERE id = %s", (customer_id,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Customer not found")
    return {"id": row[0], "name": row[1], "phone": row[2], "alt_phone": row[3],
            "address": row[4], "id_proof_type": row[5], "id_proof_number": row[6]}

# ---------- Guarantor ----------

class GuarantorCreate(BaseModel):
    customer_id: int
    name: str
    phone: str
    address: Optional[str] = None
    relation_to_customer: Optional[str] = None
    id_proof_type: Optional[str] = None
    id_proof_number: Optional[str] = None
    photo_url: Optional[str] = None

@app.post("/api/guarantors")
def create_guarantor(guarantor: GuarantorCreate):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id FROM customers WHERE id = %s", (guarantor.customer_id,))
    if not cur.fetchone():
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail="Customer not found")

    cur.execute("""
        INSERT INTO guarantors (customer_id, name, phone, address, relation_to_customer, id_proof_type, id_proof_number, photo_url)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
    """, (guarantor.customer_id, guarantor.name, guarantor.phone, guarantor.address,
          guarantor.relation_to_customer, guarantor.id_proof_type, guarantor.id_proof_number, guarantor.photo_url))
    guarantor_id = cur.fetchone()[0]
    conn.commit()
    cur.close()
    conn.close()
    return {"id": guarantor_id, "status": "created"}

@app.get("/api/customers/{customer_id}/guarantors")
def list_guarantors_for_customer(customer_id: int):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, name, phone, address, relation_to_customer FROM guarantors WHERE customer_id = %s", (customer_id,))
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return [{"id": r[0], "name": r[1], "phone": r[2], "address": r[3], "relation_to_customer": r[4]} for r in rows]


# ---------- Device (called by the EmiLock Android app) ----------
#
# Registration security (the X-Device-Key is public: it ships in the APK).
#  * An unknown serial is created as "pending". The unlock secret is issued only for
#    devices an admin approved (POST /api/admin/devices/{serial}/approve) or
#    pre-created (POST /api/admin/devices).
#  * Each app install (v7+) sends a random install_id; its hash is bound to the device
#    on first contact. The secret is delivered once, only to the bound install, so
#    nobody else who knows the serial can collect it after approval.
#  * Once a device has its secret, every token/location request must be signed:
#    X-Device-Ts (unix seconds, within 5 minutes) and
#    X-Device-Sig = hex(HMAC-SHA256(secret, serial + timestamp + body)).
#    Unsigned or badly signed requests for such devices are rejected (401).
#  * Before that, an existing FCM token can only be replaced by the bound install.

SIGNATURE_MAX_SKEW_SECONDS = 300


async def raw_body(request: Request) -> bytes:
    """The exact request bytes, for signature checks (FastAPI caches the body)."""
    return await request.body()


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def request_signature(secret_hex: str, device_serial: str, timestamp: str, body: bytes) -> str:
    """hex(HMAC-SHA256(secret, serial + timestamp + body)). Must match RequestSigner.kt."""
    message = device_serial.encode() + timestamp.encode() + body
    return hmac.new(bytes.fromhex(secret_hex), message, hashlib.sha256).hexdigest()


def _signature_valid(secret_hex: Optional[str], device_serial: str, request: Request, body: bytes) -> bool:
    timestamp = request.headers.get("X-Device-Ts")
    signature = request.headers.get("X-Device-Sig")
    if not (secret_hex and timestamp and signature):
        return False
    try:
        if abs(time.time() - int(timestamp)) > SIGNATURE_MAX_SKEW_SECONDS:
            return False
    except ValueError:
        return False
    expected = request_signature(secret_hex, device_serial, timestamp, body)
    return hmac.compare_digest(expected, signature.lower())


def _require_signature(secret_hex: str, device_serial: str, request: Request, body: bytes):
    if not _signature_valid(secret_hex, device_serial, request, body):
        raise HTTPException(status_code=401, detail="Invalid or missing device signature")


class DeviceTokenRegister(BaseModel):
    device_serial: str
    # Optional: the app registers by serial even when FCM has no token yet
    # (e.g. Play services not checked in) and re-sends once it gets one.
    fcm_token: Optional[str] = None
    # Random per-install id (v7+); proves "same install" until the secret is delivered.
    install_id: Optional[str] = None


class DeviceLocation(BaseModel):
    device_serial: str
    latitude: float
    longitude: float


@app.post("/api/devices/register-token", dependencies=[Depends(require_device_key)])
def register_device_token(payload: DeviceTokenRegister, request: Request, body: bytes = Depends(raw_body)):
    """Register a device (pending until an admin approves it), store its FCM token,
    and deliver its offline-unlock secret once it's approved. See the rules above."""
    token = payload.fcm_token or None
    install_hash = _sha256_hex(payload.install_id) if payload.install_id else None
    conn = get_conn()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT id, approval_status, fcm_token, install_id_hash, unlock_secret, secret_delivered
            FROM devices WHERE device_serial = %s FOR UPDATE
        """, (payload.device_serial,))
        row = cur.fetchone()

        if row is None:
            # Unknown serial: create it as pending. No secret until an admin approves.
            cur.execute("""
                INSERT INTO devices (device_serial, fcm_token, install_id_hash,
                                     approval_status, secret_delivered, last_seen)
                VALUES (%s, %s, %s, 'pending', FALSE, NOW())
                ON CONFLICT (device_serial) DO NOTHING
                RETURNING id
            """, (payload.device_serial, token, install_hash))
            created = cur.fetchone()
            if created is None:  # another request created it in between
                conn.rollback()
                raise HTTPException(status_code=409, detail="Concurrent registration; retry")
            conn.commit()
            return {"device_id": created[0], "status": "pending", "has_fcm_token": token is not None}

        device_id, approval, stored_token, stored_install, secret, delivered = row

        if delivered:
            # The device holds its secret: everything must be signed with it.
            _require_signature(secret, payload.device_serial, request, body)
            authorized = True
            install_ok = stored_install is not None and (install_hash is None or install_hash == stored_install)
            if stored_install is None and install_hash is not None:
                stored_install = install_hash  # upgraded app proved itself by signing
        else:
            install_ok = (install_hash is not None and stored_install is not None
                          and hmac.compare_digest(install_hash, stored_install))
            token_proof = (token is not None and stored_token is not None
                           and hmac.compare_digest(token, stored_token))
            if stored_install is not None:
                authorized = install_ok
            else:
                # Nothing bound yet (pre-created device, or registered by an older app).
                # If it already has a token, only a caller that knows it qualifies.
                authorized = stored_token is None or token_proof
                if authorized and install_hash is not None:
                    stored_install = install_hash
                    install_ok = True

        new_token = stored_token
        if token is not None and token != stored_token:
            if not authorized:
                conn.rollback()
                raise HTTPException(
                    status_code=403,
                    detail="FCM token can only be replaced by the registered install",
                )
            new_token = token

        # Deliver the secret once: approved, not yet delivered, to the bound install.
        new_secret = None
        if approval == "approved" and not delivered and install_ok:
            secret = secret or secrets.token_hex(32)
            new_secret = secret
            delivered = True

        cur.execute("""
            UPDATE devices
            SET fcm_token = %s, install_id_hash = %s, unlock_secret = %s,
                secret_delivered = %s, last_seen = NOW()
            WHERE id = %s
        """, (new_token, stored_install, secret, delivered, device_id))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    result = {"device_id": device_id, "status": approval, "has_fcm_token": new_token is not None}
    if new_secret:
        result["unlock_secret"] = new_secret
    return result


@app.post("/api/devices/location", dependencies=[Depends(require_device_key)])
def report_device_location(payload: DeviceLocation, request: Request, body: bytes = Depends(raw_body)):
    """Store a location fix for a registered device. Devices that have their secret
    must sign the request."""
    if not (-90 <= payload.latitude <= 90 and -180 <= payload.longitude <= 180):
        raise HTTPException(status_code=422, detail="Invalid coordinates")
    conn = get_conn()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT id, unlock_secret, secret_delivered, install_id_hash
            FROM devices WHERE device_serial = %s
        """, (payload.device_serial,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not registered")
        device_id, secret, delivered, _ = row
        if delivered:
            _require_signature(secret, payload.device_serial, request, body)
        cur.execute(
            "INSERT INTO device_locations (device_id, latitude, longitude) VALUES (%s, %s, %s)",
            (device_id, payload.latitude, payload.longitude),
        )
        cur.execute("UPDATE devices SET last_seen = NOW() WHERE id = %s", (device_id,))
        conn.commit()
    finally:
        cur.close()
        conn.close()
    return {"device_id": device_id, "status": "recorded"}


# ---------- Admin (lock / unlock / device list) ----------

class AdminDeviceCreate(BaseModel):
    device_serial: str
    customer_id: Optional[int] = None


class AdminDeviceApprove(BaseModel):
    customer_id: Optional[int] = None


def _check_customer(cur, customer_id: Optional[int]):
    if customer_id is None:
        return
    cur.execute("SELECT 1 FROM customers WHERE id = %s", (customer_id,))
    if not cur.fetchone():
        raise HTTPException(status_code=404, detail="Customer not found")


def _nudge_registration(token: Optional[str]) -> bool:
    """Ask the app to re-register now (to collect its secret), instead of waiting for
    its retry backoff. Best effort."""
    if not token or not _firebase_ready():
        return False
    try:
        messaging.send(messaging.Message(
            token=token, data={"action": "register"},
            android=messaging.AndroidConfig(priority="high"),
        ))
        return True
    except Exception:
        return False


@app.post("/api/admin/devices", status_code=201, dependencies=[Depends(require_admin_key)])
def create_device(payload: AdminDeviceCreate):
    """Pre-create an approved device. Its first registration binds the app install
    and receives the unlock secret."""
    conn = get_conn()
    cur = conn.cursor()
    try:
        _check_customer(cur, payload.customer_id)
        cur.execute("""
            INSERT INTO devices (device_serial, customer_id, approval_status, secret_delivered)
            VALUES (%s, %s, 'approved', FALSE)
            ON CONFLICT (device_serial) DO NOTHING
            RETURNING id
        """, (payload.device_serial, payload.customer_id))
        row = cur.fetchone()
        if row is None:
            cur.execute("SELECT approval_status FROM devices WHERE device_serial = %s",
                        (payload.device_serial,))
            existing = cur.fetchone()[0]
            conn.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Device already exists ({existing}); use /approve for pending devices",
            )
        conn.commit()
    finally:
        cur.close()
        conn.close()
    return {"device_id": row[0], "device_serial": payload.device_serial, "status": "approved"}


@app.post("/api/admin/devices/{device_serial}/approve", dependencies=[Depends(require_admin_key)])
def approve_device(device_serial: str, payload: Optional[AdminDeviceApprove] = Body(default=None)):
    """Approve a pending device (optionally assigning its customer). The secret is
    created now and delivered at the device's next registration from its bound install."""
    customer_id = payload.customer_id if payload else None
    conn = get_conn()
    cur = conn.cursor()
    try:
        _check_customer(cur, customer_id)
        cur.execute("""
            UPDATE devices
            SET approval_status = 'approved',
                customer_id = COALESCE(%s, customer_id),
                unlock_secret = COALESCE(unlock_secret, %s)
            WHERE device_serial = %s
            RETURNING id, fcm_token
        """, (customer_id, secrets.token_hex(32), device_serial))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        conn.commit()
    finally:
        cur.close()
        conn.close()
    return {"device_id": row[0], "device_serial": device_serial, "status": "approved",
            "registration_nudged": _nudge_registration(row[1])}


@app.post("/api/admin/devices/{device_serial}/reset-secret", dependencies=[Depends(require_admin_key)])
def reset_device_secret(device_serial: str):
    """Recovery for a phone that lost its secret (app data wiped, reinstalled): it can't
    sign any more, so every registration gets 401. This issues a new secret and unbinds
    the install. The device stays approved and keeps its FCM token, so only a caller
    that knows that token (the real phone) can re-bind and collect the new secret.
    Old offline unlock codes stop working."""
    conn = get_conn()
    cur = conn.cursor()
    try:
        cur.execute("""
            UPDATE devices
            SET unlock_secret = %s, secret_delivered = FALSE, install_id_hash = NULL
            WHERE device_serial = %s
            RETURNING id, fcm_token
        """, (secrets.token_hex(32), device_serial))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        conn.commit()
    finally:
        cur.close()
        conn.close()
    return {"device_id": row[0], "device_serial": device_serial, "status": "secret_reset",
            "has_fcm_token": row[1] is not None,
            "registration_nudged": _nudge_registration(row[1])}


def _firebase_ready() -> bool:
    try:
        firebase_admin.get_app()
        return True
    except ValueError:
        return False


def send_lock_command(device_serial: str, action: str):
    """Send a high-priority FCM data message {action: lock|unlock} to the device,
    log it in lock_commands as sent/failed, and update devices.lock_status on success.

    "sent" means FCM accepted the message, not that the phone has applied it yet.
    """
    conn = get_conn()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, fcm_token, approval_status FROM devices WHERE device_serial = %s",
                    (device_serial,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        device_id, token, approval = row
        if approval != "approved":
            raise HTTPException(status_code=409, detail="Device is pending approval")

        error, http_status, message_id = None, None, None
        if not token:
            error, http_status = "Device has no FCM token registered", 409
        elif not _firebase_ready():
            error, http_status = "FCM is not configured on the server", 503
        else:
            try:
                message_id = messaging.send(messaging.Message(
                    token=token,
                    data={"action": action},
                    android=messaging.AndroidConfig(priority="high"),
                ))
            except Exception as e:  # invalid/expired token, network, auth...
                error, http_status = f"{type(e).__name__}: {e}"[:500], 502

        status = "failed" if error else "sent"
        cur.execute("""
            INSERT INTO lock_commands (device_id, command, status, error)
            VALUES (%s, %s, %s, %s)
            RETURNING id, sent_at
        """, (device_id, action, status, error))
        command_id, sent_at = cur.fetchone()
        if not error:
            cur.execute(
                "UPDATE devices SET lock_status = %s WHERE id = %s",
                ("locked" if action == "lock" else "unlocked", device_id),
            )
        conn.commit()
    finally:
        cur.close()
        conn.close()

    result = {
        "command_id": command_id,
        "device_serial": device_serial,
        "action": action,
        "status": status,
        "sent_at": sent_at,
    }
    if error:
        raise HTTPException(status_code=http_status, detail={**result, "error": error,
                                                             "sent_at": sent_at.isoformat()})
    return {**result, "fcm_message_id": message_id}


@app.post("/api/admin/devices/{device_serial}/lock", dependencies=[Depends(require_admin_key)])
def lock_device(device_serial: str):
    return send_lock_command(device_serial, "lock")


@app.post("/api/admin/devices/{device_serial}/unlock", dependencies=[Depends(require_admin_key)])
def unlock_device(device_serial: str):
    return send_lock_command(device_serial, "unlock")


@app.get("/api/admin/devices", dependencies=[Depends(require_admin_key)])
def list_devices():
    """All devices with their lock state and most recent location (if any)."""
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        SELECT d.id, d.device_serial, d.customer_id, c.name, d.lock_status,
               d.fcm_token IS NOT NULL, d.provisioned_at, d.last_seen,
               l.latitude, l.longitude, l.recorded_at,
               d.approval_status, COALESCE(d.secret_delivered, FALSE), d.install_id_hash IS NOT NULL
        FROM devices d
        LEFT JOIN customers c ON c.id = d.customer_id
        LEFT JOIN LATERAL (
            SELECT latitude, longitude, recorded_at
            FROM device_locations
            WHERE device_id = d.id
            ORDER BY recorded_at DESC, id DESC
            LIMIT 1
        ) l ON TRUE
        ORDER BY d.id
    """)
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return [
        {
            "id": r[0],
            "device_serial": r[1],
            "customer_id": r[2],
            "customer_name": r[3],
            "lock_status": r[4],
            "has_fcm_token": r[5],
            "provisioned_at": r[6],
            "last_seen": r[7],
            "last_location": (
                {"latitude": r[8], "longitude": r[9], "recorded_at": r[10]}
                if r[8] is not None else None
            ),
            "approval_status": r[11],
            "unlock_secret_delivered": r[12],
            "install_bound": r[13],
        }
        for r in rows
    ]


# ---------- Offline unlock codes ----------

# Codes change every 10 minutes. The phone accepts the previous, current and next
# step (clock drift, time to read the code out), so a code works for 10-20 minutes.
# Must match UnlockCode.kt in the app.
UNLOCK_CODE_STEP_SECONDS = 600


def generate_unlock_code(secret_hex: str, device_serial: str, counter: int) -> str:
    """6-digit HOTP-style code: HMAC-SHA256(secret, "<serial>:<counter>") with RFC 4226
    dynamic truncation. counter = unix_time // UNLOCK_CODE_STEP_SECONDS."""
    digest = hmac.new(
        bytes.fromhex(secret_hex), f"{device_serial}:{counter}".encode(), hashlib.sha256
    ).digest()
    offset = digest[-1] & 0x0F
    binary = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{binary % 1_000_000:06d}"


@app.get("/api/admin/devices/{device_serial}/unlock-code", dependencies=[Depends(require_admin_key)])
def get_unlock_code(device_serial: str):
    """Code the customer can type on the lock screen (long-press the title) to unlock
    without internet. Does not change devices.lock_status: the server can't know
    whether or when the code is used."""
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT unlock_secret, secret_delivered FROM devices WHERE device_serial = %s",
                (device_serial,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    if not row[0] or not row[1]:
        raise HTTPException(
            status_code=409,
            detail="Unlock secret not on the device yet (approve it; it's delivered at the next registration)",
        )

    counter = int(time.time()) // UNLOCK_CODE_STEP_SECONDS
    valid_until = datetime.fromtimestamp((counter + 2) * UNLOCK_CODE_STEP_SECONDS, tz=timezone.utc)
    return {
        "device_serial": device_serial,
        "code": generate_unlock_code(row[0], device_serial, counter),
        "valid_until": valid_until.isoformat(),
    }
