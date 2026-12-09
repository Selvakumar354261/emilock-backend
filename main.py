from fastapi import FastAPI, HTTPException, Depends, Header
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

class DeviceTokenRegister(BaseModel):
    device_serial: str
    # Optional: the app registers by serial even when FCM has no token yet
    # (e.g. Play services not checked in) and re-sends once it gets one.
    fcm_token: Optional[str] = None


class DeviceLocation(BaseModel):
    device_serial: str
    latitude: float
    longitude: float


@app.post("/api/devices/register-token", dependencies=[Depends(require_device_key)])
def register_device_token(payload: DeviceTokenRegister):
    """Create the device on first contact, and store its FCM token if one is sent.

    A call without a token (or with an empty one) never erases a stored token.

    The device's offline-unlock secret is created on first registration and returned
    ONLY in the response that creates it. The device key is public (it ships in the
    APK), so returning it on every call would let anyone who knows a serial fetch the
    secret and generate their own unlock codes.
    """
    token = payload.fcm_token or None
    new_secret = secrets.token_hex(32)
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO devices (device_serial, fcm_token, last_seen, unlock_secret)
        VALUES (%s, %s, NOW(), %s)
        ON CONFLICT (device_serial)
        DO UPDATE SET fcm_token = COALESCE(EXCLUDED.fcm_token, devices.fcm_token),
                      last_seen = NOW(),
                      unlock_secret = COALESCE(devices.unlock_secret, EXCLUDED.unlock_secret)
        RETURNING id, fcm_token IS NOT NULL, unlock_secret = %s
    """, (payload.device_serial, token, new_secret, new_secret))
    device_id, has_token, secret_created = cur.fetchone()
    conn.commit()
    cur.close()
    conn.close()
    result = {"device_id": device_id, "status": "registered", "has_fcm_token": has_token}
    if secret_created:
        result["unlock_secret"] = new_secret
    return result


@app.post("/api/devices/location", dependencies=[Depends(require_device_key)])
def report_device_location(payload: DeviceLocation):
    """Store a location fix. Creates the device if it hasn't registered a token yet."""
    if not (-90 <= payload.latitude <= 90 and -180 <= payload.longitude <= 180):
        raise HTTPException(status_code=422, detail="Invalid coordinates")
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO devices (device_serial, last_seen)
        VALUES (%s, NOW())
        ON CONFLICT (device_serial) DO UPDATE SET last_seen = NOW()
        RETURNING id
    """, (payload.device_serial,))
    device_id = cur.fetchone()[0]
    cur.execute(
        "INSERT INTO device_locations (device_id, latitude, longitude) VALUES (%s, %s, %s)",
        (device_id, payload.latitude, payload.longitude),
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"device_id": device_id, "status": "recorded"}


# ---------- Admin (lock / unlock / device list) ----------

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
        cur.execute("SELECT id, fcm_token FROM devices WHERE device_serial = %s", (device_serial,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        device_id, token = row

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
               l.latitude, l.longitude, l.recorded_at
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
    cur.execute("SELECT unlock_secret FROM devices WHERE device_serial = %s", (device_serial,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    if not row[0]:
        raise HTTPException(status_code=409, detail="Device has no unlock secret yet (not registered with v6+)")

    counter = int(time.time()) // UNLOCK_CODE_STEP_SECONDS
    valid_until = datetime.fromtimestamp((counter + 2) * UNLOCK_CODE_STEP_SECONDS, tz=timezone.utc)
    return {
        "device_serial": device_serial,
        "code": generate_unlock_code(row[0], device_serial, counter),
        "valid_until": valid_until.isoformat(),
    }
