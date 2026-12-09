from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from contextlib import asynccontextmanager
import psycopg2
import os
import json
import secrets
from dotenv import load_dotenv
import firebase_admin
from firebase_admin import credentials
from sqlalchemy import create_engine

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


def require_device_key(x_device_key: Optional[str] = Header(default=None)):
    """Reject device requests whose X-Device-Key header doesn't match DEVICE_API_KEY.

    Fails closed: if DEVICE_API_KEY isn't configured, every request is rejected.
    """
    if not DEVICE_API_KEY or not x_device_key or not secrets.compare_digest(
        x_device_key.encode(), DEVICE_API_KEY.encode()
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing device key")

engine = create_engine(DATABASE_URL, pool_pre_ping=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create any missing tables. Existing tables are left untouched.
    Base.metadata.create_all(bind=engine)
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
    fcm_token: str


class DeviceLocation(BaseModel):
    device_serial: str
    latitude: float
    longitude: float


@app.post("/api/devices/register-token", dependencies=[Depends(require_device_key)])
def register_device_token(payload: DeviceTokenRegister):
    """Create the device on first contact, or update its FCM token."""
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO devices (device_serial, fcm_token, last_seen)
        VALUES (%s, %s, NOW())
        ON CONFLICT (device_serial)
        DO UPDATE SET fcm_token = EXCLUDED.fcm_token, last_seen = NOW()
        RETURNING id
    """, (payload.device_serial, payload.fcm_token))
    device_id = cur.fetchone()[0]
    conn.commit()
    cur.close()
    conn.close()
    return {"device_id": device_id, "status": "registered"}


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
