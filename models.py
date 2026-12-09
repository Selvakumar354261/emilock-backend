"""SQLAlchemy table definitions, used only to create missing tables on startup.

The API itself still queries with psycopg2. These models mirror the existing
production schema exactly, so keep them in sync if a table changes.
Note: create_all only creates tables that don't exist; it never alters
existing tables (adding a column here will not add it to the database).
"""
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class Customer(Base):
    __tablename__ = "customers"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    phone = Column(String(15), nullable=False)
    alt_phone = Column(String(15))
    address = Column(Text)
    id_proof_type = Column(String(30))
    id_proof_number = Column(String(30))
    photo_url = Column(Text)
    created_at = Column(DateTime, server_default=func.now())


class Guarantor(Base):
    __tablename__ = "guarantors"

    id = Column(Integer, primary_key=True)
    customer_id = Column(Integer, ForeignKey("customers.id", ondelete="CASCADE"))
    name = Column(String(120), nullable=False)
    phone = Column(String(15), nullable=False)
    address = Column(Text)
    relation_to_customer = Column(String(50))
    id_proof_type = Column(String(30))
    id_proof_number = Column(String(30))
    photo_url = Column(Text)
    created_at = Column(DateTime, server_default=func.now())


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True)
    device_serial = Column(String(64), nullable=False, unique=True)
    customer_id = Column(Integer, ForeignKey("customers.id", ondelete="SET NULL"))
    fcm_token = Column(Text)
    lock_status = Column(String(10), server_default="unlocked")
    provisioned_at = Column(DateTime, server_default=func.now())
    last_seen = Column(DateTime)
    unlock_secret = Column(Text)  # hex; offline unlock codes (see generate_unlock_code)
    approval_status = Column(String(10))  # "pending" | "approved"
    install_id_hash = Column(Text)  # sha256 of the app install's install_id
    secret_delivered = Column(Boolean)


class LockCommand(Base):
    __tablename__ = "lock_commands"

    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id"))
    command = Column(String(10), nullable=False)
    sent_at = Column(DateTime, server_default=func.now())
    acknowledged = Column(Boolean, server_default="false")
    status = Column(String(10))  # "sent" or "failed" (FCM accepted / rejected)
    error = Column(Text)


class DeviceLocation(Base):
    __tablename__ = "device_locations"

    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id"))
    latitude = Column(Float, nullable=False)
    longitude = Column(Float, nullable=False)
    recorded_at = Column(DateTime, server_default=func.now())
