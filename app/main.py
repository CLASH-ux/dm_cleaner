import os, hashlib, secrets, json, base64
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import FastAPI, HTTPException, Header, Depends
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, DateTime, Integer, Boolean, ForeignKey, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_TOKEN = os.environ["ADMIN_TOKEN"]
PRIVATE_KEY_B64 = os.environ.get("ED25519_PRIVATE_KEY_B64", "")

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)

class Base(DeclarativeBase): pass

class License(Base):
    __tablename__ = "licenses"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    label: Mapped[str] = mapped_column(String(120), default="")
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    max_devices: Mapped[int] = mapped_column(Integer, default=1)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    license_id: Mapped[int] = mapped_column(ForeignKey("licenses.id"), index=True)
    device_id: Mapped[str] = mapped_column(String(128))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

Base.metadata.create_all(engine)
app = FastAPI(title="License Server API", version="0.1.0")

def db():
    s = SessionLocal()
    try: yield s
    finally: s.close()

def admin_auth(x_admin_token: str = Header(default="")):
    if not secrets.compare_digest(x_admin_token, ADMIN_TOKEN):
        raise HTTPException(401, "Invalid admin token")

def hash_key(key: str) -> str:
    return hashlib.sha256(key.strip().upper().encode()).hexdigest()

def signed_token(payload: dict) -> dict:
    if not PRIVATE_KEY_B64:
        raise HTTPException(503, "Signing key is not configured")
    raw = base64.b64decode(PRIVATE_KEY_B64)
    private_key = Ed25519PrivateKey.from_private_bytes(raw)
    message = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    signature = private_key.sign(message)
    return {"license": payload, "signature": base64.b64encode(signature).decode()}

class ActivateRequest(BaseModel):
    license_key: str = Field(min_length=8, max_length=128)
    device_id: str = Field(min_length=8, max_length=128)

class CreateRequest(BaseModel):
    label: str = ""
    days: Optional[int] = Field(default=30, ge=1, le=36500)
    max_devices: int = Field(default=1, ge=1, le=20)

@app.get("/health")
def health():
    return {"status": "ok", "service": "license-server"}

@app.post("/v1/activate")
def activate(req: ActivateRequest, s: Session = Depends(db)):
    lic = s.scalar(select(License).where(License.key_hash == hash_key(req.license_key)))
    now = datetime.now(timezone.utc)
    if not lic or lic.revoked or (lic.expires_at and lic.expires_at <= now):
        raise HTTPException(403, "License is invalid, expired, or revoked")
    device = s.scalar(select(Device).where(Device.license_id == lic.id, Device.device_id == req.device_id))
    if not device:
        count = len(s.scalars(select(Device).where(Device.license_id == lic.id)).all())
        if count >= lic.max_devices:
            raise HTTPException(403, "Device limit reached")
        device = Device(license_id=lic.id, device_id=req.device_id)
        s.add(device)
    device.last_seen = now
    s.commit()
    payload = {"license_id": lic.id, "device_id": req.device_id,
               "expires_at": lic.expires_at.isoformat() if lic.expires_at else None,
               "issued_at": now.isoformat(), "status": "active"}
    return signed_token(payload)

@app.post("/v1/validate")
def validate(req: ActivateRequest, s: Session = Depends(db)):
    return activate(req, s)

@app.post("/admin/licenses", dependencies=[Depends(admin_auth)])
def create_license(req: CreateRequest, s: Session = Depends(db)):
    key = "-".join(secrets.token_hex(2).upper() for _ in range(4))
    expiry = datetime.now(timezone.utc) + timedelta(days=req.days) if req.days else None
    lic = License(key_hash=hash_key(key), label=req.label, expires_at=expiry, max_devices=req.max_devices)
    s.add(lic); s.commit()
    return {"license_key": key, "label": req.label, "expires_at": expiry.isoformat() if expiry else None,
            "max_devices": req.max_devices}

@app.post("/admin/licenses/{license_id}/revoke", dependencies=[Depends(admin_auth)])
def revoke_license(license_id: int, s: Session = Depends(db)):
    lic = s.get(License, license_id)
    if not lic: raise HTTPException(404, "License not found")
    lic.revoked = True; s.commit()
    return {"status": "revoked", "license_id": license_id}

@app.get("/admin/licenses", dependencies=[Depends(admin_auth)])
def list_licenses(s: Session = Depends(db)):
    rows = s.scalars(select(License).order_by(License.created_at.desc())).all()
    return [{"id": x.id, "label": x.label, "expires_at": x.expires_at.isoformat() if x.expires_at else None,
             "max_devices": x.max_devices, "revoked": x.revoked} for x in rows]
