import hashlib
import hmac
import os
from typing import Any, Dict, Optional

from fastapi import FastAPI
from pydantic import BaseModel

from src.outer_wrapper import (
    envelope_signing_bytes,
    verify_hmac_attestation,
    wrap_handshake_response,
)

app = FastAPI(title="Handshake v1.1.1 Spec Endpoint", version="1.1.1")

SECRET_KEY = os.getenv(
    "HANDSHAKE_SECRET_KEY", "demo_transport_secret_key_2026"
).encode("utf-8")


class EnvelopeVerifyRequest(BaseModel):
    envelope_version: str = "1.1.1"
    sender_id: str
    transport_channel: str = "tls-channel"
    attestation_expires_at_utc: str
    signature: str
    payload: Dict[str, Any]


class WrapRequest(BaseModel):
    handshake_response: Dict[str, Any]
    sender_id: str = "handshake-sidecar-01"
    transport_channel: str = "tls-channel"
    ttl_seconds: int = 300
    attestation_valid: Optional[bool] = None
    signature_hex: Optional[str] = None
    attestation_expires_at_utc: Optional[str] = None


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "spec_version": "1.1.1"}


@app.post("/handshake/verify")
def verify_envelope(req: EnvelopeVerifyRequest) -> Dict[str, Any]:
    signing_bytes = envelope_signing_bytes(
        envelope_version=req.envelope_version,
        sender_id=req.sender_id,
        transport_channel=req.transport_channel,
        attestation_expires_at_utc=req.attestation_expires_at_utc,
        payload=req.payload,
    )
    ok = verify_hmac_attestation(
        signing_bytes,
        req.signature,
        SECRET_KEY,
        attestation_expires_at_utc=req.attestation_expires_at_utc,
    )
    return wrap_handshake_response(
        handshake_response=req.payload,
        attestation_valid=ok,
        sender_id=req.sender_id,
        signature_hex=req.signature,
        attestation_expires_at_utc=req.attestation_expires_at_utc,
        transport_channel=req.transport_channel,
    )


@app.post("/handshake/wrap")
def wrap_payload(req: WrapRequest) -> Dict[str, Any]:
    valid = True if req.attestation_valid is None else req.attestation_valid
    return wrap_handshake_response(
        handshake_response=req.handshake_response,
        attestation_valid=valid,
        sender_id=req.sender_id,
        signature_hex=req.signature_hex,
        attestation_expires_at_utc=req.attestation_expires_at_utc,
        ttl_seconds=req.ttl_seconds,
        transport_channel=req.transport_channel,
        secret_key=SECRET_KEY if req.signature_hex is None else None,
    )
