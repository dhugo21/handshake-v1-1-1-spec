import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional

_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_HEX_NONCE_RE = re.compile(r"^[a-f0-9]{32,64}$")


def canonical_json_bytes(payload: Dict[str, Any]) -> bytes:
    """Serializes a dictionary deterministically for HMAC signing/verification."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def envelope_signing_bytes(
    *,
    sender_id: str,
    attestation_expires_at_utc: str,
    payload: Dict[str, Any],
    envelope_version: str = "1.1.1",
    transport_channel: str = "tls-channel",
) -> bytes:
    """Builds canonical bytes covering both outer envelope metadata and payload."""
    return canonical_json_bytes(
        {
            "envelope_version": envelope_version,
            "sender_id": sender_id,
            "transport_channel": transport_channel,
            "attestation_expires_at_utc": attestation_expires_at_utc,
            "payload": payload,
        }
    )


def _is_valid_bound_digest(bd: Any) -> bool:
    if not isinstance(bd, dict):
        return False
    expected_keys = {"leaf_hash", "nonce", "mandate", "epoch"}
    if set(bd.keys()) != expected_keys:
        return False
    leaf_hash = bd.get("leaf_hash")
    nonce = bd.get("nonce")
    mandate = bd.get("mandate")
    epoch = bd.get("epoch")
    return (
        isinstance(leaf_hash, str)
        and bool(_HEX64_RE.match(leaf_hash))
        and isinstance(nonce, str)
        and bool(_HEX_NONCE_RE.match(nonce))
        and isinstance(mandate, str)
        and bool(_HEX64_RE.match(mandate))
        and isinstance(epoch, int)
        and not isinstance(epoch, bool)
        and 1 <= epoch <= 9007199254740991
    )


def _parse_utc_iso(ts: str) -> Optional[datetime]:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        normalized = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def verify_hmac_attestation(
    payload_bytes: bytes,
    signature_hex: str,
    secret_key: bytes,
    attestation_expires_at_utc: Optional[str] = None,
    now_utc: Optional[datetime] = None,
) -> bool:
    """Verifies transport/envelope HMAC-SHA256 attestation and optional expiry."""
    if not isinstance(signature_hex, str) or not signature_hex:
        return False

    if attestation_expires_at_utc is not None:
        exp_dt = _parse_utc_iso(attestation_expires_at_utc)
        current_dt = now_utc or datetime.now(timezone.utc)
        if current_dt.tzinfo is None:
            current_dt = current_dt.replace(tzinfo=timezone.utc)
        if exp_dt is None or current_dt >= exp_dt:
            return False

    expected = hmac.new(secret_key, payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_hex.lower())


def wrap_handshake_response(
    *,
    handshake_response: Dict[str, Any],
    attestation_valid: bool,
    sender_id: str,
    signature_hex: Optional[str] = None,
    attestation_expires_at_utc: Optional[str] = None,
    ttl_seconds: int = 300,
    transport_channel: str = "tls-channel",
    validator_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    secret_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Wraps a v1.1.1 handshake response with transport-level attestation metadata."""
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat().replace("+00:00", "Z")
    expiry_iso = attestation_expires_at_utc or (
        now_dt + timedelta(seconds=ttl_seconds)
    ).isoformat().replace("+00:00", "Z")
    clean_sender = sender_id or "unknown_sender"

    payload = handshake_response.copy() if isinstance(handshake_response, dict) else {}

    if validator_fn is not None:
        payload = validator_fn(payload)

    if not attestation_valid:
        payload["schema_version"] = payload.get("schema_version", "1.1.1")
        payload["decision"] = "FAIL_CLOSED"
        payload["reason_code"] = "ATTESTATION_VERIFICATION_FAILED"
        payload["timestamp_utc"] = payload.get("timestamp_utc", now_iso)
        if not _is_valid_bound_digest(payload.get("bound_digest")):
            payload["bound_digest"] = {
                "leaf_hash": "0" * 64,
                "nonce": "0" * 32,
                "mandate": "0" * 64,
                "epoch": 1,
            }
        idem = payload.get("idempotency")
        idem_key = idem.get("idempotency_key") if isinstance(idem, dict) else None
        if not isinstance(idem_key, str) or not (16 <= len(idem_key) <= 128):
            idem_key = "unverified_request_0000"
        payload["idempotency"] = {
            "idempotency_key": idem_key,
            "is_replay": False,
        }

    computed_sig = signature_hex
    if secret_key is not None and computed_sig is None:
        signing_bytes = envelope_signing_bytes(
            sender_id=clean_sender,
            attestation_expires_at_utc=expiry_iso,
            payload=payload,
            transport_channel=transport_channel,
        )
        computed_sig = hmac.new(secret_key, signing_bytes, hashlib.sha256).hexdigest()

    return {
        "envelope_version": "1.1.1",
        "attested": bool(attestation_valid),
        "sender_id": clean_sender,
        "transport_channel": transport_channel,
        "wrapped_at_utc": now_iso,
        "attestation_expires_at_utc": expiry_iso,
        "signature": computed_sig,
        "payload": payload,
    }


if __name__ == "__main__":
    secret = b"demo_transport_secret_key_2026"
    sample_payload = {
        "schema_version": "1.1.1",
        "decision": "ALLOW",
        "reason_code": None,
        "bound_digest": {
            "leaf_hash": "a" * 64,
            "nonce": "b" * 32,
            "mandate": "c" * 64,
            "epoch": 42,
        },
        "idempotency": {
            "idempotency_key": "req_2026_12_05_handshake_001",
            "is_replay": False,
        },
        "timestamp_utc": "2026-12-05T13:16:00Z",
    }

    sender = "handshake-sidecar-01"
    exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    signing_bytes = envelope_signing_bytes(
        sender_id=sender,
        attestation_expires_at_utc=exp,
        payload=sample_payload,
    )
    sig = hmac.new(secret, signing_bytes, hashlib.sha256).hexdigest()

    ok = verify_hmac_attestation(signing_bytes, sig, secret, attestation_expires_at_utc=exp)
    envelope = wrap_handshake_response(
        handshake_response=sample_payload,
        attestation_valid=ok,
        sender_id=sender,
        signature_hex=sig,
        attestation_expires_at_utc=exp,
    )
    print(json.dumps(envelope, indent=2))
