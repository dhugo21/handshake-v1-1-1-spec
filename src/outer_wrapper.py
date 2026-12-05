import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional


def verify_hmac_attestation(
    payload_bytes: bytes,
    signature_hex: str,
    secret_key: bytes,
) -> bool:
    """Verifies transport/envelope HMAC-SHA256 attestation in constant time."""
    if not isinstance(signature_hex, str) or not signature_hex:
        return False
    expected = hmac.new(secret_key, payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_hex.lower())


def wrap_handshake_response(
    *,
    handshake_response: Dict[str, Any],
    attestation_valid: bool,
    sender_id: str,
    transport_channel: str = "tls-channel",
    validator_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Wraps a v1.1.1 handshake response with transport-level attestation metadata."""
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    if not attestation_valid:
        base_resp = handshake_response.copy() if isinstance(handshake_response, dict) else {}
        base_resp["decision"] = "FAIL_CLOSED"
        base_resp["reason_code"] = "ATTESTATION_VERIFICATION_FAILED"
        if isinstance(base_resp.get("idempotency"), dict):
            base_resp["idempotency"] = {
                **base_resp["idempotency"],
                "is_replay": False,
            }
        return {
            "envelope_version": "1.1.1",
            "attested": False,
            "sender_id": sender_id or "unknown_sender",
            "transport_channel": transport_channel,
            "wrapped_at_utc": now_iso,
            "payload": base_resp,
        }

    return {
        "envelope_version": "1.1.1",
        "attested": True,
        "sender_id": sender_id,
        "transport_channel": transport_channel,
        "wrapped_at_utc": now_iso,
        "payload": handshake_response,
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
    raw = json.dumps(sample_payload, sort_keys=True).encode("utf-8")
    sig = hmac.new(secret, raw, hashlib.sha256).hexdigest()

    ok = verify_hmac_attestation(raw, sig, secret)
    envelope = wrap_handshake_response(
        handshake_response=sample_payload,
        attestation_valid=ok,
        sender_id="handshake-sidecar-01",
    )
    print(json.dumps(envelope, indent=2))
  
