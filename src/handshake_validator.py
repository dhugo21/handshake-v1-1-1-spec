import hashlib
import json
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict

HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
NONCE_RE = re.compile(r"^[a-f0-9]{32,64}$")


class Decision(str, Enum):
    ALLOW = "ALLOW"
    IDEMPOTENT_REPLAY = "IDEMPOTENT_REPLAY"
    FAIL_CLOSED = "FAIL_CLOSED"


def compute_bound_digest(leaf_hash: str, nonce: str, mandate: str, epoch: int) -> str:
    """Deterministically binds leaf_hash, nonce, mandate, and epoch into one digest."""
    canonical = f"{leaf_hash}|{nonce}|{mandate}|{epoch}".encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _fail_closed(
    *,
    reason_code: str,
    leaf_hash: Any = "",
    nonce: Any = "",
    mandate: Any = "",
    epoch: Any = 0,
    idempotency_key: Any = "",
    now_iso: str,
) -> Dict[str, Any]:
    return {
        "schema_version": "1.1.1",
        "decision": Decision.FAIL_CLOSED.value,
        "reason_code": reason_code if reason_code else "UNSPECIFIED_FAIL_CLOSED",
        "bound_digest": {
            "leaf_hash": leaf_hash if isinstance(leaf_hash, str) else "",
            "nonce": nonce if isinstance(nonce, str) else "",
            "mandate": mandate if isinstance(mandate, str) else "",
            "epoch": epoch if isinstance(epoch, int) and not isinstance(epoch, bool) else 0,
        },
        "idempotency": {
            "idempotency_key": idempotency_key if isinstance(idempotency_key, str) else "",
            "is_replay": False,
        },
        "timestamp_utc": now_iso,
    }


def build_handshake_response(
    *,
    leaf_hash: str,
    nonce: str,
    mandate: str,
    epoch: int,
    idempotency_key: str,
    seen_keys: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    # 1. Fail-closed on strict field type & format checks
    if (
        not isinstance(leaf_hash, str) or not HEX64_RE.match(leaf_hash)
        or not isinstance(nonce, str) or not NONCE_RE.match(nonce)
        or not isinstance(mandate, str) or not HEX64_RE.match(mandate)
        or not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1
        or not isinstance(idempotency_key, str) or not (16 <= len(idempotency_key) <= 128)
    ):
        return _fail_closed(
            reason_code="INVALID_FIELD_TYPE_OR_FORMAT",
            leaf_hash=leaf_hash,
            nonce=nonce,
            mandate=mandate,
            epoch=epoch,
            idempotency_key=idempotency_key,
            now_iso=now_iso,
        )

    expected_digest = compute_bound_digest(leaf_hash, nonce, mandate, epoch)

    # 2. Clean idempotent replay without poisoning state
    if idempotency_key in seen_keys:
        prior = seen_keys[idempotency_key]
        if prior["bound_digest_hash"] != expected_digest:
            return _fail_closed(
                reason_code="IDEMPOTENCY_KEY_DIGEST_MISMATCH",
                leaf_hash=leaf_hash,
                nonce=nonce,
                mandate=mandate,
                epoch=epoch,
                idempotency_key=idempotency_key,
                now_iso=now_iso,
            )

        return {
            "schema_version": "1.1.1",
            "decision": Decision.IDEMPOTENT_REPLAY.value,
            "reason_code": "CACHED_HANDSHAKE_REPLAY",
            "bound_digest": prior["bound_digest"],
            "idempotency": {
                "idempotency_key": idempotency_key,
                "is_replay": True,
            },
            "timestamp_utc": now_iso,
        }

    # 3. Valid new handshake -> ALLOW & record state
    bound_obj = {
        "leaf_hash": leaf_hash,
        "nonce": nonce,
        "mandate": mandate,
        "epoch": epoch,
    }
    seen_keys[idempotency_key] = {
        "bound_digest": bound_obj,
        "bound_digest_hash": expected_digest,
    }

    return {
        "schema_version": "1.1.1",
        "decision": Decision.ALLOW.value,
        "reason_code": None,
        "bound_digest": bound_obj,
        "idempotency": {
            "idempotency_key": idempotency_key,
            "is_replay": False,
        },
        "timestamp_utc": now_iso,
    }


if __name__ == "__main__":
    store: Dict[str, Dict[str, Any]] = {}
    sample_leaf = "a" * 64
    sample_nonce = "b" * 32
    sample_mandate = "c" * 64
    key = "req_2026_12_04_handshake_001"

    print("TEST 1 (ALLOW):", json.dumps(build_handshake_response(
        leaf_hash=sample_leaf, nonce=sample_nonce, mandate=sample_mandate,
        epoch=42, idempotency_key=key, seen_keys=store,
    ), indent=2))

    print("TEST 2 (REPLAY):", json.dumps(build_handshake_response(
        leaf_hash=sample_leaf, nonce=sample_nonce, mandate=sample_mandate,
        epoch=42, idempotency_key=key, seen_keys=store,
    ), indent=2))

    print("TEST 3 (FAIL_CLOSED):", json.dumps(build_handshake_response(
        leaf_hash=sample_leaf, nonce=sample_nonce, mandate=sample_mandate,
        epoch=43, idempotency_key=key, seen_keys=store,
    ), indent=2))
  
