"""StatusList2021 credential helpers.

The module covers the verifier side of a status list check: compact credential
parsing, compressed list decoding, bit reads, purpose matching and the ordered
pipeline that turns a credential plus an index into a status verdict.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import json
import re
import zlib

_B64URL = re.compile(r"[A-Za-z0-9_-]+")
MIN_LIST_BYTES = 16384
MIN_LIST_BITS = MIN_LIST_BYTES * 8
_LIST_TYPE = "StatusList2021Credential"
_SUBJECT_TYPE = "StatusList2021"

STAGES = ("token", "validity", "subject", "purpose", "list", "index", "status", "emit")


class _Reject(ValueError):
    """ValueError carrying the pipeline stage and a stable reason name."""

    def __init__(self, stage, message=""):
        super().__init__(message or stage)
        self.stage = stage
        self.reason = stage


def _bad(stage, message=""):
    return _Reject(stage, message)


def b64url_encode(raw):
    """Encode bytes as unpadded base64url text."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("bytes are required")
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def b64url_decode(text, label="segment"):
    """Decode unpadded base64url text, rejecting padding and foreign alphabet."""
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("ascii")
        except UnicodeDecodeError as exc:
            raise _bad("list", f"{label} must be ascii") from exc
    if not isinstance(text, str) or not text:
        raise _bad("list", f"{label} is not base64url")
    if _B64URL.fullmatch(text) is None or len(text) % 4 == 1:
        raise _bad("list", f"{label} is not base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise _bad("list", f"{label} is not base64url") from exc
    if b64url_encode(raw) != text:
        raise _bad("list", f"{label} is not canonical base64url")
    return raw


def decode_status_list(encoded):
    """Decode the compressed status list and enforce the minimum size."""
    if not isinstance(encoded, str):
        raise _bad("list", "encoded list must be text")
    raw = b64url_decode(encoded, "encoded list")
    try:
        # zlib stops after the first gzip member; anything left over means the
        # payload is not exactly one member.
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        bits = decompressor.decompress(raw) + decompressor.flush()
        if not decompressor.eof or decompressor.unused_data:
            raise zlib.error("encoded list must hold exactly one gzip member")
    except zlib.error as exc:
        raise _bad("list", "encoded list is not gzip") from exc
    if len(bits) < MIN_LIST_BYTES:
        raise _bad("list", "status list is shorter than 131072 bits")
    return bits


def encode_status_list(bits):
    """Compress a status list deterministically and encode it."""
    if not isinstance(bits, (bytes, bytearray)):
        raise ValueError("status bits must be bytes")
    if len(bits) < MIN_LIST_BYTES:
        raise ValueError("status list must hold at least 131072 bits")
    return b64url_encode(gzip.compress(bytes(bits), mtime=0))


def bit_at(bits, index):
    """Read one status bit, most significant bit of each byte first."""
    if not isinstance(bits, (bytes, bytearray)):
        raise ValueError("status bits must be bytes")
    total = len(bits) * 8
    if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= total:
        raise ValueError("status index is out of range")
    return (bits[index // 8] >> (7 - index % 8)) & 1


def parse_credential(credential):
    """Split and decode a compact status list credential."""
    if not isinstance(credential, str):
        raise _bad("token", "credential must be a compact jwt")
    segments = credential.split(".")
    if len(segments) != 3:
        raise _bad("token", "credential must have three segments")
    try:
        header = json.loads(b64url_decode(segments[0], "header").decode("utf-8"))
        claims = json.loads(b64url_decode(segments[1], "claims").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _bad("token", "credential segments must be json") from exc
    if not isinstance(header, dict) or not isinstance(header.get("alg"), str) or not header["alg"]:
        raise _bad("token", "credential header must carry an alg")
    if header["alg"] == "none" or not segments[2]:
        raise _bad("token", "credential must be signed")
    if not isinstance(claims, dict):
        raise _bad("token", "credential claims must be an object")
    return claims


def _status_subject(claims):
    vc = claims.get("vc")
    if not isinstance(vc, dict):
        return None
    types = vc.get("type")
    if isinstance(types, str):
        types = [types]
    if not isinstance(types, list) or _LIST_TYPE not in types:
        return None
    subject = vc.get("credentialSubject")
    if not isinstance(subject, dict):
        return None
    if subject.get("type") != _SUBJECT_TYPE:
        return None
    return subject


def _purposes(subject):
    value = subject.get("statusPurpose")
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and value and all(isinstance(item, str) and item for item in value):
        return tuple(value)
    return ()


def _fail(stage, reason):
    return {"ok": False, "reason": reason, "stage": stage, "status": None}


def verify_status(credential, policy):
    """Run the ordered status pipeline and report the first failure."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    try:
        claims = parse_credential(credential)
    except ValueError as exc:
        return _fail("token", getattr(exc, "reason", "malformed"))
    now = policy.get("now")
    index = policy.get("index")
    purpose = policy.get("purpose")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    if not isinstance(purpose, str) or not purpose:
        raise ValueError("policy must carry a purpose")
    expiry = claims.get("exp")
    if expiry is None or isinstance(expiry, bool) or not isinstance(expiry, int):
        return _fail("validity", "expiry")
    if now >= expiry:
        return _fail("validity", "expired")
    not_before = claims.get("nbf")
    if not_before is not None:
        if isinstance(not_before, bool) or not isinstance(not_before, int):
            return _fail("validity", "nbf")
        if now < not_before:
            return _fail("validity", "not-yet-valid")
    subject = _status_subject(claims)
    if subject is None:
        return _fail("subject", "not-a-status-list")
    purposes = _purposes(subject)
    if not purposes:
        return _fail("subject", "purpose-missing")
    if purpose not in purposes:
        return _fail("purpose", "purpose-mismatch")
    try:
        bits = decode_status_list(subject.get("encodedList"))
    except ValueError as exc:
        return _fail("list", getattr(exc, "reason", "list"))
    try:
        flagged = bit_at(bits, index)
    except ValueError:
        return _fail("index", "out-of-range")
    if flagged:
        return {"ok": False, "reason": "revoked", "stage": "status", "status": "invalid", "purpose": purpose}
    return {"ok": True, "reason": None, "stage": "emit", "status": "valid", "purpose": purpose}


def check_many(credentials, index, now):
    """Check every supplied status credential; any invalid verdict wins."""
    if not isinstance(credentials, (list, tuple)) or not credentials:
        raise ValueError("at least one status credential is required")
    if isinstance(index, bool) or not isinstance(index, int):
        raise ValueError("index must be an integer")
    results = []
    for credential in credentials:
        claims = parse_credential(credential)
        purposes = _purposes(_status_subject(claims) or {})
        if len(purposes) != 1:
            raise ValueError("each status credential must declare one purpose")
        results.append(
            verify_status(credential, {"index": index, "purpose": purposes[0], "now": now})
        )
    for result in results:
        if not result["ok"]:
            return {
                "ok": False,
                "reason": result["reason"],
                "stage": result["stage"],
                "status": "invalid",
                "results": results,
            }
    return {"ok": True, "reason": None, "stage": "emit", "status": "valid", "results": results}