"""Public smoke tests for StatusList2021 handling."""

from __future__ import annotations

import gzip
import json

import pytest

from statuslist import (
    b64url_decode,
    b64url_encode,
    bit_at,
    decode_status_list,
    encode_status_list,
    parse_credential,
    verify_status,
)

ISS = "https://issuer.example"
NOW = 1_700_000_000
MIN_BITS = 131072
POLICY = {"index": 5, "purpose": "revocation", "now": NOW}


def sign(claims, header=None):
    head = header or {"alg": "ES256", "typ": "JWT"}
    first = b64url_encode(json.dumps(head, sort_keys=True, separators=(",", ":")).encode())
    second = b64url_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    return first + "." + second + "." + b64url_encode(b"signature")


def bits_with(*positions, total=MIN_BITS):
    raw = bytearray(total // 8)
    for position in positions:
        raw[position // 8] |= 1 << (7 - position % 8)
    return bytes(raw)


def encoded(bits):
    return b64url_encode(gzip.compress(bits, mtime=0))


def credential(bits, *, purposes="revocation", exp=NOW + 3600, nbf=None, encoded_list=None):
    subject = {
        "type": "StatusList2021",
        "statusPurpose": purposes,
        "encodedList": encoded(bits) if encoded_list is None else encoded_list,
    }
    claims = {
        "iss": ISS,
        "exp": exp,
        "vc": {
            "type": ["VerifiableCredential", "StatusList2021Credential"],
            "credentialSubject": subject,
        },
    }
    if nbf is not None:
        claims["nbf"] = nbf
    return sign(claims)


def test_bits_are_read_most_significant_first():
    assert b64url_decode("QQ") == b"A"
    assert bit_at(b"\x80", 0) == 1
    assert bit_at(b"\x80", 7) == 0
    assert bit_at(b"\x00\x01", 15) == 1
    assert bit_at(bits_with(0, 9), 0) == 1
    assert bit_at(bits_with(0, 9), 9) == 1
    assert bit_at(bits_with(0, 9), 8) == 0

    for bad in ("QQ==", "QQ+Q", "QQ Q", "Q"):
        with pytest.raises(ValueError):
            b64url_decode(bad)


def test_status_list_round_trips_and_enforces_the_minimum_size():
    raw = bits_with(3, 4000)

    assert decode_status_list(encode_status_list(raw)) == raw
    assert encode_status_list(raw) == b64url_encode(gzip.compress(raw, mtime=0))
    assert parse_credential(credential(raw))["exp"] == NOW + 3600

    short = b64url_encode(gzip.compress(b"\x00" * 64, mtime=0))
    with pytest.raises(ValueError):
        decode_status_list(short)


def test_status_verdicts_follow_the_bit():
    valid = verify_status(credential(bits_with()), POLICY)
    assert valid["ok"] is True
    assert valid["status"] == "valid"
    assert valid["stage"] == "emit"

    revoked = verify_status(credential(bits_with(5)), POLICY)
    assert revoked["ok"] is False
    assert revoked["reason"] == "revoked"
    assert revoked["status"] == "invalid"


def test_purpose_must_be_declared_and_match_exactly():
    multi = credential(bits_with(), purposes=["revocation", "suspension"])

    assert verify_status(multi, {"index": 5, "purpose": "suspension", "now": NOW})["ok"] is True
    assert (
        verify_status(multi, {"index": 5, "purpose": "Revocation", "now": NOW})["reason"]
        == "purpose-mismatch"
    )
    assert (
        verify_status(credential(bits_with()), {"index": 5, "purpose": "suspension", "now": NOW})[
            "reason"
        ]
        == "purpose-mismatch"
    )


def test_index_and_expiry_are_checked_before_the_bit():
    negative = verify_status(credential(bits_with()), {"index": -1, "purpose": "revocation", "now": NOW})
    assert negative["ok"] is False
    assert negative["reason"] == "out-of-range"

    subject = {
        "type": "StatusList2021",
        "statusPurpose": "revocation",
        "encodedList": encoded(bits_with()),
    }
    missing = sign(
        {
            "iss": ISS,
            "vc": {
                "type": ["VerifiableCredential", "StatusList2021Credential"],
                "credentialSubject": subject,
            },
        }
    )
    assert verify_status(missing, POLICY)["reason"] == "expiry"