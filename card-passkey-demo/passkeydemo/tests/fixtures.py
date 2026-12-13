# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
"""Synthetic authenticator responses, built the way a browser builds them.

Every buffer here is assembled from the same constants the verifier uses, so
no test depends on a hand-typed hexadecimal blob.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

import webauthn

AAGUID = bytes(16)
FLAG_PRESENT_AND_VERIFIED = webauthn.FLAG_USER_PRESENT | webauthn.FLAG_USER_VERIFIED
FLAG_PRESENT_UNVERIFIED = webauthn.FLAG_USER_PRESENT
FLAG_WITH_CREDENTIAL = FLAG_PRESENT_AND_VERIFIED | webauthn.FLAG_ATTESTED_CREDENTIAL_DATA

COSE_EC2 = 2
COSE_CRV_P256 = 1
COSE_CRV_P384 = 2
COSE_OKP = 1
COSE_CRV_ED25519 = 6
RSA_KEY_BITS = 2048
RSA_PUBLIC_EXPONENT = 65537
COORDINATE_BYTES = {COSE_CRV_P256: 32, COSE_CRV_P384: 48}

CLIENT_TYPE_CREATE = "webauthn.create"
CLIENT_TYPE_GET = "webauthn.get"


def encode_cbor(value: object) -> bytes:
    """Encode the CBOR subset a WebAuthn message uses."""
    if isinstance(value, bool):
        return bytes([(webauthn.CBOR_SIMPLE << webauthn.CBOR_MAJOR_SHIFT) | (21 if value else 20)])
    if isinstance(value, int):
        if value >= 0:
            return _head(webauthn.CBOR_UNSIGNED, value)
        return _head(webauthn.CBOR_NEGATIVE, -1 - value)
    if isinstance(value, bytes):
        return _head(webauthn.CBOR_BYTES, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return _head(webauthn.CBOR_TEXT, len(encoded)) + encoded
    if isinstance(value, list):
        return _head(webauthn.CBOR_ARRAY, len(value)) + b"".join(encode_cbor(item) for item in value)
    if isinstance(value, dict):
        return _head(webauthn.CBOR_MAP, len(value)) + b"".join(
            encode_cbor(key) + encode_cbor(item) for key, item in value.items()
        )
    raise TypeError(f"cannot encode {type(value)} as CBOR")


def _head(major: int, argument: int) -> bytes:
    shift = webauthn.CBOR_MAJOR_SHIFT
    if argument < webauthn.CBOR_ARGUMENT_ONE_BYTE:
        return bytes([(major << shift) | argument])
    width = 1
    if argument >= 1 << 8:
        width = 2
    if argument >= 1 << 16:
        width = 4
    if argument >= 1 << 32:
        width = 8
    prefix = {1: webauthn.CBOR_ARGUMENT_ONE_BYTE, 2: webauthn.CBOR_ARGUMENT_TWO_BYTES,
              4: webauthn.CBOR_ARGUMENT_FOUR_BYTES, 8: webauthn.CBOR_ARGUMENT_EIGHT_BYTES}[width]
    return bytes([(major << shift) | prefix]) + argument.to_bytes(width, "big")


def coordinate_size(curve) -> int:
    return (curve.key_size + 7) // 8


def ec_cose(private_key, algorithm: int) -> dict:
    numbers = private_key.public_key().public_numbers()
    size = coordinate_size(private_key.curve)
    curve = COSE_CRV_P384 if isinstance(private_key.curve, ec.SECP384R1) else COSE_CRV_P256
    return {
        webauthn.COSE_KEY_KTY: COSE_EC2,
        webauthn.COSE_KEY_ALG: algorithm,
        webauthn.COSE_KEY_CRV: curve,
        webauthn.COSE_KEY_X: numbers.x.to_bytes(size, "big"),
        webauthn.COSE_KEY_Y: numbers.y.to_bytes(size, "big"),
    }


def rsa_cose(private_key) -> dict:
    numbers = private_key.public_key().public_numbers()
    return {
        webauthn.COSE_KEY_KTY: webauthn.COSE_KTY_RSA,
        webauthn.COSE_KEY_ALG: webauthn.COSE_RS256,
        webauthn.COSE_KEY_N: numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big"),
        webauthn.COSE_KEY_E: numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big"),
    }


def ed25519_cose(private_key) -> dict:
    from cryptography.hazmat.primitives import serialization

    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return {
        webauthn.COSE_KEY_KTY: COSE_OKP,
        webauthn.COSE_KEY_ALG: webauthn.COSE_EDDSA,
        webauthn.COSE_KEY_CRV: COSE_CRV_ED25519,
        webauthn.COSE_KEY_X: raw,
    }


def authenticator_data(
    rp_id: str,
    credential_id: bytes,
    cose: bytes,
    *,
    flags: int = FLAG_WITH_CREDENTIAL,
    sign_count: int = 0,
) -> bytes:
    header = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags])
    header += sign_count.to_bytes(webauthn.SIGN_COUNT_LENGTH, "big")
    return (
        header
        + AAGUID
        + len(credential_id).to_bytes(webauthn.CREDENTIAL_ID_LENGTH_SIZE, "big")
        + credential_id
        + cose
    )


def attestation_object(auth_data: bytes) -> bytes:
    return encode_cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})


def client_data(kind: str, challenge: bytes, origin: str) -> bytes:
    return json.dumps(
        {
            "type": kind,
            "challenge": webauthn.b64url_encode(challenge),
            "origin": origin,
            "crossOrigin": False,
        },
        separators=(",", ":"),
    ).encode("utf-8")


def sign(private_key, algorithm: int, message: bytes) -> bytes:
    if algorithm == webauthn.COSE_ES256:
        return private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    if algorithm == webauthn.COSE_ES384:
        return private_key.sign(message, ec.ECDSA(hashes.SHA384()))
    if algorithm == webauthn.COSE_RS256:
        return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    if algorithm == webauthn.COSE_EDDSA:
        return private_key.sign(message)
    raise ValueError("fixture does not sign this algorithm")


def signature_message(auth_data: bytes, client_json: bytes) -> bytes:
    return auth_data + hashlib.sha256(client_json).digest()


def key_pair(algorithm: int):
    if algorithm == webauthn.COSE_ES256:
        return ec.generate_private_key(ec.SECP256R1())
    if algorithm == webauthn.COSE_ES384:
        return ec.generate_private_key(ec.SECP384R1())
    if algorithm == webauthn.COSE_RS256:
        return rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_KEY_BITS)
    if algorithm == webauthn.COSE_EDDSA:
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError("fixture has no key for this algorithm")


@dataclass(frozen=True)
class StoredCredential:
    """The fields `verify_assertion` reads from a stored credential."""

    credential_id: bytes
    public_key: object
    algorithm: int
    sign_count: int
