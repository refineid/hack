# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
"""Relying-party side of WebAuthn.

A relying party verifies the ceremony itself: the client data names the
challenge it answered and the origin it answered from, the authenticator
data commits to the relying party identifier, and the signature proves the
private key. None of that travels anywhere but between the authenticator
and this server, and the private key never leaves the card or platform.

The algorithms cover the card-backed credential (the FINEID authentication
key is ECDSA P-384, so ES384) and the ones platform passkeys use (ES256,
RS256, EdDSA), so both reach the same checks.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

# COSE algorithm identifiers, from the COSE algorithms registry.
COSE_ES256 = -7
COSE_ES384 = -35
COSE_ES512 = -36
COSE_RS256 = -257
COSE_EDDSA = -8

SUPPORTED_ALGORITHMS = (COSE_ES384, COSE_ES256, COSE_RS256, COSE_EDDSA)

# COSE key labels and key types, from RFC 8152 and RFC 9052.
COSE_KEY_KTY = 1
COSE_KEY_ALG = 3
COSE_KEY_CRV = -1
COSE_KEY_X = -2
COSE_KEY_Y = -3
COSE_KEY_N = -1
COSE_KEY_E = -2
COSE_KTY_OKP = 1
COSE_KTY_EC2 = 2
COSE_KTY_RSA = 3
COSE_CRV_P256 = 1
COSE_CRV_P384 = 2
COSE_CRV_P521 = 3
COSE_CRV_ED25519 = 6

# Authenticator data layout and flags, from the WebAuthn specification.
RP_ID_HASH_LENGTH = 32
SIGN_COUNT_LENGTH = 4
AUTHENTICATOR_DATA_HEADER_LENGTH = RP_ID_HASH_LENGTH + 1 + SIGN_COUNT_LENGTH
FLAG_USER_PRESENT = 0x01
FLAG_USER_VERIFIED = 0x04
FLAG_ATTESTED_CREDENTIAL_DATA = 0x40
AAGUID_LENGTH = 16
CREDENTIAL_ID_LENGTH_SIZE = 2

# CBOR major types and argument encodings, from RFC 8949.
CBOR_UNSIGNED = 0
CBOR_NEGATIVE = 1
CBOR_BYTES = 2
CBOR_TEXT = 3
CBOR_ARRAY = 4
CBOR_MAP = 5
CBOR_TAG = 6
CBOR_SIMPLE = 7
CBOR_MAJOR_SHIFT = 5
CBOR_INFO_MASK = 0x1F
CBOR_ARGUMENT_ONE_BYTE = 24
CBOR_ARGUMENT_TWO_BYTES = 25
CBOR_ARGUMENT_FOUR_BYTES = 26
CBOR_ARGUMENT_EIGHT_BYTES = 27
CBOR_INDEFINITE = 31
CBOR_SIMPLE_FALSE = 20
CBOR_SIMPLE_TRUE = 21
CBOR_SIMPLE_NULL = 22
CBOR_BREAK = 0xFF
CBOR_MAX_DEPTH = 32

CLIENT_DATA_TYPE_CREATE = "webauthn.create"
CLIENT_DATA_TYPE_GET = "webauthn.get"


class WebAuthnError(ValueError):
    """The ceremony is malformed or does not verify."""


class CborError(WebAuthnError):
    """The bytes are not CBOR the WebAuthn messages use."""


def b64url_decode(text: str) -> bytes:
    """Decode the unpadded base64url the WebAuthn fields use."""
    if not isinstance(text, str):
        raise WebAuthnError("base64url value is not text")
    padding_text = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding_text)
    except (ValueError, TypeError) as error:
        raise WebAuthnError("base64url value is invalid") from error


def b64url_encode(data: bytes) -> str:
    """Encode without padding, as every WebAuthn field does."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_cbor(data: bytes) -> object:
    """Decode one complete CBOR item, rejecting trailing bytes."""
    value, offset = _decode_cbor(data, 0, 0)
    if offset != len(data):
        raise CborError("trailing bytes after the CBOR item")
    return value


def decode_cbor_prefix(data: bytes, offset: int = 0) -> tuple[object, int]:
    """Decode one CBOR item and report where it ended."""
    return _decode_cbor(data, offset, 0)


def _decode_cbor(data: bytes, offset: int, depth: int) -> tuple[object, int]:
    if depth > CBOR_MAX_DEPTH:
        raise CborError("CBOR is nested too deeply")
    if offset >= len(data):
        raise CborError("CBOR is truncated")
    initial = data[offset]
    offset += 1
    major = initial >> CBOR_MAJOR_SHIFT
    info = initial & CBOR_INFO_MASK

    if major == CBOR_TAG:
        _tag, offset = _argument(data, offset, info)
        return _decode_cbor(data, offset, depth + 1)

    if info == CBOR_INDEFINITE and major in (CBOR_BYTES, CBOR_TEXT, CBOR_ARRAY, CBOR_MAP):
        return _decode_indefinite(data, offset, major, depth)

    if major == CBOR_SIMPLE:
        return _simple(info)[0], offset

    argument, offset = _argument(data, offset, info)
    if major == CBOR_UNSIGNED:
        return argument, offset
    if major == CBOR_NEGATIVE:
        return -1 - argument, offset
    if major == CBOR_BYTES:
        return _slice(data, offset, argument, "byte string"), offset + argument
    if major == CBOR_TEXT:
        chunk = _slice(data, offset, argument, "text string")
        try:
            return chunk.decode("utf-8"), offset + argument
        except UnicodeDecodeError as error:
            raise CborError("text string is not UTF-8") from error
    if major == CBOR_ARRAY:
        return _decode_array(data, offset, argument, depth)
    if major == CBOR_MAP:
        return _decode_map(data, offset, argument, depth)
    raise CborError("unsupported CBOR major type")


def _argument(data: bytes, offset: int, info: int) -> tuple[int, int]:
    if info < CBOR_ARGUMENT_ONE_BYTE:
        return info, offset
    widths = {
        CBOR_ARGUMENT_ONE_BYTE: 1,
        CBOR_ARGUMENT_TWO_BYTES: 2,
        CBOR_ARGUMENT_FOUR_BYTES: 4,
        CBOR_ARGUMENT_EIGHT_BYTES: 8,
    }
    width = widths.get(info)
    if width is None:
        raise CborError("unsupported CBOR argument encoding")
    if offset + width > len(data):
        raise CborError("CBOR argument is truncated")
    return int.from_bytes(data[offset : offset + width], "big"), offset + width


def _slice(data: bytes, offset: int, length: int, what: str) -> bytes:
    if offset + length > len(data):
        raise CborError(f"CBOR {what} is truncated")
    return data[offset : offset + length]


def _decode_indefinite(data: bytes, offset: int, major: int, depth: int) -> tuple[object, int]:
    if major == CBOR_ARRAY:
        items = []
        while True:
            if offset >= len(data):
                raise CborError("CBOR array is truncated")
            if data[offset] == CBOR_BREAK:
                return items, offset + 1
            item, offset = _decode_cbor(data, offset, depth + 1)
            items.append(item)
    if major == CBOR_MAP:
        entries = {}
        while True:
            if offset >= len(data):
                raise CborError("CBOR map is truncated")
            if data[offset] == CBOR_BREAK:
                return entries, offset + 1
            key, offset = _decode_cbor(data, offset, depth + 1)
            value, offset = _decode_cbor(data, offset, depth + 1)
            if not isinstance(key, (str, int, bytes)):
                raise CborError("CBOR map key has an unsupported type")
            entries[key] = value
    chunks = []
    while True:
        if offset >= len(data):
            raise CborError("CBOR string is truncated")
        if data[offset] == CBOR_BREAK:
            offset += 1
            break
        chunk, offset = _decode_cbor(data, offset, depth + 1)
        if major == CBOR_BYTES and not isinstance(chunk, bytes):
            raise CborError("indefinite byte string holds a non-bytes chunk")
        if major == CBOR_TEXT and not isinstance(chunk, str):
            raise CborError("indefinite text string holds a non-text chunk")
        chunks.append(chunk)
    if major == CBOR_BYTES:
        return b"".join(chunks), offset
    return "".join(chunks), offset


def _decode_array(data: bytes, offset: int, length: int, depth: int) -> tuple[list, int]:
    items = []
    for _ in range(length):
        item, offset = _decode_cbor(data, offset, depth + 1)
        items.append(item)
    return items, offset


def _decode_map(data: bytes, offset: int, length: int, depth: int) -> tuple[dict, int]:
    entries = {}
    for _ in range(length):
        key, offset = _decode_cbor(data, offset, depth + 1)
        value, offset = _decode_cbor(data, offset, depth + 1)
        if not isinstance(key, (str, int, bytes)):
            raise CborError("CBOR map key has an unsupported type")
        entries[key] = value
    return entries, offset


def _simple(info: int) -> tuple[object, int]:
    values = {
        CBOR_SIMPLE_FALSE: False,
        CBOR_SIMPLE_TRUE: True,
        CBOR_SIMPLE_NULL: None,
    }
    if info not in values:
        raise CborError("unsupported CBOR simple value")
    return values[info], 1


@dataclass(frozen=True)
class AuthenticatorData:
    """The bytes an authenticator signs and the fields inside them."""

    rp_id_hash: bytes
    flags: int
    sign_count: int
    credential_id: bytes | None
    credential_public_key: dict | None
    credential_public_key_raw: bytes | None

    @property
    def user_present(self) -> bool:
        return bool(self.flags & FLAG_USER_PRESENT)

    @property
    def user_verified(self) -> bool:
        return bool(self.flags & FLAG_USER_VERIFIED)


def parse_authenticator_data(raw: bytes) -> AuthenticatorData:
    if len(raw) < AUTHENTICATOR_DATA_HEADER_LENGTH:
        raise WebAuthnError("authenticator data is truncated")
    rp_id_hash = raw[:RP_ID_HASH_LENGTH]
    flags = raw[RP_ID_HASH_LENGTH]
    start = RP_ID_HASH_LENGTH + 1
    sign_count = int.from_bytes(raw[start : start + SIGN_COUNT_LENGTH], "big")
    credential_id = None
    credential_public_key = None
    credential_public_key_raw = None
    if flags & FLAG_ATTESTED_CREDENTIAL_DATA:
        offset = AUTHENTICATOR_DATA_HEADER_LENGTH + AAGUID_LENGTH
        if offset + CREDENTIAL_ID_LENGTH_SIZE > len(raw):
            raise WebAuthnError("attested credential data is truncated")
        length = int.from_bytes(raw[offset : offset + CREDENTIAL_ID_LENGTH_SIZE], "big")
        offset += CREDENTIAL_ID_LENGTH_SIZE
        if offset + length > len(raw):
            raise WebAuthnError("credential identifier is truncated")
        credential_id = raw[offset : offset + length]
        offset += length
        key, end = decode_cbor_prefix(raw, offset)
        if not isinstance(key, dict):
            raise WebAuthnError("credential public key is not a CBOR map")
        credential_public_key = key
        credential_public_key_raw = raw[offset:end]
    return AuthenticatorData(
        rp_id_hash,
        flags,
        sign_count,
        credential_id,
        credential_public_key,
        credential_public_key_raw,
    )


def parse_attestation_object(raw: bytes) -> tuple[str, dict, bytes]:
    """Return the format, the attestation statement and the authenticator data."""
    attestation = decode_cbor(raw)
    if not isinstance(attestation, dict):
        raise WebAuthnError("attestation object is not a CBOR map")
    fmt = attestation.get("fmt")
    statement = attestation.get("attStmt")
    auth_data = attestation.get("authData")
    if not isinstance(fmt, str) or not isinstance(statement, dict) or not isinstance(auth_data, bytes):
        raise WebAuthnError("attestation object lacks fmt, attStmt or authData")
    return fmt, statement, auth_data


def public_key_from_cose(cose: dict):
    """Turn a COSE credential public key into a `cryptography` key."""
    key_type = cose.get(COSE_KEY_KTY)
    if key_type == COSE_KTY_EC2:
        curves = {
            COSE_CRV_P256: ec.SECP256R1(),
            COSE_CRV_P384: ec.SECP384R1(),
            COSE_CRV_P521: ec.SECP521R1(),
        }
        curve = curves.get(cose.get(COSE_KEY_CRV))
        x, y = cose.get(COSE_KEY_X), cose.get(COSE_KEY_Y)
        if curve is None or not isinstance(x, bytes) or not isinstance(y, bytes):
            raise WebAuthnError("EC2 credential key is incomplete")
        try:
            return ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), curve
            ).public_key()
        except ValueError as error:
            raise WebAuthnError("EC2 credential key is invalid") from error
    if key_type == COSE_KTY_RSA:
        n, e = cose.get(COSE_KEY_N), cose.get(COSE_KEY_E)
        if not isinstance(n, bytes) or not isinstance(e, bytes):
            raise WebAuthnError("RSA credential key is incomplete")
        try:
            return rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
        except ValueError as error:
            raise WebAuthnError("RSA credential key is invalid") from error
    if key_type == COSE_KTY_OKP:
        x = cose.get(COSE_KEY_X)
        if cose.get(COSE_KEY_CRV) != COSE_CRV_ED25519 or not isinstance(x, bytes):
            raise WebAuthnError("OKP credential key is not Ed25519")
        try:
            return ed25519.Ed25519PublicKey.from_public_bytes(x)
        except ValueError as error:
            raise WebAuthnError("Ed25519 credential key is invalid") from error
    raise WebAuthnError("credential key type is unsupported")


def verify_signature(public_key, algorithm: int, message: bytes, signature: bytes) -> None:
    """Raise when the signature does not verify with the stored key."""
    try:
        if algorithm == COSE_ES256:
            public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        elif algorithm == COSE_ES384:
            public_key.verify(signature, message, ec.ECDSA(hashes.SHA384()))
        elif algorithm == COSE_ES512:
            public_key.verify(signature, message, ec.ECDSA(hashes.SHA512()))
        elif algorithm == COSE_RS256:
            public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        elif algorithm == COSE_EDDSA:
            public_key.verify(signature, message)
        else:
            raise WebAuthnError("signature algorithm is unsupported")
    except InvalidSignature as error:
        raise WebAuthnError("signature does not verify") from error
    except (ValueError, TypeError) as error:
        raise WebAuthnError("signature is malformed") from error


def parse_client_data(raw: bytes) -> dict:
    try:
        client_data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise WebAuthnError("client data is not JSON") from error
    if not isinstance(client_data, dict):
        raise WebAuthnError("client data is not a JSON object")
    return client_data


def check_client_data(client_data: dict, expected_type: str, challenge: bytes, origin: str) -> None:
    if client_data.get("type") != expected_type:
        raise WebAuthnError("client data names another ceremony")
    named = client_data.get("challenge")
    if not isinstance(named, str) or b64url_decode(named) != challenge:
        raise WebAuthnError("client data answers another challenge")
    if client_data.get("origin") != origin:
        raise WebAuthnError("client data names another origin")


def check_authenticator_data(auth_data: AuthenticatorData, rp_id: str) -> None:
    if auth_data.rp_id_hash != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise WebAuthnError("authenticator data names another relying party")
    if not auth_data.user_present:
        raise WebAuthnError("authenticator data does not assert user presence")
    if not auth_data.user_verified:
        raise WebAuthnError("authenticator data does not assert user verification")


@dataclass(frozen=True)
class Registration:
    """What a registration establishes: the credential and its public key."""

    credential_id: bytes
    public_key: object
    algorithm: int
    sign_count: int


def verify_registration(
    client_data_json: bytes,
    attestation_object: bytes,
    *,
    challenge: bytes,
    origin: str,
    rp_id: str,
) -> Registration:
    check_client_data(parse_client_data(client_data_json), CLIENT_DATA_TYPE_CREATE, challenge, origin)
    fmt, _statement, auth_data_raw = parse_attestation_object(attestation_object)
    if fmt != "none":
        raise WebAuthnError("attestation format is not none")
    auth_data = parse_authenticator_data(auth_data_raw)
    check_authenticator_data(auth_data, rp_id)
    if auth_data.credential_id is None or auth_data.credential_public_key is None:
        raise WebAuthnError("attestation carries no credential")
    cose = auth_data.credential_public_key
    algorithm = cose.get(COSE_KEY_ALG)
    if not isinstance(algorithm, int):
        raise WebAuthnError("credential key names no algorithm")
    return Registration(
        credential_id=auth_data.credential_id,
        public_key=public_key_from_cose(cose),
        algorithm=algorithm,
        sign_count=auth_data.sign_count,
    )


@dataclass(frozen=True)
class Assertion:
    """What an assertion proves: the ceremony, and the counter it advances to."""

    credential_id: bytes
    sign_count: int


def verify_assertion(
    client_data_json: bytes,
    authenticator_data: bytes,
    signature: bytes,
    credential,
    *,
    challenge: bytes,
    origin: str,
    rp_id: str,
) -> Assertion:
    """Verify an assertion against a stored credential.

    `credential` supplies `credential_id`, `public_key`, `algorithm` and
    `sign_count`; the counter never goes backwards on a working authenticator.
    """
    check_client_data(parse_client_data(client_data_json), CLIENT_DATA_TYPE_GET, challenge, origin)
    auth_data = parse_authenticator_data(authenticator_data)
    check_authenticator_data(auth_data, rp_id)
    message = authenticator_data + hashlib.sha256(client_data_json).digest()
    verify_signature(credential.public_key, credential.algorithm, message, signature)
    if auth_data.sign_count and credential.sign_count and auth_data.sign_count <= credential.sign_count:
        raise WebAuthnError("signature counter did not advance")
    return Assertion(auth_data.credential_id or credential.credential_id, auth_data.sign_count)
