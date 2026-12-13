# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
"""Verification tests: the card's ES384 and the platform algorithms."""

from __future__ import annotations

import pytest

import fixtures
import webauthn

ORIGIN = "https://passkeydemo.refineid.fi"
OTHER_ORIGIN = "https://example.invalid"
RP_ID = "passkeydemo.refineid.fi"
OTHER_RP_ID = "example.invalid"
CREDENTIAL_ID = b"synthetic-credential-identifier"
CHALLENGE = bytes(range(webauthn.RP_ID_HASH_LENGTH))
OTHER_CHALLENGE = bytes(reversed(CHALLENGE))
SIGN_COUNT_FIRST = 1
SIGN_COUNT_SECOND = 2


def cose_for(key, algorithm: int) -> bytes:
    if algorithm == webauthn.COSE_RS256:
        return fixtures.encode_cbor(fixtures.rsa_cose(key))
    if algorithm == webauthn.COSE_EDDSA:
        return fixtures.encode_cbor(fixtures.ed25519_cose(key))
    return fixtures.encode_cbor(fixtures.ec_cose(key, algorithm))


def registration(
    algorithm: int = webauthn.COSE_ES384,
    *,
    origin: str = ORIGIN,
    rp_id: str = RP_ID,
    flags: int = fixtures.FLAG_WITH_CREDENTIAL,
    challenge: bytes = CHALLENGE,
):
    key = fixtures.key_pair(algorithm)
    cose = cose_for(key, algorithm)
    auth_data = fixtures.authenticator_data(rp_id, CREDENTIAL_ID, cose, flags=flags)
    client_json = fixtures.client_data(fixtures.CLIENT_TYPE_CREATE, challenge, origin)
    return client_json, fixtures.attestation_object(auth_data), key


def test_registration_accepts_the_card_algorithm() -> None:
    client_json, attestation, _key = registration()
    result = webauthn.verify_registration(
        client_json, attestation, challenge=CHALLENGE, origin=ORIGIN, rp_id=RP_ID
    )
    assert result.credential_id == CREDENTIAL_ID
    assert result.algorithm == webauthn.COSE_ES384
    assert result.sign_count == 0


def test_registration_rejects_another_origin() -> None:
    client_json, attestation, _key = registration(origin=OTHER_ORIGIN)
    with pytest.raises(webauthn.WebAuthnError, match="origin"):
        webauthn.verify_registration(
            client_json, attestation, challenge=CHALLENGE, origin=ORIGIN, rp_id=RP_ID
        )


def test_registration_rejects_another_challenge() -> None:
    client_json, attestation, _key = registration(challenge=OTHER_CHALLENGE)
    with pytest.raises(webauthn.WebAuthnError, match="challenge"):
        webauthn.verify_registration(
            client_json, attestation, challenge=CHALLENGE, origin=ORIGIN, rp_id=RP_ID
        )


def test_registration_rejects_another_relying_party() -> None:
    client_json, attestation, _key = registration(rp_id=OTHER_RP_ID)
    with pytest.raises(webauthn.WebAuthnError, match="relying party"):
        webauthn.verify_registration(
            client_json, attestation, challenge=CHALLENGE, origin=ORIGIN, rp_id=RP_ID
        )


def test_registration_requires_user_verification() -> None:
    client_json, attestation, _key = registration(flags=fixtures.FLAG_PRESENT_UNVERIFIED)
    with pytest.raises(webauthn.WebAuthnError, match="user verification"):
        webauthn.verify_registration(
            client_json, attestation, challenge=CHALLENGE, origin=ORIGIN, rp_id=RP_ID
        )


def test_registration_rejects_another_attestation_format() -> None:
    client_json, attestation, _key = registration()
    parsed = webauthn.decode_cbor(attestation)
    parsed["fmt"] = "packed"
    with pytest.raises(webauthn.WebAuthnError, match="attestation format"):
        webauthn.verify_registration(
            client_json, fixtures.encode_cbor(parsed), challenge=CHALLENGE, origin=ORIGIN, rp_id=RP_ID
        )


@pytest.mark.parametrize(
    "payload",
    [
        b"\xa0" + b"\x00",
        b"",
        b"\x83",
        b"\x5f",
        b"\xbf",
    ],
)
def test_cbor_rejects_malformed_bytes(payload: bytes) -> None:
    with pytest.raises(webauthn.WebAuthnError):
        webauthn.decode_cbor(payload)


def test_cbor_rejects_excessive_nesting() -> None:
    nested = b"\x81" * (webauthn.CBOR_MAX_DEPTH + 2) + b"\x00"
    with pytest.raises(webauthn.CborError, match="nested"):
        webauthn.decode_cbor(nested)


@pytest.mark.parametrize(
    "algorithm",
    [webauthn.COSE_ES384, webauthn.COSE_ES256, webauthn.COSE_RS256, webauthn.COSE_EDDSA],
)
def test_assertion_verifies_every_accepted_algorithm(algorithm: int) -> None:
    key = fixtures.key_pair(algorithm)
    cose = cose_for(key, algorithm)
    auth_data = fixtures.authenticator_data(
        RP_ID, CREDENTIAL_ID, cose, flags=fixtures.FLAG_PRESENT_AND_VERIFIED, sign_count=SIGN_COUNT_FIRST
    )
    client_json = fixtures.client_data(fixtures.CLIENT_TYPE_GET, CHALLENGE, ORIGIN)
    signature = fixtures.sign(key, algorithm, fixtures.signature_message(auth_data, client_json))
    stored = fixtures.StoredCredential(
        credential_id=CREDENTIAL_ID, public_key=key.public_key(), algorithm=algorithm, sign_count=0
    )
    assertion = webauthn.verify_assertion(
        client_json, auth_data, signature, stored, challenge=CHALLENGE, origin=ORIGIN, rp_id=RP_ID
    )
    assert assertion.sign_count == SIGN_COUNT_FIRST


def test_assertion_rejects_a_tampered_signature() -> None:
    algorithm = webauthn.COSE_ES384
    key = fixtures.key_pair(algorithm)
    cose = cose_for(key, algorithm)
    auth_data = fixtures.authenticator_data(
        RP_ID, CREDENTIAL_ID, cose, flags=fixtures.FLAG_PRESENT_AND_VERIFIED
    )
    client_json = fixtures.client_data(fixtures.CLIENT_TYPE_GET, CHALLENGE, ORIGIN)
    signature = bytearray(fixtures.sign(key, algorithm, fixtures.signature_message(auth_data, client_json)))
    signature[-1] ^= 1
    stored = fixtures.StoredCredential(
        credential_id=CREDENTIAL_ID, public_key=key.public_key(), algorithm=algorithm, sign_count=0
    )
    with pytest.raises(webauthn.WebAuthnError, match="signature"):
        webauthn.verify_assertion(
            client_json, auth_data, bytes(signature), stored, challenge=CHALLENGE, origin=ORIGIN, rp_id=RP_ID
        )


def test_assertion_rejects_a_counter_that_did_not_advance() -> None:
    algorithm = webauthn.COSE_ES256
    key = fixtures.key_pair(algorithm)
    cose = cose_for(key, algorithm)
    auth_data = fixtures.authenticator_data(
        RP_ID, CREDENTIAL_ID, cose, flags=fixtures.FLAG_PRESENT_AND_VERIFIED, sign_count=SIGN_COUNT_FIRST
    )
    client_json = fixtures.client_data(fixtures.CLIENT_TYPE_GET, CHALLENGE, ORIGIN)
    signature = fixtures.sign(key, algorithm, fixtures.signature_message(auth_data, client_json))
    stored = fixtures.StoredCredential(
        credential_id=CREDENTIAL_ID,
        public_key=key.public_key(),
        algorithm=algorithm,
        sign_count=SIGN_COUNT_SECOND,
    )
    with pytest.raises(webauthn.WebAuthnError, match="counter"):
        webauthn.verify_assertion(
            client_json, auth_data, signature, stored, challenge=CHALLENGE, origin=ORIGIN, rp_id=RP_ID
        )
