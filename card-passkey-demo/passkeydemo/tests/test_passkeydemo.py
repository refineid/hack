# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
"""The guestbook end to end: options, registration, sign-in and a message."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode

import pytest

import fixtures
import passkeydemo
import webauthn

ORIGIN = "https://passkeydemo.refineid.fi"
RP_ID = "passkeydemo.refineid.fi"
NAME = "Synthetic Holder"
MESSAGE = "A card signed this message."
SIGN_COUNT_FIRST = 1
NOW = 1_800_000_000


@dataclass
class Guest:
    key: object
    credential_id: bytes
    algorithm: int
    token: str


@pytest.fixture()
def config(tmp_path: Path) -> passkeydemo.Config:
    return passkeydemo.Config(
        origin=ORIGIN,
        rp_id=RP_ID,
        database=tmp_path / "passkeydemo.sqlite3",
        key=tmp_path / "passkeydemo.key",
    )


def call(config, method: str, path: str, payload: dict | None = None, *, form: str = "", query: str = ""):
    body = json.dumps(payload).encode("utf-8") if payload is not None else form.encode("utf-8")
    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query}
    status, headers, response = passkeydemo.application(environ, body, config, now=NOW)
    return status.split(" ", 1)[0], headers, response


def options_for(config, path: str, payload: dict | None = None) -> dict:
    status, _headers, body = call(config, "POST", path, payload if payload is not None else {})
    assert status == "200", body
    return json.loads(body)


def register(config, algorithm: int = webauthn.COSE_ES384) -> Guest:
    options = options_for(config, "/api/register/options", {"name": NAME})
    challenge = webauthn.b64url_decode(options["challenge"])
    key = fixtures.key_pair(algorithm)
    cose = fixtures.encode_cbor(
        fixtures.rsa_cose(key) if algorithm == webauthn.COSE_RS256 else fixtures.ec_cose(key, algorithm)
    )
    credential_id = b"demo" + challenge
    auth_data = fixtures.authenticator_data(options["rp"]["id"], credential_id, cose)
    client_json = fixtures.client_data(fixtures.CLIENT_TYPE_CREATE, challenge, ORIGIN)
    credential = {
        "id": webauthn.b64url_encode(credential_id),
        "rawId": webauthn.b64url_encode(credential_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": webauthn.b64url_encode(client_json),
            "attestationObject": webauthn.b64url_encode(fixtures.attestation_object(auth_data)),
        },
    }
    status, _headers, body = call(config, "POST", "/api/register/verify", {"credential": credential})
    assert status == "200", body
    result = json.loads(body)
    return Guest(key=key, credential_id=credential_id, algorithm=algorithm, token=result["token"])


def sign_in(config, guest: Guest) -> dict:
    options = options_for(config, "/api/signin/options")
    challenge = webauthn.b64url_decode(options["challenge"])
    auth_data = fixtures.authenticator_data(
        RP_ID, guest.credential_id, b"", flags=fixtures.FLAG_PRESENT_AND_VERIFIED, sign_count=SIGN_COUNT_FIRST
    )
    client_json = fixtures.client_data(fixtures.CLIENT_TYPE_GET, challenge, ORIGIN)
    signature = fixtures.sign(guest.key, guest.algorithm, fixtures.signature_message(auth_data, client_json))
    credential = {
        "id": webauthn.b64url_encode(guest.credential_id),
        "rawId": webauthn.b64url_encode(guest.credential_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": webauthn.b64url_encode(client_json),
            "authenticatorData": webauthn.b64url_encode(auth_data),
            "signature": webauthn.b64url_encode(signature),
        },
    }
    status, _headers, body = call(config, "POST", "/api/signin/verify", {"credential": credential})
    assert status == "200", body
    return json.loads(body)


def test_index_page_is_served(config) -> None:
    status, headers, body = call(config, "GET", "/")
    assert status == "200"
    assert any(name == "Content-Type" for name, _value in headers)
    assert b"Passkey guestbook" in body


def test_options_offer_the_card_algorithm_first(config) -> None:
    options = options_for(config, "/api/register/options", {"name": NAME})
    algorithms = [entry["alg"] for entry in options["pubKeyCredParams"]]
    assert algorithms[0] == webauthn.COSE_ES384
    assert algorithms == list(webauthn.SUPPORTED_ALGORITHMS)
    assert options["authenticatorSelection"]["userVerification"] == "required"
    assert options["attestation"] == "none"


def test_registration_then_sign_in_then_message(config) -> None:
    guest = register(config)
    result = sign_in(config, guest)
    assert result["name"] == NAME
    form = urlencode({"token": result["token"], "message": MESSAGE})
    status, headers, _body = call(config, "POST", "/guestbook", form=form)
    assert status == "303"
    assert ("Location", "/?posted=1") in headers
    status, _headers, body = call(config, "GET", "/", query="posted=1")
    assert status == "200"
    assert MESSAGE.encode("utf-8") in body
    assert NAME.encode("utf-8") in body


def test_registration_reports_the_name_it_bound(config) -> None:
    guest = register(config)
    result = sign_in(config, guest)
    assert result["name"] == NAME


def test_a_used_challenge_cannot_be_replayed(config) -> None:
    guest = register(config)
    options = options_for(config, "/api/signin/options")
    challenge = webauthn.b64url_decode(options["challenge"])
    auth_data = fixtures.authenticator_data(
        RP_ID, guest.credential_id, b"", flags=fixtures.FLAG_PRESENT_AND_VERIFIED, sign_count=SIGN_COUNT_FIRST
    )
    client_json = fixtures.client_data(fixtures.CLIENT_TYPE_GET, challenge, ORIGIN)
    signature = fixtures.sign(guest.key, guest.algorithm, fixtures.signature_message(auth_data, client_json))
    credential = {
        "rawId": webauthn.b64url_encode(guest.credential_id),
        "response": {
            "clientDataJSON": webauthn.b64url_encode(client_json),
            "authenticatorData": webauthn.b64url_encode(auth_data),
            "signature": webauthn.b64url_encode(signature),
        },
    }
    status, _headers, _body = call(config, "POST", "/api/signin/verify", {"credential": credential})
    assert status == "200"
    status, _headers, _body = call(config, "POST", "/api/signin/verify", {"credential": credential})
    assert status == "400"


def test_a_message_needs_a_signed_in_session(config) -> None:
    form = urlencode({"token": "not.a.token", "message": MESSAGE})
    status, _headers, _body = call(config, "POST", "/guestbook", form=form)
    assert status == "401"


def test_static_assets_are_served(config) -> None:
    status, headers, body = call(config, "GET", "/static/app.js")
    assert status == "200"
    assert b"navigator.credentials" in body
    assert ("Content-Type", "text/javascript; charset=utf-8") in headers


def test_unknown_paths_are_not_served(config) -> None:
    status, _headers, _body = call(config, "GET", "/static/../passkeydemo.py")
    assert status == "404"
