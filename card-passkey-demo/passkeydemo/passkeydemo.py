# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
"""Passkey guestbook: a relying party that accepts card-backed credentials.

The page runs the WebAuthn ceremony in the browser, and this program checks
it: the challenge it issued, the origin it serves, the relying party
identifier, the user-presence and user-verification flags, and the
signature over the authenticator data. The algorithms accepted are the ones
in `webauthn.SUPPORTED_ALGORITHMS`: ES384 for the FINEID card's P-384
authentication key, and ES256, RS256 and EdDSA for platform passkeys.

The program is a CGI entry point. `application()` is also the whole request
handler, so the development server and the tests drive the same code.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import sys
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

import webauthn

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

MAX_JSON_BYTES = 16 * 1024
MAX_FORM_BYTES = 8 * 1024
MAX_MESSAGE_CHARS = 280
MAX_NAME_CHARS = 60
DISPLAY_LIMIT = 50
CHALLENGE_LIFETIME_SECONDS = 5 * 60
SESSION_LIFETIME_SECONDS = 30 * 60
USER_HANDLE_BYTES = 16
SESSION_KEY_BYTES = 32
DEFAULT_TIMEOUT_MILLISECONDS = 120_000

CHALLENGE_KIND_CREATE = "create"
CHALLENGE_KIND_GET = "get"

CONTENT_TYPES = {
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
}


@dataclass(frozen=True)
class Config:
    """Where the relying party lives and what it may sign with."""

    origin: str
    rp_id: str
    database: Path
    key: Path

    @classmethod
    def from_environment(cls, environ: dict[str, str]) -> "Config":
        origin = environ.get("PASSKEYDEMO_ORIGIN", "https://passkeydemo.refineid.fi")
        return cls(
            origin=origin,
            rp_id=environ.get("PASSKEYDEMO_RP_ID", "passkeydemo.refineid.fi"),
            database=Path(environ.get("PASSKEYDEMO_DB", str(BASE_DIR / "data" / "passkeydemo.sqlite3"))),
            key=Path(environ.get("PASSKEYDEMO_KEY", str(BASE_DIR / "data" / "passkeydemo.key"))),
        )


class RequestError(Exception):
    """Expected request rejection with an HTTP status."""

    def __init__(self, status: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def connect(database: Path) -> sqlite3.Connection:
    database.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS credentials (
            credential_id BLOB PRIMARY KEY,
            name TEXT NOT NULL,
            user_handle BLOB NOT NULL,
            cose_key BLOB NOT NULL,
            algorithm INTEGER NOT NULL,
            sign_count INTEGER NOT NULL,
            created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pending (
            challenge TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            user_handle BLOB NOT NULL,
            created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            message TEXT NOT NULL,
            created INTEGER NOT NULL
        );
        """
    )
    return connection


def session_key(path: Path) -> bytes:
    """The key that signs the short-lived session token, created once."""
    try:
        key = path.read_bytes()
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(SESSION_KEY_BYTES)
        path.write_bytes(key)
        path.chmod(0o600)
    if len(key) != SESSION_KEY_BYTES:
        raise RequestError("500 Internal Server Error", "The session key is invalid.")
    return key


def issue_token(key: bytes, credential_id: bytes, now: int) -> str:
    expiry = now + SESSION_LIFETIME_SECONDS
    payload = f"{webauthn.b64url_encode(credential_id)}.{expiry}"
    signature = hmac.new(key, payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def read_token(key: bytes, token: str, now: int) -> bytes:
    """Return the credential the token names, or reject it."""
    parts = token.split(".")
    if len(parts) != 3:
        raise RequestError("401 Unauthorized", "The session token is malformed.")
    credential_text, expiry_text, signature = parts
    payload = f"{credential_text}.{expiry_text}"
    expected = hmac.new(key, payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise RequestError("401 Unauthorized", "The session token does not verify.")
    try:
        expiry = int(expiry_text)
    except ValueError as error:
        raise RequestError("401 Unauthorized", "The session token is malformed.") from error
    if expiry < now:
        raise RequestError("401 Unauthorized", "The session has expired.")
    return webauthn.b64url_decode(credential_text)


def prune(database: sqlite3.Connection, now: int) -> None:
    database.execute("DELETE FROM pending WHERE created < ?", (now - CHALLENGE_LIFETIME_SECONDS,))


def read_json(body: bytes) -> dict:
    if len(body) > MAX_JSON_BYTES:
        raise RequestError("413 Payload Too Large", "The request is too large.")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise RequestError("400 Bad Request", "The request is not JSON.") from error
    if not isinstance(payload, dict):
        raise RequestError("400 Bad Request", "The request is not a JSON object.")
    return payload


def read_form(body: bytes) -> dict[str, str]:
    if len(body) > MAX_FORM_BYTES:
        raise RequestError("413 Payload Too Large", "The form is too large.")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RequestError("400 Bad Request", "The form is not UTF-8.") from error
    fields: dict[str, str] = {}
    for pair in text.split("&"):
        if not pair:
            continue
        name, _, value = pair.partition("=")
        fields.setdefault(unquote_plus(name), unquote_plus(value))
    return fields


def clean_name(value: Any) -> str:
    if not isinstance(value, str):
        raise RequestError("400 Bad Request", "The name is missing.")
    name = " ".join(value.split())
    if not name:
        name = "Guest"
    return name[:MAX_NAME_CHARS]


def credential_from(body: bytes) -> dict:
    payload = read_json(body)
    credential = payload.get("credential")
    if not isinstance(credential, dict):
        raise RequestError("400 Bad Request", "The credential is missing.")
    return credential


def registration_options(database: sqlite3.Connection, config: Config, body: bytes, now: int) -> dict:
    payload = read_json(body)
    name = clean_name(payload.get("name"))
    challenge = secrets.token_bytes(webauthn.RP_ID_HASH_LENGTH)
    challenge_text = webauthn.b64url_encode(challenge)
    user_handle = secrets.token_bytes(USER_HANDLE_BYTES)
    database.execute(
        "INSERT INTO pending (challenge, kind, name, user_handle, created) VALUES (?, ?, ?, ?, ?)",
        (challenge_text, CHALLENGE_KIND_CREATE, name, user_handle, now),
    )
    database.commit()
    return {
        "rp": {"id": config.rp_id, "name": "RefineID"},
        "user": {
            "id": webauthn.b64url_encode(user_handle),
            "name": name,
            "displayName": name,
        },
        "challenge": challenge_text,
        "pubKeyCredParams": [
            {"type": "public-key", "alg": algorithm} for algorithm in webauthn.SUPPORTED_ALGORITHMS
        ],
        "timeout": DEFAULT_TIMEOUT_MILLISECONDS,
        "attestation": "none",
        "excludeCredentials": [],
        "authenticatorSelection": {
            "residentKey": "required",
            "requireResidentKey": True,
            "userVerification": "required",
        },
    }


def register(database: sqlite3.Connection, config: Config, body: bytes, now: int) -> dict:
    credential = credential_from(body)
    response = credential.get("response")
    if not isinstance(response, dict):
        raise RequestError("400 Bad Request", "The credential response is missing.")
    client_data_json = webauthn.b64url_decode(response.get("clientDataJSON", ""))
    attestation_object = webauthn.b64url_decode(response.get("attestationObject", ""))
    challenge_text = named_challenge(client_data_json)
    row = database.execute(
        "SELECT name, user_handle FROM pending WHERE challenge = ? AND kind = ?",
        (challenge_text, CHALLENGE_KIND_CREATE),
    ).fetchone()
    if row is None:
        raise RequestError("400 Bad Request", "The challenge is unknown or already used.")
    database.execute("DELETE FROM pending WHERE challenge = ?", (challenge_text,))
    registration = webauthn.verify_registration(
        client_data_json,
        attestation_object,
        challenge=webauthn.b64url_decode(challenge_text),
        origin=config.origin,
        rp_id=config.rp_id,
    )
    if registration.algorithm not in webauthn.SUPPORTED_ALGORITHMS:
        raise RequestError("400 Bad Request", "The credential names an unsupported algorithm.")
    cose_key = credential_cose_key(attestation_object)
    database.execute(
        "INSERT OR REPLACE INTO credentials "
        "(credential_id, name, user_handle, cose_key, algorithm, sign_count, created) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            registration.credential_id,
            row["name"],
            row["user_handle"],
            cose_key,
            registration.algorithm,
            registration.sign_count,
            now,
        ),
    )
    database.commit()
    return {"ok": True, "name": row["name"], "token": issue_token(session_key(config.key), registration.credential_id, now)}


def credential_cose_key(attestation_object: bytes) -> bytes:
    """The COSE public key bytes the attestation carried, kept as sent."""
    _fmt, _statement, auth_data = webauthn.parse_attestation_object(attestation_object)
    parsed = webauthn.parse_authenticator_data(auth_data)
    if parsed.credential_public_key_raw is None:
        raise RequestError("400 Bad Request", "The attestation carries no credential key.")
    return parsed.credential_public_key_raw


def named_challenge(client_data_json: bytes) -> str:
    """The canonical base64url form of the challenge the client data names."""
    client_data = webauthn.parse_client_data(client_data_json)
    challenge_text = client_data.get("challenge")
    if not isinstance(challenge_text, str):
        raise RequestError("400 Bad Request", "The client data names no challenge.")
    return webauthn.b64url_encode(webauthn.b64url_decode(challenge_text))


def stored_credential(database: sqlite3.Connection, credential_id: bytes):
    row = database.execute(
        "SELECT credential_id, name, cose_key, algorithm, sign_count FROM credentials "
        "WHERE credential_id = ?",
        (credential_id,),
    ).fetchone()
    if row is None:
        raise RequestError("404 Not Found", "The credential is unknown to this relying party.")
    cose = webauthn.decode_cbor(row["cose_key"])
    if not isinstance(cose, dict):
        raise RequestError("500 Internal Server Error", "The stored credential key is invalid.")
    return Credential(
        credential_id=row["credential_id"],
        name=row["name"],
        public_key=webauthn.public_key_from_cose(cose),
        algorithm=row["algorithm"],
        sign_count=row["sign_count"],
    )


@dataclass(frozen=True)
class Credential:
    credential_id: bytes
    name: str
    public_key: object
    algorithm: int
    sign_count: int


def assertion_options(database: sqlite3.Connection, config: Config, now: int) -> dict:
    challenge = secrets.token_bytes(webauthn.RP_ID_HASH_LENGTH)
    challenge_text = webauthn.b64url_encode(challenge)
    database.execute(
        "INSERT INTO pending (challenge, kind, name, user_handle, created) VALUES (?, ?, ?, ?, ?)",
        (challenge_text, CHALLENGE_KIND_GET, "", b"", now),
    )
    database.commit()
    return {
        "challenge": challenge_text,
        "rpId": config.rp_id,
        "timeout": DEFAULT_TIMEOUT_MILLISECONDS,
        "userVerification": "required",
        "allowCredentials": [],
    }


def sign_in(database: sqlite3.Connection, config: Config, body: bytes, now: int) -> dict:
    credential = credential_from(body)
    response = credential.get("response")
    if not isinstance(response, dict):
        raise RequestError("400 Bad Request", "The credential response is missing.")
    credential_id = webauthn.b64url_decode(str(credential.get("rawId") or credential.get("id") or ""))
    stored = stored_credential(database, credential_id)
    client_data_json = webauthn.b64url_decode(response.get("clientDataJSON", ""))
    authenticator_data = webauthn.b64url_decode(response.get("authenticatorData", ""))
    signature = webauthn.b64url_decode(response.get("signature", ""))
    challenge_text = named_challenge(client_data_json)
    issued = database.execute(
        "SELECT 1 FROM pending WHERE challenge = ? AND kind = ?",
        (challenge_text, CHALLENGE_KIND_GET),
    ).fetchone()
    if issued is None:
        raise RequestError("400 Bad Request", "The challenge is unknown or already used.")
    database.execute("DELETE FROM pending WHERE challenge = ?", (challenge_text,))
    assertion = webauthn.verify_assertion(
        client_data_json,
        authenticator_data,
        signature,
        stored,
        challenge=webauthn.b64url_decode(challenge_text),
        origin=config.origin,
        rp_id=config.rp_id,
    )
    database.execute(
        "UPDATE credentials SET sign_count = ? WHERE credential_id = ?",
        (max(assertion.sign_count, stored.sign_count), credential_id),
    )
    database.commit()
    return {"ok": True, "name": stored.name, "token": issue_token(session_key(config.key), credential_id, now)}


def publish(database: sqlite3.Connection, config: Config, body: bytes, now: int) -> None:
    form = read_form(body)
    credential_id = read_token(session_key(config.key), form.get("token", ""), now)
    message = " ".join(form.get("message", "").split("\n"))
    message = message.strip()
    if not message:
        raise RequestError("400 Bad Request", "The message is empty.")
    record = database.execute("SELECT name FROM credentials WHERE credential_id = ?", (credential_id,)).fetchone()
    if record is None:
        raise RequestError("401 Unauthorized", "The session names an unknown credential.")
    database.execute(
        "INSERT INTO entries (name, message, created) VALUES (?, ?, ?)",
        (record["name"], message[:MAX_MESSAGE_CHARS], now),
    )
    database.commit()


def render_entries(database: sqlite3.Connection) -> str:
    rows = database.execute(
        "SELECT name, message, created FROM entries ORDER BY id DESC LIMIT ?",
        (DISPLAY_LIMIT,),
    ).fetchall()
    if not rows:
        return "<p class=empty>No messages yet. Be the first.</p>"
    cards = []
    for row in rows:
        stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(row["created"]))
        cards.append(
            "<article class=entry>"
            f"<p>{html.escape(row['message'])}</p>"
            f"<footer>{html.escape(row['name'])} &middot; {stamp}</footer>"
            "</article>"
        )
    return "".join(cards)


def notices(query: str) -> str:
    wanted = {"posted": "Message published.", "denied": "That ceremony did not verify."}
    for key, text in wanted.items():
        if f"{key}=1" in query.split("&"):
            return f"<p class=notice role=status>{html.escape(text)}</p>"
    return ""


def index_page(database: sqlite3.Connection, query: str) -> str:
    entries = render_entries(database)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Passkey guestbook &middot; RefineID</title>
<link rel="stylesheet" href="/static/style.css">
<script src="/static/app.js" defer></script>
</head>
<body>
<main>
<h1>Passkey guestbook</h1>
<p class="lede">Sign in with a passkey and leave a message. Card-backed passkeys and
platform passkeys reach the same check: this server verifies the challenge,
the origin, the relying party identifier, user verification and the signature.</p>
{notices(query)}
<p id="status" class="status" role="status"></p>
<section class="actions">
<label for="name">Name for a new passkey</label>
<input id="name" name="name" maxlength="60" autocomplete="nickname">
<button type="button" id="create">Create a passkey</button>
<button type="button" id="signin">Sign in with a passkey</button>
</section>
<form class="compose" method="post" action="/guestbook" id="compose" hidden>
<label for="message">Sign the guestbook</label>
<textarea id="message" name="message" maxlength="280" required></textarea>
<input type="hidden" name="token" id="token">
<button type="submit">Publish</button>
</form>
<section class="entries">
<h2>Recent messages</h2>
{entries}
</section>
<p class="footer">The accepted algorithms are ES384 for the FINEID card and ES256,
RS256 and EdDSA for platform passkeys. <a href="https://www.refineid.fi/passkey/">Why this exists</a></p>
</main>
</body>
</html>"""


def static_file(name: str) -> tuple[str, bytes]:
    candidate = (STATIC_DIR / name).resolve()
    if STATIC_DIR.resolve() not in candidate.parents or not candidate.is_file():
        raise RequestError("404 Not Found", "Not found.")
    content_type = CONTENT_TYPES.get(candidate.suffix, "application/octet-stream")
    return content_type, candidate.read_bytes()


def application(
    environ: dict[str, str],
    body: bytes,
    config: Config | None = None,
    now: int | None = None,
) -> tuple[str, list[tuple[str, str]], bytes]:
    """Handle one request and return its status, headers and body."""
    config = config or Config.from_environment(environ)
    now = int(time.time()) if now is None else now
    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = environ.get("PATH_INFO", "/") or "/"
    query = environ.get("QUERY_STRING", "")
    headers = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store")]
    try:
        with closing(connect(config.database)) as database:
            if method == "GET" and path in ("/", "/index.html"):
                prune(database, now)
                return "200 OK", headers, index_page(database, query).encode("utf-8")
            if method == "GET" and path.startswith("/static/"):
                content_type, content = static_file(path[len("/static/") :])
                return "200 OK", [("Content-Type", content_type), ("Cache-Control", "max-age=300")], content
            if method == "GET" and path == "/health":
                return "200 OK", [("Content-Type", "text/plain; charset=utf-8")], b"ok\n"
            if method != "POST":
                raise RequestError("405 Method Not Allowed", "Use GET or POST.")
            prune(database, now)
            if path == "/api/register/options":
                return json_response(registration_options(database, config, body, now))
            if path == "/api/register/verify":
                return json_response(register(database, config, body, now))
            if path == "/api/signin/options":
                return json_response(assertion_options(database, config, now))
            if path == "/api/signin/verify":
                return json_response(sign_in(database, config, body, now))
            if path == "/guestbook":
                publish(database, config, body, now)
                return "303 See Other", [("Location", "/?posted=1")], b""
            raise RequestError("404 Not Found", "Not found.")
    except webauthn.WebAuthnError as error:
        return json_error("400 Bad Request", str(error))
    except RequestError as error:
        return json_error(error.status, error.message)


def json_response(payload: dict) -> tuple[str, list[tuple[str, str]], bytes]:
    return (
        "200 OK",
        [("Content-Type", "application/json; charset=utf-8"), ("Cache-Control", "no-store")],
        json.dumps(payload).encode("utf-8"),
    )


def json_error(status: str, message: str) -> tuple[str, list[tuple[str, str]], bytes]:
    return (
        status,
        [("Content-Type", "application/json; charset=utf-8"), ("Cache-Control", "no-store")],
        json.dumps({"ok": False, "error": message}).encode("utf-8"),
    )


def emit(status: str, headers: list[tuple[str, str]], body: bytes) -> None:
    """Write a CGI response."""
    out = sys.stdout.buffer
    out.write(f"Status: {status}\r\n".encode("ascii"))
    for name, value in headers:
        out.write(f"{name}: {value}\r\n".encode("ascii"))
    for name, value in (
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        (
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; form-action 'self'; img-src 'self'; "
            "base-uri 'none'; frame-ancestors 'none'",
        ),
    ):
        out.write(f"{name}: {value}\r\n".encode("ascii"))
    out.write(b"\r\n")
    out.write(body)


def main() -> None:
    try:
        length = int(os.environ.get("CONTENT_LENGTH", "0"))
    except ValueError:
        length = 0
    body = sys.stdin.buffer.read(length) if length > 0 else b""
    emit(*application(dict(os.environ), body))


if __name__ == "__main__":
    main()
