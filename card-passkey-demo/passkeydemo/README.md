# Passkey guestbook

A relying party that accepts card-backed passkeys (ES384, the FINEID
authentication key) and platform passkeys (ES256, RS256, EdDSA). It verifies
each ceremony itself: the challenge it issued, the origin, the relying party
identifier, user presence and user verification, and the signature over the
authenticator data and hashed client data.

The page is served by `passkeydemo.py`, a CGI program. `application()` is the
whole request handler, so the development server and the tests drive the same
code.

## Run locally

Browsers treat `http://localhost` as a secure context, so a local run needs no
certificate:

```sh
python3 -m venv .venv
.venv/bin/pip install cryptography pytest
.venv/bin/python devserver.py --port 8080
```

Open <http://localhost:8080/>. The server prints the origin and relying party
identifier it uses; both default to `localhost`.

## Test

```sh
.venv/bin/python -m pytest tests
```

The tests build synthetic authenticator responses with the same constants the
verifier uses, cover every accepted algorithm, and drive registration, sign-in
and publishing a message through `application()`.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `PASSKEYDEMO_ORIGIN` | `https://passkeydemo.refineid.fi` | The exact origin client data must name |
| `PASSKEYDEMO_RP_ID` | `passkeydemo.refineid.fi` | The relying party identifier, a suffix of the origin's host |
| `PASSKEYDEMO_DB` | `data/passkeydemo.sqlite3` | Where credentials and messages live |
| `PASSKEYDEMO_KEY` | `data/passkeydemo.key` | The HMAC key for the short-lived session token, created once with mode 600 |

## Files

- `passkeydemo.py` - the CGI entry point and the request handler.
- `webauthn.py` - CBOR, COSE keys and signature verification.
- `static/app.js` - the browser half of the ceremony.
- `static/style.css` - the page style.
- `devserver.py` - a local HTTP server for development.
- `tests/` - synthetic ceremonies and the application tests.

## Data kept

A credential record holds the credential identifier, the COSE public key, the
algorithm, the signature counter, the user handle and the name the holder typed.
The private key never leaves the card or platform, and no PIN is received,
stored or logged here. A message record holds the name and the message.

Deployment is described in `doc/passkey-demo.md`.
