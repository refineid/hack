# Card-backed passkey explainer and demo relying party

Archived copy of the former `https://www.refineid.fi/passkey/` explainer page
and `https://passkeydemo.refineid.fi/` WebAuthn ES384 relying party demo
(originally developed on `refineid/refineid-release#155` and later retired from
production).

- `explainer/index.html` — static explainer describing why a FINEID P-384 card
  can only answer WebAuthn relying parties that offer `ES384`.
- `passkeydemo/` — Python WebAuthn relying party requesting `ES384`, `ES256`,
  `RS256`, and `EdDSA`, including local `devserver.py` and 26 unit tests
  (see `passkeydemo/README.md`).
- `DEPLOYMENT.md` — full host setup record (Apache + suEXEC CGI, Python venv,
  dehydrated TLS certificate, and DNS record) if someone wants to stand it up
  again.
