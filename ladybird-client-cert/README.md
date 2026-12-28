# Ladybird macOS CryptoTokenKit and Keychain client-certificate patches

Snapshot of the generic macOS TLS client-certificate patch series for
[Ladybird](https://github.com/LadybirdBrowser/ladybird), licensed under
`BSD-2-Clause` (matching Ladybird).

Live fork branch:
[`petri-koistinen-refineid/ladybird` (`client-certificates`)](https://github.com/petri-koistinen-refineid/ladybird/tree/client-certificates).

## What it does

- **UI/Qt (`0001`):** Enumerates identities from `kSecAttrAccessGroupToken`
  (smart cards and persistent CryptoTokenKit tokens) and the default macOS
  Keychain via `Security.framework`, filters by validity, key usage, and
  server `CertificateRequest` CA DNs before touching private keys, presents
  a themed `CardDialog` picker, and runs an out-of-process RSA/ECDSA signing
  worker over a Unix `socketpair`.
- **IPC (`0002`):** Adds asynchronous `select_client_certificate` plumbing
  across `RequestServerControlClient`, `LibWebView`, `HubClient`, and `UI/Qt`
  so the sandboxed `ladybird-net` process keeps its Seatbelt sandbox intact.
- **RequestServer (`0003`):** Registers an in-process OpenSSL 3 provider
  (`ladybird-client-cert`) implementing `RSA` and `EC` `KEYMGMT` and
  `SIGNATURE` over the Unix socket returned by the UI process, enables
  `SSL_CTX_set_cert_cb` and post-handshake authentication, handles TLS 1.2
  renegotiation over pooled keep-alive connections, and adds 5 OpenSSL 3
  mTLS unit tests.

## Upstream base

- Repository: `https://github.com/LadybirdBrowser/ladybird`
- Base commit: `ee9b92707d6`

## Applying and building

```sh
git clone https://github.com/LadybirdBrowser/ladybird.git
cd ladybird
git checkout -b client-certificates ee9b92707d6
git am /path/to/hack/ladybird-client-cert/patches/*.patch
```

On macOS with Homebrew GNU `make` and `ninja`:

```sh
PATH="/opt/homebrew/opt/make/libexec/gnubin:$PATH" ./Meta/ladybird.py build
ninja -C Build/release sign_ladybird_bundle
ctest --test-dir Build/release -R "Rust/requestserver_service/lib-requestserver_service" --output-on-failure
open Build/release/bin/Ladybird.app
```
