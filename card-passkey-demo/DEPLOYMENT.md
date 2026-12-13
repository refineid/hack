# The passkey page and demo

`https://www.refineid.fi/passkey/` explains why a card-backed passkey answers
only the relying parties that request its algorithm.
`https://passkeydemo.refineid.fi/` is a relying party that does: a guestbook
accepting ES384 (the FINEID authentication key) and ES256, RS256 and EdDSA
(platform passkeys).

The page source is `www/passkey/index.html`. The relying party source is
`packaging/passkeydemo/`, with its own README for local runs and tests.

## What the relying party verifies

- The challenge it issued, stored once and deleted when a ceremony uses it.
- The origin in the client data, matched against `PASSKEYDEMO_ORIGIN`.
- The relying party identifier hash in the authenticator data, against
  `PASSKEYDEMO_RP_ID`.
- The user-present and user-verified flags; user verification is required,
  because a card-backed credential is unlocked by a PIN.
- The signature over the authenticator data and the SHA-256 of the client data.
- The signature counter, which must advance when the authenticator reports one.

Attestation is `none`: the relying party learns the credential's public key and
nothing about the card's certificate, and it does not make trust decisions on
attestation. No PIN reaches the server, and nothing here logs one.

## Host

The demo runs as its own virtual host with suEXEC, like the card guestbook, so
the CGI program and its data belong to an unprivileged account and the
certificate material stays root-owned.

```sh
groupadd --system passkeydemo
useradd --system --gid passkeydemo --home-dir /home/passkeydemo --shell /usr/sbin/nologin passkeydemo
install -d -o root -g root -m 755 /home/passkeydemo
install -d -o passkeydemo -g passkeydemo -m 700 /home/passkeydemo/data
install -d -o passkeydemo -g passkeydemo -m 755 /home/passkeydemo/app /home/passkeydemo/app/static /home/passkeydemo/cgi-bin
apt-get install -y python3.13-venv
python3 -m venv /home/passkeydemo/venv
/home/passkeydemo/venv/bin/pip install cryptography
```

The base image carries Python without `ensurepip`, so `python3.13-venv` comes
first. The CGI program runs under that interpreter, which carries
`cryptography` for the signature checks; the system Python is not modified.

`passkeydemo.py` resolves `static/` beside itself, so the program, `webauthn.py`
and `static/` live together outside the document root:

```sh
install -o passkeydemo -g passkeydemo -m 644 packaging/passkeydemo/passkeydemo.py /home/passkeydemo/app/passkeydemo.py
install -o passkeydemo -g passkeydemo -m 644 packaging/passkeydemo/webauthn.py /home/passkeydemo/app/webauthn.py
install -o passkeydemo -g passkeydemo -m 644 packaging/passkeydemo/static/app.js /home/passkeydemo/app/static/app.js
install -o passkeydemo -g passkeydemo -m 644 packaging/passkeydemo/static/style.css /home/passkeydemo/app/static/style.css
```

The document root holds only the suEXEC target, a wrapper that names the
configuration and the interpreter:

```sh
cat > /home/passkeydemo/cgi-bin/passkeydemo <<'WRAPPER'
#!/bin/sh
# suEXEC scrubs the environment, so the relying party's configuration is set
# here, where the interpreter the CGI runs under reads it.
PASSKEYDEMO_ORIGIN=https://passkeydemo.refineid.fi
PASSKEYDEMO_RP_ID=passkeydemo.refineid.fi
PASSKEYDEMO_DB=/home/passkeydemo/data/passkeydemo.sqlite3
PASSKEYDEMO_KEY=/home/passkeydemo/data/passkeydemo.key
export PASSKEYDEMO_ORIGIN PASSKEYDEMO_RP_ID PASSKEYDEMO_DB PASSKEYDEMO_KEY
exec /home/passkeydemo/venv/bin/python3 /home/passkeydemo/app/passkeydemo.py
WRAPPER
chown passkeydemo:passkeydemo /home/passkeydemo/cgi-bin/passkeydemo
chmod 500 /home/passkeydemo/cgi-bin/passkeydemo
```

`SetEnv` in the virtual host does not reach a suEXEC CGI: the wrapper is where
the configuration lives, and a variable it forgets is a variable the program
never sees.

## suEXEC document root

`hel.daemon.fi` runs Debian's `suexec-custom`, whose configuration file
`/etc/apache2/suexec/www-data` holds one document root for every virtual host on
the server; a second site's CGI outside it is refused with `command not in
docroot`. The file names `/home`, so both `card.refineid.fi` and
`passkeydemo.refineid.fi` sit under it, and its second line, the userdir suffix,
is commented out so that no account's home directory becomes a CGI directory by
default.

`/home` is root-owned and each site's tree belongs to its own uid, so widening
the document root from one home directory to `/home` does not make one site's
files executable on behalf of another. Adding a third suEXEC site means adding
its tree under a home directory, not another document root.

## Virtual host

`/etc/apache2/sites-available/passkeydemo.refineid.fi.conf`:

```apache
<VirtualHost *:443>
    ServerName passkeydemo.refineid.fi
    SuexecUserGroup passkeydemo passkeydemo
    SSLEngine on
    SSLProtocol -all +TLSv1.3
    SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519MLKEM768:secp384r1
    Protocols h2 http/1.1
    # A dedicated certificate whose name set does not overlap an ordinary site
    # on this server, as card.refineid.fi has.
    SSLCertificateFile /var/lib/dehydrated/certs/passkeydemo.refineid.fi/fullchain.pem
    SSLCertificateKeyFile /var/lib/dehydrated/certs/passkeydemo.refineid.fi/privkey.pem

    DocumentRoot /home/passkeydemo/cgi-bin

    # The program owns routing: the request path follows the script as
    # PATH_INFO, so the page, its static assets and the JSON endpoints share
    # one entry point. The target is a wrapper because suEXEC scrubs the
    # environment, so the relying party's configuration is set there.
    ScriptAliasMatch "^(.*)$" "/home/passkeydemo/cgi-bin/passkeydemo$1"

    <Directory /home/passkeydemo/cgi-bin>
        Options +ExecCGI -Indexes
        AllowOverride None
        Require all granted
    </Directory>

    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
    Header always set Referrer-Policy "no-referrer"

    ErrorLog ${APACHE_LOG_DIR}/passkeydemo.refineid.fi-error.log
    CustomLog ${APACHE_LOG_DIR}/passkeydemo.refineid.fi-access.log combined
</VirtualHost>
```

`ScriptAlias` with a directory target, or a `RewriteRule` to the alias, does not
work here: a rewrite resolves to a file name after the alias stage, and the
request reaches the document root as a static file. `ScriptAliasMatch` with the
matched path appended to the script is what leaves `PATH_INFO` set.

```sh
a2ensite passkeydemo.refineid.fi
apache2ctl configtest
systemctl reload apache2
```

The program sets the response security headers itself as well, so a proxy or a
misapplied server header cannot drop them silently.

## DNS and TLS

The name is a record in the `refineid.fi` zone, added as `doc/dns-records.md`
describes, and it carries its own certificate for the reason in that document.
In the same change, the ACME updater is granted the challenge name in
`/etc/bind/named.conf.local`:

```
grant refineid-fi-acme-updater name _acme-challenge.passkeydemo.refineid.fi. TXT;
```

and the name joins `packaging/tls/hel.daemon.fi/dehydrated/domains.txt` and its
copy at `/etc/dehydrated/domains.txt` on the host. `hel` issues with
`dehydrated` over DNS-01, never `certbot` and not the webroot:

```sh
printf 'passkeydemo.refineid.fi\n' > /tmp/domains-line.txt
dehydrated --cron --accept-terms --domains-txt /tmp/domains-line.txt
rm -f /tmp/domains-line.txt
```

The certificate appears as `/var/lib/dehydrated/certs/passkeydemo.refineid.fi/`,
and `passkeydemo.refineid.fi 443` joins
`packaging/tls/oc.daemon.fi/refineid-tls-probe.conf` so the expiry probe covers
it.

## The page

`www/passkey/index.html` is self-contained: its style travels with it, so it
needs no stylesheet from the front page. `script/deploy-website.sh` publishes it
to `/passkey/` and verifies the served bytes over HTTPS, beside the front page
and the policy pages.

## Checking a deployment

```sh
dig +short passkeydemo.refineid.fi A
curl --fail --silent https://passkeydemo.refineid.fi/health
curl --fail --silent https://passkeydemo.refineid.fi/ | grep -c "Passkey guestbook"
curl --fail --silent https://passkeydemo.refineid.fi/static/app.js > /dev/null
curl --fail --silent https://www.refineid.fi/passkey/ | grep -c "Passkeys on a card"
```

The guestbook holds no personal data beyond the name a holder types and the
message. The credential record holds a public key, a user handle and a
signature counter.
