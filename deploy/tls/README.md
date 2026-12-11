# Your own TLS certificate (optional)

Put `fullchain.pem` (certificate and chain) and `privkey.pem` (private key) here and restart the
frontend: `docker compose up -d --force-recreate frontend`. Both files must be readable by uid 101,
the user the web server runs as, for example `chown 101 privkey.pem && chmod 600 privkey.pem`.

Without these files the web interface uses a self-signed certificate that it creates itself.
The `.pem` files are ignored by git.
