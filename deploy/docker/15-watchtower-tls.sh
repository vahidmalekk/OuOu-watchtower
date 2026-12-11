#!/bin/sh
# Sets up HTTPS for the web interface before nginx starts.
#
#   WATCHTOWER_TLS=selfsigned (default)  serve HTTPS on 8443. A certificate found in /etc/watchtower-tls
#                                        (fullchain.pem and privkey.pem) is used; otherwise a self-signed
#                                        one is created once and kept in the "tls" volume.
#   WATCHTOWER_TLS=off                   plain HTTP only (behind a TLS proxy of your own, or on loopback).
#   WATCHTOWER_TLS_NAMES                 names and addresses for the self-signed certificate, comma separated.
#   WATCHTOWER_TLS_PORT                  the port HTTPS is published on (for the redirect from HTTP).
#   WATCHTOWER_TLS_REDIRECT=false        keep serving plain HTTP as well instead of redirecting it.
set -eu

out=/tmp/watchtower
mkdir -p "$out"
rm -f "$out"/server-*.conf "$out"/redirect-*.inc

mode=${WATCHTOWER_TLS:-selfsigned}
if [ "$mode" = "off" ]; then
    echo "watchtower-tls: TLS is off; serving plain HTTP only"
    exit 0
fi

own=/etc/watchtower-tls
store=/var/lib/watchtower-tls
if [ -r "$own/fullchain.pem" ] && [ -r "$own/privkey.pem" ]; then
    cert="$own/fullchain.pem"
    key="$own/privkey.pem"
    echo "watchtower-tls: using the certificate in $own"
else
    if [ -e "$own/fullchain.pem" ] || [ -e "$own/privkey.pem" ]; then
        echo "watchtower-tls: a certificate file in $own is missing or cannot be read by this user (uid $(id -u)); using a self-signed certificate instead" >&2
    fi
    if ! [ -w "$store" ]; then
        store=/tmp/watchtower-selfsigned
        mkdir -p "$store"
        echo "watchtower-tls: the certificate volume is not writable; the self-signed certificate will change at every start" >&2
    fi
    cert="$store/selfsigned.crt"
    key="$store/selfsigned.key"
    # Names: what was configured, the host of the public URL, and localhost. Only plain host
    # characters are accepted, since the list ends up in an openssl argument.
    names="${WATCHTOWER_TLS_NAMES:-}"
    url_host=$(printf '%s' "${WATCHTOWER_PUBLIC_URL:-}" | sed -n 's|^[a-z]*://\([^/:]*\).*$|\1|p')
    names="$names,$url_host,localhost,127.0.0.1"
    san=""
    for n in $(printf '%s' "$names" | tr ',' ' '); do
        case "$n" in
            *[!A-Za-z0-9.:-]*|"") continue ;;
        esac
        if printf '%s' "$n" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$|:'; then
            entry="IP:$n"
        else
            entry="DNS:$n"
        fi
        case ",$san," in
            *",$entry,"*) ;;
            *) san="${san:+$san,}$entry" ;;
        esac
    done
    # A new certificate when there is none, when the names changed, or within 30 days of its end.
    if ! [ -s "$cert" ] || ! [ -s "$key" ] || [ "$(cat "$store/names" 2>/dev/null || true)" != "$san" ] ||
        ! openssl x509 -checkend 2592000 -noout -in "$cert" >/dev/null 2>&1; then
        echo "watchtower-tls: creating a self-signed certificate for $san"
        umask 077
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 397 \
            -subj "/CN=Watchtower (self-signed)" -addext "subjectAltName=$san" \
            -keyout "$key.new" -out "$cert.new" >/dev/null 2>&1
        mv "$key.new" "$key"
        mv "$cert.new" "$cert"
        printf '%s' "$san" > "$store/names"
    fi
    echo "watchtower-tls: self-signed certificate, SHA-256 fingerprint: $(openssl x509 -noout -fingerprint -sha256 -in "$cert" | cut -d= -f2)"
fi

{
    echo "server {"
    echo "    listen 8443 ssl;"
    echo "    listen [::]:8443 ssl;"
    echo "    http2 on;"
    echo "    server_name _;"
    echo "    ssl_certificate     $cert;"
    echo "    ssl_certificate_key $key;"
    echo "    ssl_protocols TLSv1.2 TLSv1.3;"
    echo "    ssl_session_cache shared:watchtower:5m;"
    echo "    ssl_session_timeout 1h;"
    echo "    include /etc/nginx/watchtower-site.conf;"
    echo "}"
} > "$out/server-tls.conf"

if [ "${WATCHTOWER_TLS_REDIRECT:-true}" != "false" ]; then
    port=${WATCHTOWER_TLS_PORT:-8443}
    case "$port" in
        *[!0-9]*|"") port=8443 ;;
    esac
    suffix=":$port"
    [ "$port" = "443" ] && suffix=""
    {
        echo 'if ($request_uri != "/nginx-health") {'
        echo "    return 308 https://\$host$suffix\$request_uri;"
        echo '}'
    } > "$out/redirect-https.inc"
fi
