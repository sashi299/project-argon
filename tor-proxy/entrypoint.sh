#!/bin/sh
set -eu
: "${TOR_CONTROL_PASSWORD:?TOR_CONTROL_PASSWORD must be set}"
HASHED=$(tor --hash-password "$TOR_CONTROL_PASSWORD" | tail -n 1)
cp /etc/tor/torrc.template /tmp/torrc
echo "HashedControlPassword $HASHED" >> /tmp/torrc
exec tor -f /tmp/torrc
