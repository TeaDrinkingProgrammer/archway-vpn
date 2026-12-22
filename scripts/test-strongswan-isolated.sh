#!/usr/bin/env bash
# Load the application's generated VICI message, without initiating any SA.
set -euo pipefail
if [[ $# != 1 ]]; then
    echo "Usage: $0 /absolute/path/to/archway-test-binary" >&2
    exit 2
fi
exec bwrap --unshare-all --die-with-parent --ro-bind / / \
    --tmpfs /run --tmpfs /tmp --proc /proc --dev /dev \
    --uid 0 --gid 0 --cap-add CAP_NET_ADMIN --setenv ARCHWAY_ISOLATED_TEST 1 \
    /bin/bash -s -- "$1" <<'INNER'
set -euo pipefail
mkdir /run/archway-vpn
cat > /tmp/strongswan.conf <<'CONF'
charon-systemd {
    load = random nonce openssl kernel-netlink socket-default vici eap-identity eap-mschapv2 eap-gtc eap-md5
    port = 0
    port_nat_t = 0
    install_routes = no
    install_virtual_ip = no
    journal { default = -1 }
    filelog {
        stderr { default = 1 }
    }
    plugins {
        vici { socket = unix:///run/archway-vpn/charon.vici }
    }
}
CONF
export STRONGSWAN_CONF=/tmp/strongswan.conf
/usr/bin/charon-systemd > /tmp/charon.log 2>&1 &
daemon_pid=$!
trap 'kill "$daemon_pid" 2>/dev/null || true; wait "$daemon_pid" 2>/dev/null || true; cat /tmp/charon.log' EXIT
for ((attempt=0; attempt<100; attempt++)); do
    if [[ -S /run/archway-vpn/charon.vici ]] && swanctl --stats --uri unix:///run/archway-vpn/charon.vici >/dev/null 2>&1; then break; fi
    kill -0 "$daemon_pid"
    sleep 0.05
done
"$1" --ignored --exact charon::tests::isolated_strongswan_load_target --nocapture
swanctl --list-algs --uri unix:///run/archway-vpn/charon.vici | tee /tmp/algorithms
for algorithm in AES_CBC HMAC_SHA2_256_128 PRF_HMAC_SHA2_256 KDF_PRF KDF_PRF_PLUS MODP_8192 ECP_384; do
    grep -Fq "$algorithm[openssl]" /tmp/algorithms
done
swanctl --list-conns --uri unix:///run/archway-vpn/charon.vici
swanctl --list-sas --uri unix:///run/archway-vpn/charon.vici > /tmp/sas
test ! -s /tmp/sas
INNER
