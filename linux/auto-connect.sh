#!/usr/bin/bash

PREFERRED_REGION=us_atlanta
PIA_USER=p0123456
PIA_PASS=xxx

selectedRegion=$PREFERRED_REGION

serverlist_url='https://serverlist.piaservers.net/vpninfo/servers/v6'

all_region_data=$(curl -s "$serverlist_url" | head -1)

get_selected_region_data() {
    regionData="$(echo "$all_region_data" |
        jq --arg REGION_ID "$selectedRegion" -r \
            '.regions[] | select(.id==$REGION_ID)')"
}

get_selected_region_data

WG_SERVER_IP=$(echo "$regionData" | jq -r '.servers.wg[0].ip')
WG_HOSTNAME=$(echo "$regionData" | jq -r '.servers.wg[0].cn')

generateTokenResponse=$(curl -s --location --request POST \
    'https://www.privateinternetaccess.com/api/client/v2/token' \
    --form "username=$PIA_USER" \
    --form "password=$PIA_PASS")
token=$(echo "$generateTokenResponse" | jq -r '.token')
if [[ -z $token || $token == "null" ]]; then
    echo >&2 "Could not get a PIA token (check PIA_USER/PIA_PASS). Response: $generateTokenResponse"
    exit 1
fi
PIA_TOKEN=$token

export PIA_TOKEN

privKey=$(wg genkey)
export privKey
pubKey=$(echo "$privKey" | wg pubkey)
export pubKey
CA_CERT=${1:?usage: auto-connect.sh <path to ca.rsa.4096.crt>}
if [[ ! -f $CA_CERT ]]; then
    echo >&2 "Missing CA certificate: $CA_CERT"
    exit 1
fi
if [[ -z $WG_SERVER_IP || $WG_SERVER_IP == "null" ]]; then
    echo >&2 "No WireGuard server found for region $PREFERRED_REGION."
    exit 1
fi
wireguard_json="$(curl -sS -G \
    --connect-to "$WG_HOSTNAME::$WG_SERVER_IP:" \
    --cacert "$CA_CERT" \
    --data-urlencode "pt=${PIA_TOKEN}" \
    --data-urlencode "pubkey=$pubKey" \
    "https://${WG_HOSTNAME}:1337/addKey")"

export wireguard_json

if [[ $(echo "$wireguard_json" | jq -r '.status') != "OK" ]]; then
    echo >&2 "Server did not return OK. Response: $wireguard_json"
    exit 1
fi

wg-quick down pia

mkdir -p /etc/wireguard

echo "
[Interface]
Address = $(echo "$wireguard_json" | jq -r '.peer_ip')
PrivateKey = $privKey
Table = off
[Peer]
PersistentKeepalive = 25
PublicKey = $(echo "$wireguard_json" | jq -r '.server_key')
AllowedIPs = 0.0.0.0/0
Endpoint = ${WG_SERVER_IP}:$(echo "$wireguard_json" | jq -r '.server_port')
" >/etc/wireguard/pia.conf || exit 1

wg-quick up pia
