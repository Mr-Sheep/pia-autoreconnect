:local piaUser "p0123456"
:local piaPass "xxx"
:local region "us_atlanta"
:local wgIf "pia"

:log info "pia-connect: connecting to $region"

:if ([:len [/interface/wireguard/find name=$wgIf]] = 0) do={
    :error "pia-connect: interface $wgIf missing, run setup.rsc"
}

:local body ("username=" . [:convert to=url $piaUser] . "&password=" . [:convert to=url $piaPass])
:local tokenReply [/tool/fetch url="https://www.privateinternetaccess.com/api/client/v2/token" \
    http-method=post http-data=$body \
    http-header-field="Content-Type: application/x-www-form-urlencoded" \
    check-certificate=yes output=user as-value]
:local token ([:deserialize from=json value=($tokenReply->"data")]->"token")
:if ([:len $token] = 0) do={
    :error "pia-connect: no token in PIA's reply"
}

# The server list (~180 KB) exceeds fetch's 64 KB in-memory limit, so it goes
# through a file read in 32 KB chunks.
:local listFile "pia-servers.txt"
/tool/fetch url="https://serverlist.piaservers.net/vpninfo/servers/v6" \
    check-certificate=yes dst-path=$listFile
:local size [/file/get $listFile size]
:local raw ""
:for off from=0 to=($size - 1) step=32768 do={
    :set raw ($raw . ([/file/read file=$listFile offset=$off chunk-size=32768 as-value]->"data"))
}
/file/remove [find name=$listFile]

# Line 1 is the JSON, line 2 is a signature.
:local regions ([:deserialize from=json value=[:pick $raw 0 [:find $raw "\n"]]]->"regions")
:local wgServers ""
:foreach r in=$regions do={
    :if (($r->"id") = $region) do={ :set wgServers ($r->"servers"->"wg") }
}
:if ([:len $wgServers] = 0) do={
    :error "pia-connect: no WireGuard servers listed for $region"
}

:local pubKey [/interface/wireguard/get [find name=$wgIf] public-key]

:local done false
:foreach s in=$wgServers do={
    :if (!$done) do={
        :local ip ($s->"ip")
        :local cn ($s->"cn")
        :local url ("https://" . $cn . ":1337/addKey?pt=" . [:convert to=url $token])
        :set url ($url . "&pubkey=" . [:convert to=url $pubKey])

        :local reply ""

        /ip/dns/static/remove [find comment="pia-temporary-dns"]
        /ip/dns/static/add name=$cn address=$ip comment="pia-temporary-dns"

        :do {
            :local r [/tool/fetch url=$url check-certificate=yes output=user as-value]
            :set reply [:deserialize from=json value=($r->"data")]
        } on-error={
            :log warning "pia-connect: addKey failed on $cn ($ip)"
        }

        /ip/dns/static/remove [find comment="pia-temporary-dns"]

        :if ([:typeof $reply] = "array") do={
            :local status ($reply->"status")
            :if ($status = "OK") do={
                :local peerIp ($reply->"peer_ip")
                :if ([:len [:find $peerIp "/"]] = 0) do={ :set peerIp ($peerIp . "/32") }

                /interface/wireguard/peers/remove [find interface=$wgIf]
                /interface/wireguard/peers/add interface=$wgIf \
                    public-key=($reply->"server_key") \
                    endpoint-address=$ip endpoint-port=($reply->"server_port") \
                    allowed-address=0.0.0.0/0 persistent-keepalive=25s \
                    comment="pia $region $cn"
                /ip/address/remove [find interface=$wgIf]
                /ip/address/add interface=$wgIf address=$peerIp comment="pia"

                :log info "pia-connect: connected to $cn ($ip) as $peerIp"
                :set done true
            } else={
                :log warning "pia-connect: $cn answered status $status"
            }
        }
    }
}
:if (!$done) do={
    :error "pia-connect: no $region server accepted the key"
}
