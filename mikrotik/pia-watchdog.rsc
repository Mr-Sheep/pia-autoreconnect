:local wgIf "pia"
:local maxAge 3m

:local reason ""
:if ([:len [/interface/wireguard/find name=$wgIf disabled=no]] > 0) do={
    :local found false
    :local hs ""
    :foreach p in=[/interface/wireguard/peers/find interface=$wgIf] do={
        :set found true
        :set hs [/interface/wireguard/peers/get $p last-handshake]
    }
    :if (!$found) do={
        :set reason "no peer on $wgIf"
    } else={
        :if ([:len [:tostr $hs]] = 0) do={
            :set reason "no handshake yet"
        } else={
            :if ([:totime $hs] > $maxAge) do={ :set reason "last handshake $hs ago" }
        }
    }
}

:if ($reason != "" && [:len [/system/script/job/find script="pia-connect"]] = 0) do={
    :log warning "pia-watchdog: reconnecting: $reason"
    /system/script/run pia-connect
}
