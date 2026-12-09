# PIA Wireguard Autoconnect 

Goal: to use PIA on various devices with manual configs smoooooothly

Supported Platforms/Apps:

- Mikrotik RouterOS (v7.19+)
- Surge (iOS 6.1.0+ / macOS 6.11.0+), see [requirements](https://manual.nssurge.com/tools/http-api.html#profile-sections-ios-610-mac-6110)
- Linux

## How to use

Get `ca.rsa.4096.crt` from [pia-foss/manual-connections](https://github.com/pia-foss/manual-connections/blob/master/ca.rsa.4096.crt). Linux and Mikrotik need it.

Also note:

- `Table = off` is by default set, remove it when needed
- no PIA DNS used, add it if you need it
- it's the year 2026, ipv6 is not disabled via `sysctl`

### Linux

1. Set your username, password, and preferred region in `linux/auto-connect.sh`.

2. Run `linux/auto-connect.sh /path/to/ca.rsa.4096.crt` as root. It registers a new key with PIA and brings up the `pia` WireGuard interface.

3. To reconnect automatically, run `linux/pia-watchdog.sh /path/to/ca.rsa.4096.crt` as root every minute or two (cron or a systemd timer). It re-runs `auto-connect.sh` when the last handshake is older than 3 minutes.

### Mikrotik RouterOS

NOTE: this does not support key rotation, if you do want that, you will need to give the script `sensitive` permission

1. Set `piaUser`, `piaPass` and `region` at the top of `mikrotik/pia-connect.rsc`.

2. Upload `ca.rsa.4096.crt`, `setup.rsc`, `pia-connect.rsc` and `pia-watchdog.rsc` to the router's Files.

3. Run `/import setup.rsc`. It imports the CA, creates the `pia` WireGuard interface, installs both scripts, and schedules the watchdog every 2 minutes.

4. Run `/system/script/run pia-connect` once to connect. The watchdog reconnects when the handshake is older than 3 minutes.

5. Route the traffic you want through the `pia` interface, but keep the main table's default route on your WAN. 

### Surge

NOTE: this script does not support key rotation. The script could derive the public key itself, but that would add an X25519 computation in JavaScript to every run...

1. In `surge/pia-refresh.js`, set `PIA_USER`, `PIA_PASS` and `PUBLIC_KEYS`. For each WireGuard section, get its public key with `echo '<private key from that section>' | wg pubkey`. 

2. Put `pia-refresh.js` next to your Surge profile.

3. Add this line to `[Script]` in your profile. The `argument` maps each WireGuard section name to a PIA region, and the script exits with an error if it is empty:

   ```
   pia-refresh = type=cron, cronexp="*/30 * * * *", script-path=pia-refresh.js, timeout=60, argument="<section-name1>=fr_paris&<section-name1>=nl_amsterdam"
   ```

4. Each section needs a matching `wireguard` line in `[Proxy]` with `section-name=<name>`. The script checks each policy every 10 minutes, and for a broken one it registers the key with a PIA server in that region and rewrites only the `self-ip` and `peer` lines.

## Acknowledgement

- [j00w33/pia-autoconnect-wireguard](https://github.com/j00w33/pia-autoconnect-wireguard): for the original linux script

- [pia-foss/manual-connections](https://github.com/pia-foss/manual-connections)