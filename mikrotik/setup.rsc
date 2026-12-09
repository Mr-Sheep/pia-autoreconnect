/certificate/import file-name=ca.rsa.4096.crt passphrase="" name=pia-ca

/interface/wireguard/add name=pia mtu=1420 listen-port=51821 comment="PIA, managed by pia-connect"

/system/script/add name=pia-connect policy=read,write,test \
    source=[/file/get "pia-connect.rsc" contents]
/system/script/add name=pia-watchdog policy=read,write,test \
    source=[/file/get "pia-watchdog.rsc" contents]
/system/scheduler/add name=pia-watchdog interval=2m start-time=startup \
    policy=read,write,test on-event="/system/script/run pia-watchdog"

