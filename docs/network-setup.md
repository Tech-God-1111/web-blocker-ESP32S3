# Event network deployment

## Intended topology

~~~text
Authorized school Ethernet handoff
              |
         TP-Link WAN
       (Router Mode / NAT)
              |
       Event LAN and Wi-Fi
          /         \
   Student devices  ESP32-S3
                    DNS UDP/53
~~~

This controls only devices connected behind this TP-Link router. Devices connected directly to the school's core switches or other access points are outside this network path.

## Preparation

1. Obtain explicit school IT approval for the Ethernet handoff, downstream router, DNS filtering, and event policy.
2. Ask IT whether the handoff permits a downstream NAT router and whether WAN uses DHCP, static addressing, or authentication.
3. Ask IT which private subnets are already in use. Select a non-overlapping event subnet.
4. Keep the event LAN isolated from school internal resources unless IT explicitly authorizes access.
5. Agree on a rollback and emergency-disable procedure.

## TP-Link setup

Menu names vary by model and firmware.

1. Select Wireless Router / Router Mode, not Access Point Mode.
2. Connect the authorized school Ethernet handoff to the TP-Link WAN/Internet port.
3. Configure WAN exactly as IT instructs.
4. Set a unique event LAN, for example 192.168.50.1/24.
5. Reserve 192.168.50.2 for the ESP32 and exclude it from the DHCP pool.
6. Set the DHCP DNS option to 192.168.50.2, if supported by the router.
7. Connect event participants only to this router's LAN/Wi-Fi.

If the router cannot advertise a custom DNS server, ask IT to configure an approved DHCP/DNS policy or provide a suitable gateway. Do not change production school DHCP settings independently.

## DNS bypass limitations

DNS filtering does not guarantee complete access prevention. Cached DNS answers, hard-coded resolvers, DNS-over-HTTPS, DNS-over-TLS, VPNs, proxies, and cellular data can bypass it. Gateway firewall rules and managed endpoint policies are needed for stronger enforcement. The ESP32 is a DNS filter, not a high-throughput firewall.

## Test and rollback

- Test one laptop and one phone first.
- Confirm approved educational sites work.
- Confirm a test domain on the blocklist resolves to the sink address.
- Confirm the dashboard is password-protected and reachable only from the event LAN.
- Test router and ESP32 restarts.
- Confirm disabling filtering restores normal DNS resolution.
- Keep the original router settings documented; disconnect the event router and restore approved settings if school services are affected.

Never connect this prototype inline with or reconfigure the school's production LAN without explicit IT direction.
