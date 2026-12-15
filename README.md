# Network Guardian — ESP32-S3

An authorized event-network DNS filtering appliance for ESP32-S3.

## Scope

The ESP32 joins the **separate LAN behind your TP-Link router** and provides DNS filtering. The TP-Link remains responsible for WAN routing, NAT, DHCP, and firewall enforcement. This only governs clients routed through that event router. It cannot silently filter devices directly attached to the school's other switches or access points; upstream deployment requires school IT approval.

DNS filtering is not a complete firewall. VPNs, mobile data, encrypted DNS, hard-coded resolvers, and cached answers can bypass it unless the gateway and managed endpoints are configured by IT.

## Hardware

- ESP32-S3 N16R8
- TP-Link router in Router Mode (not AP Mode)
- Authorized school Ethernet handoff to the TP-Link WAN port

## Build with PlatformIO

1. Install VS Code and PlatformIO IDE.
2. Clone this repository.
3. Copy include/secrets.example.h to include/secrets.h and edit it.
4. Reserve the ESP32 IP on the TP-Link LAN and keep it outside the DHCP pool.
5. Build and upload.

~~~powershell
git clone https://github.com/Tech-God-1111/web-blocker-ESP32S3.git
cd web-blocker-ESP32S3
Copy-Item include/secrets.example.h include/secrets.h
pio run
pio run --target upload
pio device monitor
~~~

## Network

See docs/network-setup.md. Configure the event router's DHCP DNS option to advertise the ESP32 address. If the TP-Link cannot do this, ask IT for an approved gateway/DHCP configuration; do not alter the school's production DHCP yourself.

## Dashboard

Open http://ESP32-IP/ from the event LAN. Authenticate as user admin with the password set in secrets.h. The dashboard provides filter enable/disable, domain add/remove, and aggregate counters. No per-student browsing history is stored.

## Security

Change the example admin password. Keep management LAN-only and never expose it to WAN. Test on an isolated spare network before the event and agree on a rollback plan with school IT.

## Roadmap

- [x] Initial ESP32-S3 firmware scaffold
- [x] UDP DNS filtering and upstream forwarding
- [x] Persistent domain list and authenticated dashboard API
- [ ] DNS packet unit tests and soak testing
- [ ] TP-Link model-specific DHCP setup
- [ ] Gateway firewall enforcement and bypass-resistance testing
