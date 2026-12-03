# WIFI-NETSOFT

## Current implementation

`app.py` is the first Piso WiFi portal backend. It:

- serves an OpenNDS Forwarding Authentication Service (FAS) customer page with live payment status;
- accepts the OpenNDS secure-level-1 FAS payload and builds the OpenNDS authentication URL after credit is recorded;
- stores payment sessions and admin-configurable time rates for ₱1, ₱5, and ₱10 coins in SQLite;
- records authenticated client IP/MAC addresses and connection times locally, resetting the history when a new record reaches 300;
- tracks accepted coin credits for daily, weekly, and monthly admin totals, and records Piso WiFi application events in a local audit log;
- lets admins generate batches of six-digit, single-use time vouchers, redeemable from the sign-in and session pages without inserting coins;
- applies separate OpenNDS upload and download rate thresholds to each client, configurable in the admin panel;
- provides a customer dashboard to pause/resume or end a session, view per-client traffic rates, and open the admin page;
- offers global Black, White, and static RGB color themes selected from the admin panel and applied across portal, session, and admin pages;
- monitors PA12 coin pulses with `gpiomon` and submits token-protected events to the local payment API;
- includes responsive customer, dashboard, and password-protected administration pages.

Default rates are ₱1 = 12 minutes, ₱5 = 2 hours, and ₱10 = 5 hours. When enabled, the PA12 reader monitors active-low pulses through `gpiomon`; observed pulses are about 20 ms wide and 120 ms apart. The configured mapping is ₱1 = 1 pulse, ₱5 = 5 pulses, and ₱10 = 10 pulses. On the captive sign-in page, customers press **Insert Coin** to open a 30-second coin window. Each accepted coin adds its time and rearms the reader for 10 seconds so another coin can be inserted. Customers press **Connect Now** to end coin entry and authenticate. Their internet session remains active; the shared coin slot reopens for the next user after one second. The sign-in and session pages show the cumulative coin count and time generated.

The GPIO reader requires an isolated, verified 3.3 V-compatible interface. Never connect the acceptor's signal directly to PA12 or any Orange Pi GPIO. The optional active-high relay control uses PA11 and is disabled by default; enable it with `PISOWIFI_COIN_RELAY_ENABLED=1` in `/etc/pisowifi-coin.env` only when the relay input is verified 3.3 V-compatible and cannot feed 5 V back to PA11. The relay is high only while the payment API reports an active coin window and is driven low on startup, when the window closes, and during orderly service shutdown. PA12 remains the falling-edge coin pulse input. If the coin acceptor or interface is changed, verify pulse polarity, width, spacing, and denomination mapping before accepting payments.

`install.sh` configures only the AP-side USB Ethernet interface, DHCP/DNS, IPv4 forwarding/NAT, OpenNDS FAS, and the Python service. It backs up files under `/var/backups/pisowifi`, asks before applying the network setup, and does not reconfigure the WAN interface (`end0`). The AP itself must be in bridge/AP mode with its DHCP server disabled. Test coin simulation is disabled in production.

The admin page starts with per-client OpenNDS rate thresholds of 512 kbps upload and 1024 kbps download. Limits can be changed from 64 to 100000 kbps; OpenNDS uses a moving-average threshold rather than a strict packet-level ceiling. Applying a changed limit briefly restarts OpenNDS, so existing client connections may be interrupted. Admins can select Black, White, or static RGB in **System color theme**; the choice is stored globally and applies to the portal, session, login, voucher, and admin pages. Credit totals sum accepted coin denominations by local calendar day, Monday-based week, and month; voucher time is not counted as coin revenue. Admins can choose a voucher duration up to 90 days (129600 minutes) and a batch size (1–50); each code is six numeric digits, single-use, and has no expiry. Codes are shown only once and stored as keyed digests, not plaintext. Voucher attempts are rate-limited per source IP. Customers can redeem a code on the payment page or active/paused session page; it adds time without changing coin counts or coin revenue. Credit history and the event log begin when the updated application is installed; older aggregate payment rows do not contain enough information to reconstruct coin values or timestamps. The event log covers Piso WiFi actions (coin credits, voucher generation and redemption, payment sessions and client connections, admin sign-ins/sign-outs, and configuration changes), not every kernel or operating-system event.

## Ready-to-flash Orange Pi One image

The `image/build.sh` script builds a minimal Armbian Bookworm image for the Orange Pi One and includes automatic Piso WiFi provisioning. Run it from Linux or WSL2 with Docker, at least 8 GB of memory, and about 50 GB of free disk space; see the [Armbian build requirements](https://docs.armbian.com/build-framework/getting-started/):

```sh
bash image/build.sh
```

The script clones Armbian's build framework to `~/armbian-build-pisowifi` and writes the finished image under its `output/images` directory. On first boot, the image detects the native Ethernet WAN and USB Ethernet AP adapter, waits for the WAN to receive an address and default route by DHCP, chooses an unused private `/24` for the AP-side network, and configures the captive portal automatically. The installer does not change WAN settings. The AP must bridge client traffic to the Orange Pi's USB adapter and have its own DHCP server disabled; client devices receive DHCP from the Orange Pi. The app cannot configure AP firmware itself: if the AP has a static management address, set it to an unused address on the Orange Pi's AP subnet, outside the DHCP pool.

Armbian's own first-boot account setup may still be required. Once logged in, retrieve the unique Piso WiFi admin credentials with `sudo cat /root/pisowifi-admin-credentials.txt`. The file is root-readable only. Connect the AP to the USB Ethernet adapter before first boot; if the WAN or adapter is unavailable, provisioning retries on a later boot. The initial AP subnet may differ between devices to avoid conflicting with the upstream DHCP network.

The Orange Pi One image keeps PA12 as the active-low coin pulse input and enables the PA11 coin-window relay. Other board targets leave the relay disabled until their GPIO mapping and wiring are verified; selecting a different `PISOWIFI_BOARD` does not certify its GPIO behavior.

## Development checks

```sh
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
```

## Safe portal test

The unit tests simulate an OpenNDS client and coin pulse without touching GPIO. For a live test, install OpenNDS, run `install.sh`, and confirm the installer's AP-side network changes. Connect a phone to the access point and make sure it receives an address from the configured AP subnet (the manual install default is `10.0.0.x`) and displays the portal before testing payment. For a physical coin test, press **Insert Coin**, insert one or more accepted coins while the timer is open, then press **Connect Now**. To test vouchers, generate one from **Admin → Voucher generator**, enter the six-digit code on the payment page, and confirm its time appears before connecting. An active or paused session can redeem another voucher from its session-status page.

To temporarily show the admin-only denomination simulation buttons, set `PISOWIFI_ALLOW_TEST_COINS=1` in `/etc/pisowifi.env` on Armbian and restart `pisowifi.service`. Open the admin page from the trusted management network, then simulate a denomination while a phone is waiting at the portal. Set it back to `0` and restart the service after the test. This does not test the physical coin acceptor or GPIO.

## Deployment prerequisites

For manual installation, install OpenNDS first, then copy `app.py`, `bandwidth_helper.py`, `coin_reader.py`, `redirect_server.py`, `requirements.txt`, `install.sh`, and the `templates` and `static` directories to the Orange Pi. Run `sudo bash install.sh` from their directory. The installer assigns `10.0.0.1/24` to the USB Ethernet LAN by default, provides DHCP/DNS, enables forwarding/NAT, configures OpenNDS FAS on port `2080`, installs the app, HTTP redirect, and GPIO reader, and enables services at boot. It writes Debian OpenNDS settings to `/etc/config/opennds` (the legacy `/etc/opennds/opennds.conf` is not sufficient for this package), prompts before changing the AP-side network, and creates backups. Ensure the AP's own management IP is not the selected gateway address or inside the DHCP pool. A fresh manual install uses admin username `611qz` and initial password `611qz`; the admin page requires a new password on first login. Save the FAS key printed by the installer.

The bundled 611QZ banner is the default across the portal, session, and admin pages. Admins can replace it with an original or licensed PNG, JPEG, or WebP image (up to 5 MiB) from **Admin settings → Portal banner**. Uploaded banners are stored in `/var/lib/pisowifi/banner`; use **Restore default 611QZ banner** to return to the bundled image. The admin page also shows recent authenticated clients. Connection history is stored in the local SQLite database and resets when the 300th connection is recorded, keeping that connection as the start of the next cycle.

If you replace the USB-to-Ethernet adapter during a manual installation, Linux may assign it a new interface name. Set `PISOWIFI_LAN_INTERFACE` to the new name before rerunning the installer; the installer saves the selected interface in `/etc/pisowifi.env` for later runs. `PISOWIFI_LAN_IP` can select another AP gateway address ending in `.1`; the installer derives its `/24` and DHCP pool from it.

Opening `http://<AP-gateway-IP>` redirects to the local portal. If the client has no active paid session, the portal triggers OpenNDS with a plain-HTTP request so OpenNDS can return the client-specific FAS data and display the insert-coin page. Clients with an active paid session see their session settings. The installer disables OpenNDS's built-in gateway status page so it does not replace the local gateway route. The admin page is available at `http://<AP-gateway-IP>:2080/admin`; sign in with the configured admin username and password. Admin access expires 15 minutes after sign-in, and the admin page includes a logout action. OpenNDS must allow unauthenticated clients to reach TCP ports `80` and `2080` so they can reach the redirect and local FAS page. The admin page is also available to AP clients. Login credentials are not encrypted over plain HTTP; use a strong unique password and only allow trusted people onto the AP network. The external access point should bridge clients to the Orange Pi's USB Ethernet LAN interface. Keep the existing WAN interface unchanged during setup.