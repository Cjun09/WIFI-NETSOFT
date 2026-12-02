# WIFI-NETSOFT

## Current implementation

`app.py` is the first Piso WiFi portal backend. It:

- serves an OpenNDS Forwarding Authentication Service (FAS) customer page with live payment status;
- accepts the OpenNDS secure-level-1 FAS payload and builds the OpenNDS authentication URL after credit is recorded;
- stores payment sessions and admin-configurable time rates for ₱1, ₱5, and ₱10 coins in SQLite;
- records authenticated client IP/MAC addresses and connection times locally, resetting the history when a new record reaches 300;
- provides a customer dashboard to pause/resume or end a session, view per-client traffic rates, and open the admin page;
- monitors PA12 coin pulses with `gpiomon` and submits token-protected events to the local payment API;
- includes responsive customer, dashboard, and password-protected administration pages.

Default rates are ₱1 = 12 minutes, ₱5 = 2 hours, and ₱10 = 5 hours. When enabled, the PA12 reader monitors active-low pulses through `gpiomon`; observed pulses are about 20 ms wide and 120 ms apart. The configured mapping is ₱1 = 1 pulse, ₱5 = 5 pulses, and ₱10 = 10 pulses. On the captive sign-in page, customers press **Insert Coin** to open a 30-second coin window. Each accepted coin adds its time and rearms the reader for 10 seconds so another coin can be inserted. Customers press **Connect Now** to end coin entry and authenticate. Their internet session remains active; the shared coin slot reopens for the next user after one second. The sign-in and session pages show the cumulative coin count and time generated.

The GPIO reader requires an isolated, verified 3.3 V-compatible interface. Never connect the acceptor's signal directly to PA12 or any Orange Pi GPIO. The optional active-high relay control uses PA11 and is disabled by default; enable it with `PISOWIFI_COIN_RELAY_ENABLED=1` in `/etc/pisowifi-coin.env` only when the relay input is verified 3.3 V-compatible and cannot feed 5 V back to PA11. The relay is high only while the payment API reports an active coin window and is driven low on startup, when the window closes, and during orderly service shutdown. PA12 remains the falling-edge coin pulse input. If the coin acceptor or interface is changed, verify pulse polarity, width, spacing, and denomination mapping before accepting payments.

`install.sh` configures only the AP-side USB Ethernet interface, DHCP/DNS, IPv4 forwarding/NAT, OpenNDS FAS, and the Python service. It backs up files under `/var/backups/pisowifi`, asks before applying the network setup, and does not reconfigure the WAN interface (`end0`). The AP itself must be in bridge/AP mode with its DHCP server disabled. Test coin simulation is disabled in production.

## Development checks

```sh
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
```

## Safe portal test

The unit tests simulate an OpenNDS client and coin pulse without touching GPIO. For a live test, install OpenNDS, run `install.sh`, and confirm the installer's AP-side network changes. Connect a phone to the access point and make sure it receives a `10.0.0.x` address and displays the portal before testing payment. For a physical coin test, press **Insert Coin**, insert one or more accepted coins while the timer is open, then press **Connect Now**.

To temporarily show the admin-only denomination simulation buttons, set `PISOWIFI_ALLOW_TEST_COINS=1` in `/etc/pisowifi.env` on Armbian and restart `pisowifi.service`. Open the admin page from the trusted management network, then simulate a denomination while a phone is waiting at the portal. Set it back to `0` and restart the service after the test. This does not test the physical coin acceptor or GPIO.

## Deployment prerequisites

Install OpenNDS first, then copy `app.py`, `coin_reader.py`, `redirect_server.py`, `requirements.txt`, `install.sh`, and the `templates` and `static` directories to the Orange Pi. Run `sudo bash install.sh` from their directory. The installer assigns `10.0.0.1/24` to the USB Ethernet LAN, provides DHCP/DNS, enables forwarding/NAT, configures OpenNDS FAS on port `2080`, installs the app, HTTP redirect, and GPIO reader, and enables services at boot. It writes Debian OpenNDS settings to `/etc/config/opennds` (the legacy `/etc/opennds/opennds.conf` is not sufficient for this package), prompts before changing the AP-side network, and creates backups. Ensure the AP's own management IP is not `10.0.0.1`; on this LAN it should also be outside the DHCP pool. A fresh install uses admin username `611qz` and initial password `611qz`; the admin page requires a new password on first login. Save the FAS key printed by the installer.

The bundled 611QZ banner is the default across the portal, session, and admin pages. Admins can replace it with an original or licensed PNG, JPEG, or WebP image (up to 5 MiB) from **Admin settings → Portal banner**. Uploaded banners are stored in `/var/lib/pisowifi/banner`; use **Restore default 611QZ banner** to return to the bundled image. The admin page also shows recent authenticated clients. Connection history is stored in the local SQLite database and resets when the 300th connection is recorded, keeping that connection as the start of the next cycle.

If you replace the USB-to-Ethernet adapter, Linux may assign it a new interface name. Set `PISOWIFI_LAN_INTERFACE` to the new name before rerunning the installer; the installer saves the selected interface in `/etc/pisowifi.env` for later runs.

Opening `http://10.0.0.1` redirects to the portal at `http://10.0.0.1:2080/`; when that client has an active paid session, the portal shows its session settings. The installer disables OpenNDS's built-in gateway status page so it does not intercept this redirect. The admin page is available at `http://10.0.0.1:2080/admin`. OpenNDS must allow unauthenticated clients to reach TCP ports `80` and `2080` so they can reach the redirect and local FAS page. The admin page is also available to AP clients. It uses Basic Authentication, but credentials are not encrypted over plain HTTP; use a strong unique password and only allow trusted people onto the AP network. The external access point should bridge clients to the Orange Pi's USB Ethernet LAN interface. Keep the existing WAN interface (`end0`) unchanged during setup.