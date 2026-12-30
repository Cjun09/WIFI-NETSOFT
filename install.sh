#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
    echo "Run this installer as root: sudo bash install.sh" >&2
    exit 1
fi

requested_auto_setup="${PISOWIFI_AUTO_SETUP:-}"
requested_wan_if="${PISOWIFI_WAN_INTERFACE:-}"
requested_lan_if="${PISOWIFI_LAN_INTERFACE:-}"
requested_lan_ip="${PISOWIFI_LAN_IP:-}"
requested_admin_username="${PISOWIFI_ADMIN_USERNAME:-}"
requested_admin_password="${PISOWIFI_ADMIN_PASSWORD:-}"
requested_coin_relay_enabled="${PISOWIFI_COIN_RELAY_ENABLED:-}"
requested_coin_relay_line="${PISOWIFI_GPIO_RELAY_LINE:-}"

if [[ -f /etc/pisowifi.env ]]; then
    set -a
    . /etc/pisowifi.env
    set +a
fi

auto_setup="${requested_auto_setup:-${PISOWIFI_AUTO_SETUP:-0}}"
wan_if="${requested_wan_if:-${PISOWIFI_WAN_INTERFACE:-end0}}"
lan_if="${requested_lan_if:-${PISOWIFI_LAN_INTERFACE:-enx00e04c8809fb}}"
lan_ip="${requested_lan_ip:-${PISOWIFI_LAN_IP:-10.0.0.1}}"
lan_config="$(
python3 - "${lan_ip}" <<'PY'
import ipaddress
import sys

try:
    interface = ipaddress.ip_interface(sys.argv[1] + "/24")
except ValueError as exc:
    raise SystemExit("Invalid PISOWIFI_LAN_IP: " + str(exc))

if interface.ip != interface.network.network_address + 1:
    raise SystemExit("PISOWIFI_LAN_IP must be the first address in an AP /24 subnet.")

print(
    interface.ip,
    interface.network,
    interface.network.network_address + 50,
    interface.network.network_address + 200,
)
PY
)"
read -r lan_ip lan_subnet dhcp_start dhcp_end <<< "${lan_config}"
lan_address="${lan_ip}/24"

coin_relay_enabled="${requested_coin_relay_enabled:-${PISOWIFI_COIN_RELAY_ENABLED:-0}}"
coin_relay_line="${requested_coin_relay_line:-${PISOWIFI_GPIO_RELAY_LINE:-11}}"
if [[ "${coin_relay_enabled}" != "0" && "${coin_relay_enabled}" != "1" ]]; then
    echo "PISOWIFI_COIN_RELAY_ENABLED must be 0 or 1." >&2
    exit 1
fi
if [[ ! "${coin_relay_line}" =~ ^[0-9]+$ ]]; then
    echo "PISOWIFI_GPIO_RELAY_LINE must be a GPIO line offset." >&2
    exit 1
fi

if [[ ! -f /etc/armbian-release ]]; then
    echo "This installer expects Armbian." >&2
    exit 1
fi

ndsctl_path="$(command -v ndsctl || true)"
if [[ -z "${ndsctl_path}" || ! -x /usr/bin/opennds ]]; then
    echo "Install OpenNDS first; /usr/bin/opennds and ndsctl are required." >&2
    exit 1
fi

if [[ ! -f app.py || ! -f bandwidth_helper.py || ! -f coin_reader.py || ! -f redirect_server.py || ! -f requirements.txt || ! -f templates/client.html || ! -f templates/dashboard.html || ! -f templates/admin.html || ! -f templates/admin_login.html || ! -f templates/voucher_codes.html || ! -f static/theme.css || ! -f static/611qz-emblem.png || ! -f static/611qz-default-banner.jpg ]]; then
    echo "Run this script from the WIFI-NETSOFT project directory with its templates and static directories." >&2
    exit 1
fi

if ! systemctl is-active --quiet systemd-networkd; then
    echo "This installer requires systemd-networkd to be active." >&2
    exit 1
fi

ip link show "${wan_if}" >/dev/null 2>&1 || {
    echo "WAN interface ${wan_if} was not found." >&2
    exit 1
}
ip link show "${lan_if}" >/dev/null 2>&1 || {
    echo "AP-side interface ${lan_if} was not found." >&2
    exit 1
}

wan_gateway="$(ip -4 route show default dev "${wan_if}" | awk 'NR == 1 {print $3}')"
if [[ -z "${wan_gateway}" ]]; then
    echo "No IPv4 default gateway was found on ${wan_if}; refusing to continue." >&2
    exit 1
fi

python3 - "${lan_subnet}" <<'PY'
import ipaddress
import subprocess
import sys

lan = ipaddress.ip_network(sys.argv[1])
routes = subprocess.run(
    ["ip", "-4", "route"],
    check=True,
    capture_output=True,
    text=True,
).stdout
for line in routes.splitlines():
    destination = line.split()[0]
    if destination == "default":
        continue
    try:
        route = ipaddress.ip_network(destination, strict=False)
    except ValueError:
        route = ipaddress.ip_network(destination + "/32", strict=False)
    if lan.overlaps(route):
        raise SystemExit(
            "The planned AP subnet {} overlaps existing route {}. "
            "Choose a different AP subnet before installing.".format(lan, route)
        )
PY

wan_cidr="$(ip -o -4 addr show dev "${wan_if}" scope global | awk 'NR == 1 {print $4}')"
admin_cidrs="${PISOWIFI_ADMIN_CIDRS:-${PISOWIFI_ADMIN_CIDR:-${wan_cidr:-192.168.0.0/24}}}"
if [[ ",${admin_cidrs}," != *",${lan_subnet},"* ]]; then
    admin_cidrs="${admin_cidrs},${lan_subnet}"
fi
if [[ "${auto_setup}" != "1" ]]; then
    read -r -p "Trusted admin networks, comma separated [${admin_cidrs}]: " entered_cidrs
    if [[ -n "${entered_cidrs}" ]]; then
        admin_cidrs="${entered_cidrs}"
    fi
fi
admin_cidrs="$(
python3 - "${admin_cidrs}" "${lan_subnet}" <<'PY'
import ipaddress
import sys

values = [value.strip() for value in sys.argv[1].split(",")]
if not values or any(not value for value in values):
    raise SystemExit("Admin networks must be comma-separated CIDRs.")

networks = []
for value in values:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise SystemExit("Invalid admin network CIDR: " + str(exc))
    if network not in networks:
        networks.append(network)

ap_network = ipaddress.ip_network(sys.argv[2])
if not any(
    network.version == ap_network.version and ap_network.subnet_of(network)
    for network in networks
):
    networks.append(ap_network)
print(",".join(str(network) for network in networks))
PY
)"

echo "Planned changes:"
echo "  WAN: ${wan_if} (will not be reconfigured)"
echo "  AP LAN: ${lan_if} at ${lan_address}"
echo "  DHCP/DNS: ${dhcp_start}-${dhcp_end}"
echo "  OpenNDS gateway: ${lan_if}; FAS port: 2080; secure level: 1"
if [[ "${auto_setup}" != "1" ]]; then
    read -r -p "Apply these AP-side network changes? [y/N] " confirm
    case "${confirm}" in
        y|Y|yes|YES) ;;
        *) echo "Cancelled; no network configuration was changed."; exit 0 ;;
    esac
fi

backup_file() {
    local path="$1"
    if [[ -e "${path}" ]]; then
        local backup_name="${path#/}"
        backup_name="${backup_name//\//_}"
        install -d -o root -g root -m 0700 /var/backups/pisowifi
        cp -a "${path}" "/var/backups/pisowifi/${backup_name}.bak.$(date +%Y%m%d%H%M%S)"
    fi
}

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
    dnsmasq gpiod nftables openssl python3-flask python3-libgpiod python3-venv python3-waitress sudo

if ! id pisowifi >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/pisowifi --create-home --shell /usr/sbin/nologin pisowifi
fi

install -d -o root -g root -m 0755 /opt/pisowifi /opt/pisowifi/templates /opt/pisowifi/static
install -o root -g root -m 0644 app.py coin_reader.py redirect_server.py requirements.txt /opt/pisowifi/
install -o root -g root -m 0644 templates/client.html templates/dashboard.html templates/admin.html templates/admin_login.html templates/voucher_codes.html /opt/pisowifi/templates/
install -o root -g root -m 0644 static/611qz-emblem.png static/611qz-default-banner.jpg static/theme.css /opt/pisowifi/static/
install -o root -g root -m 0755 bandwidth_helper.py /usr/local/sbin/pisowifi-set-opennds-rates
python3 -m venv --system-site-packages /opt/pisowifi/venv
install -d -o pisowifi -g pisowifi -m 0750 /var/lib/pisowifi
install -d -o pisowifi -g pisowifi -m 0750 /var/lib/pisowifi/banner

secret_key="${PISOWIFI_SECRET_KEY:-$(openssl rand -hex 32)}"
fas_key="${PISOWIFI_FAS_KEY:-$(openssl rand -hex 32)}"
admin_username="${requested_admin_username:-${PISOWIFI_ADMIN_USERNAME:-611qz}}"
admin_password="${requested_admin_password:-${PISOWIFI_ADMIN_PASSWORD:-611qz}}"
coin_event_token="${PISOWIFI_COIN_EVENT_TOKEN:-$(openssl rand -hex 32)}"
nft_path="$(command -v nft)"

backup_file /etc/systemd/network/00-pisowifi-lan.network
backup_file /etc/dnsmasq.d/pisowifi.conf
backup_file /etc/config/opennds
backup_file /etc/sysctl.d/90-pisowifi.conf
backup_file /etc/pisowifi/nftables.conf
backup_file /usr/local/sbin/pisowifi-nft-apply
backup_file /etc/systemd/system/pisowifi-nat.service
backup_file /usr/local/bin/pisowifi-deauth
backup_file /usr/local/bin/pisowifi-set-bandwidth
backup_file /usr/local/sbin/pisowifi-set-opennds-rates
backup_file /etc/sudoers.d/pisowifi
backup_file /etc/pisowifi-coin.env
backup_file /etc/pisowifi.env
backup_file /etc/systemd/system/pisowifi.service
backup_file /etc/systemd/system/pisowifi-redirect.service
backup_file /etc/systemd/system/pisowifi-coin-reader.service

install -d -o root -g root -m 0755 /etc/systemd/network /etc/dnsmasq.d /etc/config /etc/pisowifi

read -r client_upload_rate client_download_rate < <(
python3 - /etc/config/opennds <<'PY'
import os
import re
import sys

rates = {"uploadrate": 512, "downloadrate": 1024}
path = sys.argv[1]
if os.path.isfile(path):
    in_opennds = False
    with open(path, encoding="utf-8") as config_file:
        for line in config_file:
            section = re.match(r"^\s*config\s+(\S+)", line)
            if section:
                in_opennds = section.group(1) == "opennds"
                continue
            if not in_opennds:
                continue
            option = re.match(r"^\s*option\s+(uploadrate|downloadrate)\s+['\"]?([0-9]+)", line)
            if option:
                value = int(option.group(2))
                if 64 <= value <= 100000:
                    rates[option.group(1)] = value
print(rates["uploadrate"], rates["downloadrate"])
PY
)

cat > /etc/systemd/network/00-pisowifi-lan.network <<EOF
[Match]
Name=${lan_if}

[Network]
Address=${lan_address}
ConfigureWithoutCarrier=yes
IPv6AcceptRA=no
EOF

cat > /etc/dnsmasq.d/pisowifi.conf <<EOF
interface=${lan_if}
listen-address=${lan_ip}
bind-dynamic
except-interface=lo
dhcp-authoritative
dhcp-range=${dhcp_start},${dhcp_end},255.255.255.0,12h
dhcp-option=option:router,${lan_ip}
dhcp-option=option:dns-server,${lan_ip}
server=${wan_gateway}
domain-needed
bogus-priv
EOF

cat > /etc/config/opennds <<EOF
config opennds
    option enabled '1'
    option gatewayinterface '${lan_if}'
    option fasport '2080'
    option ratecheckwindow '2'
    option uploadrate '${client_upload_rate}'
    option downloadrate '${client_download_rate}'
    option fas_secure_enabled '1'
    option faskey '${fas_key}'
    option faspath '/'
    option gatewayfqdn 'disable'
    list users_to_router 'allow tcp port 80'
    list users_to_router 'allow tcp port 2080'
EOF

cat > /etc/sysctl.d/90-pisowifi.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl -w net.ipv4.ip_forward=1

cat > /etc/pisowifi/nftables.conf <<EOF
table ip pisowifi_nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr ${lan_subnet} oifname "${wan_if}" masquerade
    }
}

table inet pisowifi_guard {
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname "${lan_if}" oifname "${wan_if}" ip daddr {
            10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
        } drop
    }
}
EOF

cat > /usr/local/sbin/pisowifi-nft-apply <<EOF
#!/bin/sh
set -eu
"${nft_path}" delete table ip pisowifi_nat 2>/dev/null || true
"${nft_path}" delete table inet pisowifi_guard 2>/dev/null || true
exec "${nft_path}" -f /etc/pisowifi/nftables.conf
EOF
chown root:root /usr/local/sbin/pisowifi-nft-apply
chmod 0755 /usr/local/sbin/pisowifi-nft-apply

cat > /etc/systemd/system/pisowifi-nat.service <<'EOF'
[Unit]
Description=Piso WiFi forwarding and NAT rules
After=systemd-networkd.service network-online.target
Wants=network-online.target
Before=opennds.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/pisowifi-nft-apply
ExecReload=/usr/local/sbin/pisowifi-nft-apply

[Install]
WantedBy=multi-user.target
EOF

cat > /usr/local/bin/pisowifi-deauth <<EOF
#!/bin/sh
set -eu
if [ "\$#" -eq 1 ]; then
    action=deauth
    client="\$1"
elif [ "\$#" -eq 2 ]; then
    action="\$1"
    client="\$2"
else
    exit 2
fi
case "\$action" in
    auth|deauth|json) ;;
    *) exit 2 ;;
esac
case "\$client" in
    *[!0123456789abcdefABCDEF:]*|'') exit 2 ;;
esac
[ "\${#client}" -eq 17 ] || exit 2
exec /usr/bin/sudo -n "${ndsctl_path}" "\$action" "\$client"
EOF
chown root:root /usr/local/bin/pisowifi-deauth
chmod 0755 /usr/local/bin/pisowifi-deauth

cat > /usr/local/bin/pisowifi-set-bandwidth <<'EOF'
#!/bin/sh
set -eu
[ "$#" -eq 2 ] || exit 2
case "$1$2" in
    *[!0-9]*|'') exit 2 ;;
esac
exec /usr/bin/sudo -n /usr/local/sbin/pisowifi-set-opennds-rates "$1" "$2"
EOF
chown root:root /usr/local/bin/pisowifi-set-bandwidth
chmod 0755 /usr/local/bin/pisowifi-set-bandwidth

printf 'pisowifi ALL=(root) NOPASSWD: %s auth *, %s deauth *, %s json *, /usr/local/sbin/pisowifi-set-opennds-rates [0-9]* [0-9]*\n' \
    "${ndsctl_path}" "${ndsctl_path}" "${ndsctl_path}" > /etc/sudoers.d/pisowifi
chmod 0440 /etc/sudoers.d/pisowifi
visudo -cf /etc/sudoers.d/pisowifi

umask 077
cat > /etc/pisowifi.env <<EOF
PISOWIFI_SECRET_KEY=${secret_key}
PISOWIFI_FAS_KEY=${fas_key}
PISOWIFI_ADMIN_USERNAME=${admin_username}
PISOWIFI_ADMIN_PASSWORD=${admin_password}
PISOWIFI_ADMIN_CIDRS=${admin_cidrs}
PISOWIFI_ALLOW_TEST_COINS=0
PISOWIFI_COIN_READER_ENABLED=1
PISOWIFI_COIN_RELAY_ENABLED=${coin_relay_enabled}
PISOWIFI_GPIO_RELAY_LINE=${coin_relay_line}
PISOWIFI_WAN_INTERFACE=${wan_if}
PISOWIFI_LAN_INTERFACE=${lan_if}
PISOWIFI_LAN_IP=${lan_ip}
PISOWIFI_LAN_SUBNET=${lan_subnet}
PISOWIFI_DATABASE=/var/lib/pisowifi/pisowifi.sqlite3
PISOWIFI_COIN_EVENT_TOKEN=${coin_event_token}
PISOWIFI_NDSCTL=/usr/local/bin/pisowifi-deauth
EOF
chmod 0600 /etc/pisowifi.env

cat > /etc/pisowifi-coin.env <<EOF
PISOWIFI_COIN_EVENT_TOKEN=${coin_event_token}
PISOWIFI_COIN_RELAY_ENABLED=${coin_relay_enabled}
PISOWIFI_GPIO_RELAY_LINE=${coin_relay_line}
EOF
chmod 0600 /etc/pisowifi-coin.env

cat > /etc/systemd/system/pisowifi.service <<'EOF'
[Unit]
Description=Piso WiFi captive portal FAS
After=network-online.target opennds.service
Wants=network-online.target

[Service]
Type=simple
User=pisowifi
Group=pisowifi
WorkingDirectory=/opt/pisowifi
EnvironmentFile=/etc/pisowifi.env
ExecStart=/opt/pisowifi/venv/bin/python /opt/pisowifi/app.py
Restart=on-failure
RestartSec=3
ProtectSystem=full
ProtectHome=true
# The sudo-only bandwidth helper updates the OpenNDS configuration here.
ReadWritePaths=/etc/config

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/pisowifi-redirect.service <<'EOF'
[Unit]
Description=Piso WiFi portal HTTP redirect
After=network-online.target pisowifi.service
Wants=network-online.target

[Service]
Type=simple
User=pisowifi
Group=pisowifi
WorkingDirectory=/opt/pisowifi
EnvironmentFile=/etc/pisowifi.env
ExecStart=/opt/pisowifi/venv/bin/python /opt/pisowifi/redirect_server.py
Restart=on-failure
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/pisowifi-coin-reader.service <<'EOF'
[Unit]
Description=Piso WiFi coin acceptor GPIO reader
After=network-online.target pisowifi.service
Requires=pisowifi.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/pisowifi
EnvironmentFile=/etc/pisowifi-coin.env
ExecStart=/usr/bin/python3 /opt/pisowifi/coin_reader.py
Restart=on-failure
RestartSec=2
ProtectSystem=full
ProtectHome=true
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
networkctl reload
networkctl reconfigure "${lan_if}"
for _ in $(seq 1 15); do
    if ip -4 addr show dev "${lan_if}" | grep -q "${lan_ip}/24"; then
        break
    fi
    sleep 1
done
if ! ip -4 addr show dev "${lan_if}" | grep -q "${lan_ip}/24"; then
    echo "Failed to assign ${lan_address} to ${lan_if}; end0 was not changed." >&2
    exit 1
fi

systemctl enable dnsmasq.service
systemctl restart dnsmasq.service
systemctl enable pisowifi-nat.service
systemctl restart pisowifi-nat.service
systemctl enable pisowifi.service
if systemctl is-active --quiet pisowifi.service; then
    systemctl restart pisowifi.service
else
    systemctl start pisowifi.service
fi
systemctl enable pisowifi-redirect.service
systemctl restart pisowifi-redirect.service
systemctl enable pisowifi-coin-reader.service
systemctl restart pisowifi-coin-reader.service
systemctl restart opennds.service
if ! systemctl is-active --quiet opennds.service; then
    echo "OpenNDS did not start. Recent logs:" >&2
    journalctl -u opennds.service -n 40 --no-pager >&2 || true
    exit 1
fi

echo
echo "Piso WiFi portal and AP-side network are installed."
echo "WAN ${wan_if} was not reconfigured."
echo "AP gateway: ${lan_ip}; DHCP range: ${dhcp_start}-${dhcp_end}"
echo "Portal URL: http://${lan_ip}/ opens the insert-coin page through OpenNDS FAS."
echo "Admin URL: http://<Orange-Pi-management-IP>:2080/admin"
if [[ "${auto_setup}" == "1" ]]; then
    echo "Admin credentials are saved in /root/pisowifi-admin-credentials.txt."
    echo "OpenNDS FAS key is saved in /etc/pisowifi.env."
else
    echo "Admin username: ${admin_username}"
    echo "Initial admin password: ${admin_password} (change required on first login if using the default)"
    echo "OpenNDS FAS key: ${fas_key}"
fi
echo
echo "The AP must be in bridge/AP mode with its own DHCP server disabled."
echo "Coin reader: PA12, active-low pulses; ₱1=1, ₱5=5, ₱10=10."
echo "Use a verified isolated, 3.3 V-compatible interface; never connect acceptor voltage directly to GPIO."
