#!/usr/bin/env bash
set -euo pipefail

# PISOWIFI_IMAGE_BUILD: installs the portal and its automatic first-boot setup.
board="${3:-}"
relay_enabled=0
if [[ "${board}" == "orangepione" ]]; then
    relay_enabled=1
fi

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends opennds

if [[ ! -x /usr/bin/opennds ]]; then
    echo "OpenNDS was not installed into the image." >&2
    exit 1
fi

if [[ ! -d /tmp/overlay/pisowifi/opt/pisowifi-image/source ]]; then
    echo "Piso WiFi image overlay was not staged by image/build.sh." >&2
    exit 1
fi

cp -a /tmp/overlay/pisowifi/. /
chmod 0755 /usr/local/sbin/pisowifi-image-firstboot
cat > /etc/pisowifi-image-settings <<EOF
PISOWIFI_IMAGE_COIN_RELAY_ENABLED=${relay_enabled}
PISOWIFI_IMAGE_GPIO_RELAY_LINE=11
EOF
chmod 0644 /etc/pisowifi-image-settings
systemctl --root=/ enable pisowifi-image-firstboot.service
