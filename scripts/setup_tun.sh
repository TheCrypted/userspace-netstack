#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} == --help ]]; then
    printf 'Usage: %s\nCreate or reuse tun0, owned by the invoking user, at 10.0.0.1/24.\n' "$0"
    exit 0
fi
if (( $# != 0 )); then
    printf 'Unexpected arguments. Use --help for usage.\n' >&2
    exit 2
fi

if ! command -v ip >/dev/null 2>&1; then
    printf 'Missing ip command; install iproute2 first.\n' >&2
    exit 1
fi

interface=tun0
owner_uid=${SUDO_UID:-$(id -u)}
privilege=()
if (( EUID != 0 )); then
    if ! command -v sudo >/dev/null 2>&1; then
        printf 'Run as root or install sudo to configure the interface.\n' >&2
        exit 1
    fi
    privilege=(sudo)
fi

# WSL may expose the TUN driver without creating its device node.
if [[ ! -e /dev/net/tun ]]; then
    if [[ ! -r /sys/class/misc/tun/dev ]]; then
        printf 'TUN driver unavailable; enable kernel TUN support first.\n' >&2
        exit 1
    fi
    IFS=: read -r device_major device_minor < /sys/class/misc/tun/dev
    "${privilege[@]}" mkdir -p /dev/net
    "${privilege[@]}" mknod -m 0666 /dev/net/tun c "$device_major" "$device_minor"
elif [[ ! -c /dev/net/tun ]]; then
    printf '/dev/net/tun exists but is not a character device.\n' >&2
    exit 1
fi

if ip link show dev "$interface" >/dev/null 2>&1; then
    tun_details=$(ip tuntap show dev "$interface")
    if [[ $tun_details != "$interface: tun "* ]]; then
        printf '%s already exists and is not a TUN interface.\n' "$interface" >&2
        exit 1
    fi
else
    "${privilege[@]}" ip tuntap add dev "$interface" mode tun user "$owner_uid"
fi

"${privilege[@]}" ip address replace 10.0.0.1/24 dev "$interface"
"${privilege[@]}" ip link set dev "$interface" up

printf '%s ready: host 10.0.0.1/24, stack destination 10.0.0.2.\n' "$interface"
printf 'Start ./build/network_stack, then test from another terminal.\n'
