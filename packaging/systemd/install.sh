#!/bin/sh
# Installs or upgrades Ampulex on a Linux system with systemd:
#
#   sudo ./install.sh                                  from a release
#   sudo packaging/systemd/install.sh target/release   from a build
#   sudo ./install.sh --uninstall
#
# Uninstalling keeps /etc/ampulex, /var/lib/ampulex and /var/lib/ampulex-proxy.
set -eu

here=$(dirname "$(realpath "$0")")
[ "$(id -u)" -eq 0 ] || { echo "install.sh: run it as root" >&2; exit 1; }

if [ "${1:-}" = --uninstall ]; then
    systemctl disable --now ampulexd.service || true
    # The daemon removes its firewall rules when it stops. This covers a crash.
    if command -v nft >/dev/null; then nft delete table inet ampulex 2>/dev/null || true; fi
    rm -f /etc/systemd/system/ampulexd.service /etc/sysusers.d/ampulex.conf /usr/bin/ampulexd /usr/bin/ampulex
    systemctl daemon-reload
    echo "Ampulex is removed. Configuration and data are still in /etc/ampulex and /var/lib/ampulex*."
    exit 0
fi

programs=${1:-$here}
for program in ampulexd ampulex; do
    [ -x "$programs/$program" ] || { echo "install.sh: $programs/$program is missing | usage: install.sh [directory with ampulexd and ampulex | --uninstall]" >&2; exit 1; }
done
install -Dm644 "$here/ampulex.sysusers" /etc/sysusers.d/ampulex.conf
systemd-sysusers ampulex.conf
install -d -m 755 /etc/ampulex
# A new file replaces the old one, so a running daemon keeps its own copy.
for program in ampulexd ampulex; do install -m755 "$programs/$program" /usr/bin/; done
install -m644 "$here/ampulexd.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable ampulexd.service
systemctl restart ampulexd.service
# systemd counts a program that ends at once, or cannot get its port, as started.
tries=0
until systemctl is-active --quiet ampulexd.service && /usr/bin/ampulexd health 2>/dev/null; do
    tries=$((tries + 1))
    if [ "$tries" -ge 15 ]; then
        echo "install.sh: Ampulex is installed, but does not answer DNS. Its last messages:" >&2
        journalctl -u ampulexd --no-pager -n 20 >&2
        exit 1
    fi
    sleep 1
done
echo "Ampulex is running. Open the setup address from: journalctl -u ampulexd | grep setup"
