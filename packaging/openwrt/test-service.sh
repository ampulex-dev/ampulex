#!/bin/sh
# Runs the OpenWrt service in an OpenWrt container: boot, upgrade, new
# settings, crash, stop, what a firmware upgrade keeps and the dnsmasq commands
# of the guide. Needs Docker.
#
#   packaging/openwrt/test-service.sh <static tipitid for this processor> <panel archive>
set -eu
case $(uname -m) in
    x86_64) system=openwrt/rootfs:x86-64 ;;
    aarch64) system=openwrt/rootfs:armsr-armv8 ;;
    *) echo "invalid processor: $(uname -m) | expected: x86_64 or aarch64"; exit 1 ;;
esac
tipitid=$(realpath "$1")
panel=$(realpath "$2")
files=$(realpath "$(dirname "$0")")/tipiti/files
guide=$(realpath "$(dirname "$0")/../../docs/configuration.md")
container=
image=
cleanup() {
    [ -z "$container" ] || docker rm -f "$container" >/dev/null
    [ -z "$image" ] || docker rmi "$image" >/dev/null
}
trap cleanup EXIT
container=$(docker run -d --privileged "$system" sleep infinity)
docker cp -q "$tipitid" "$container:/usr/bin/tipitid"
docker cp -q "$files/tipitid.init" "$container:/etc/init.d/tipitid"
docker cp -q "$files" "$container:/etc/tipiti"
docker cp -q "$files/tipiti.keep" "$container:/lib/upgrade/keep.d/tipiti"
inside() { docker exec "$container" sh -c "$1"; }
# What the package manager does at installation.
inside 'chmod 755 /etc/init.d/tipitid /usr/bin/tipitid; chown -R root:root /etc/tipiti
echo "tipiti:x:953:953:tipiti:/var/run/tipiti:/bin/false" >> /etc/passwd; echo "tipiti:x:953:" >> /etc/group
mkdir -p /tmp/lock; /etc/init.d/tipitid enable; rm -rf /tmp/*'
# A boot needs init as the first process, so the prepared system starts again.
image=$(docker commit "$container")
docker rm -f "$container" >/dev/null
container=$(docker run -d --privileged "$image" /sbin/init)

failures=0
check() { # <description> <expected> <received>
    if [ "$2" = "$3" ]; then echo "ok: $1"; else
        echo "FAILED: $1 | expected: $2 | received: $3"
        failures=$((failures + 1))
    fi
}
pid() { inside 'pidof tipitid' || echo none; }
is_serving() { inside 'netstat -lnu | grep -q "127.0.0.1:5354 "'; }
wait_for_service() {
    for _ in $(seq 1 60); do
        if is_serving; then echo yes; return; fi
        sleep 0.5
    done
    echo no
}
changed() { if [ "$1" = "$2" ]; then echo same; else echo new; fi; }

check "it serves after boot" yes "$(wait_for_service)"
check "it has its own user" tipiti "$(inside 'ps w | awk "/[t]ipitid --data/ {print \$2}"')"
check "set-password finds the directory of the service" yes \
    "$(inside 'echo password-of-the-test | tipitid set-password >/dev/null; [ -s /etc/tipiti/data/auth.json ] && echo yes || echo no')"
start_page() { inside 'wget -qO- http://127.0.0.1:8053/' | grep -o -e 'has no panel' -e 'assets/index-[^"]*[.]js'; }
check "without the panel package, a page says so" "has no panel" "$(start_page)"
# What the package "tipiti-panel" installs.
docker exec -i "$container" sh -c 'mkdir -p /usr/share/tipiti/panel; tar -C /usr/share/tipiti/panel -xzf -' < "$panel"
script=$(start_page)
check "with it, the running service has the panel" yes \
    "$(inside "wget -qO- http://127.0.0.1:8053/$script | grep -q /api/v1 && echo yes || echo no")"
first=$(pid)
inside '/etc/init.d/tipitid start'; sleep 2
check "starting it again changes nothing" same "$(changed "$first" "$(pid)")"
inside 'echo "# changed" >> /etc/tipiti/tipiti.toml; /etc/init.d/tipitid reload'; sleep 2
check "new settings need no restart" "same 1" "$(changed "$first" "$(pid)") $(inside 'logread | grep -c "configuration reloaded"')"
inside 'cp /usr/bin/tipitid /tmp/new; echo >> /tmp/new; mv /tmp/new /usr/bin/tipitid; /etc/init.d/tipitid start'; sleep 3
second=$(pid)
check "an upgrade starts the new program" "new yes" "$(changed "$first" "$second") $(wait_for_service)"
inside "kill -9 $second"; sleep 7
check "it comes back after a crash" "new yes" "$(changed "$second" "$(pid)") $(wait_for_service)"
inside '/etc/init.d/tipitid stop'; sleep 2
check "it stops" none "$(pid)"
check "a firmware upgrade keeps the password, and no lists or logs" "/etc/tipiti/data/auth.json" \
    "$(inside 'sysupgrade -l | grep -e /etc/tipiti/data/auth.json -e /var/lib/tipiti')"

# The n-th block of shell commands below "OpenWrt" in the guide.
commands() {
    awk -v wanted="$1" '/^## /{openwrt = $0 == "## OpenWrt"} /^```$/{run = 0} run
        openwrt && /^```sh$/{run = ++block == wanted}' "$guide"
}
# What OpenWrt's dnsmasq was told, without the lines of this test. The service
# writes to a file that ends in its process id first, which does not count.
dnsmasq_was_told() {
    inside 'cat $(ls /var/etc/dnsmasq.conf.* | grep -v "[.][0-9]*$") | grep -E "^(port|server|no-resolv|cache-size|dhcp-option)=" | sort | tr "\n" " "'
}
# dnsmasq leaves out DHCP on a LAN without a link, which this container may not
# have yet. "force" keeps the LAN in its configuration.
inside 'uci set dhcp.lan.force=1; uci commit dhcp'
settings=$(inside 'uci show dhcp')
told=$(dnsmasq_was_told)
inside "$(commands 1)"
check "dnsmasq sends its queries to Tipiti" "server=127.0.0.1#5354" \
    "$(dnsmasq_was_told | tr ' ' '\n' | grep '^server=')"
inside "$(commands 3)"
check "going back restores dnsmasq" "$settings | $told" "$(inside 'uci show dhcp') | $(dnsmasq_was_told)"
inside "$(commands 2)"
check "on port 54, dnsmasq still names the router as DNS server" "dhcp-option=lan,6,0.0.0.0 port=54" \
    "$(dnsmasq_was_told | tr ' ' '\n' | grep -e '^port=' -e ',6,' | tr '\n' ' ' | sed 's/ $//')"
inside "$(commands 4)"
check "going back from port 53 restores dnsmasq" "$settings | $told" "$(inside 'uci show dhcp') | $(dnsmasq_was_told)"
if [ "$failures" -gt 0 ]; then
    inside 'logread | grep tipitid | tail -20; ls -la /etc/tipiti /var/lib/tipiti' || true
    echo "$failures checks failed"
    exit 1
fi
echo "all checks passed"
