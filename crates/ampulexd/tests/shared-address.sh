#!/bin/sh
# Two paired instances that share an address, on a simulated network. Needs
# root, iproute2, curl and Python:
#
#   crates/ampulexd/tests/shared-address.sh target/debug/ampulexd
#
#   one (10.9.0.1, fd09::1) --+-- client (10.9.0.9, fd09::9)
#   two (10.9.0.2, fd09::2) --+
set -eu

V4=10.9.0.53
V6=fd09::53
work=$(mktemp -d)
chmod 755 "$work"
mkdir -m 700 "$work/private"
cp "$1" "$work/private/ampulexd"
failures=0

check() { # <description> <expected> <actual>
    if [ "$2" = "$3" ]; then echo "ok: $1"; else
        echo "FAILED: $1 | expected: $2 | received: $3"
        failures=$((failures + 1))
    fi
}
on() { where=$1; shift; ip netns exec "$where" "$@"; }
api() { # <instance> <method> <path> [body]
    token=$(sed 's/.*"token":"\([^"]*\)".*/\1/' "$work/$1/data/local.json")
    on "$1" curl -s -X "$2" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
        -d "${4:-}" "http://127.0.0.1:8053/api/v1$3"
}
wait_until() { # <seconds> <command...>
    limit=$1; shift
    waited=0
    until "$@"; do
        waited=$((waited + 1))
        [ "$waited" -lt $((limit * 5)) ] || return 1
        sleep 0.2
    done
}
start() {
    ip netns exec "$1" "$work/private/ampulexd" --config "$work/$1/etc/ampulex.toml" \
        --data "$work/$1/data" 2>>"$work/$1/log" &
    eval "pid_$1=$!"
    wait_until 20 test -f "$work/$1/data/local.json"
}
has() { on "$1" ip addr show dev eth0 | grep -q "$V4/" && on "$1" ip addr show dev eth0 | grep -q "$V6/"; }
has_none() { ! on "$1" ip addr show dev eth0 | grep -q -e "$V4/" -e "$V6/"; }
# Who has the addresses, whether or not the other machine can be reached.
only() { # <holder> <other>
    has "$1" && has_none "$2"
}
answers() { on client python3 "$work/ask.py" "$1"; }
both_answer() { answers $V4 && answers $V6; }
# Seconds until devices get answers again.
outage() {
    from=$(date +%s)
    wait_until 30 both_answer || { echo never; return; }
    seconds=$(($(date +%s) - from))
    echo "# answers after $seconds s" >&2
    echo "$seconds"
}
within() { if [ "$1" != never ] && [ "$1" -le "$2" ]; then echo yes; else echo "$1 s"; fi; }

cleanup() {
    for ns in one two client; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
    ip link del pair-test 2>/dev/null || true
    wait
    rm -rf "$work" || true
}
trap cleanup EXIT

for name in ampulex ampulex-proxy; do
    grep -q "^$name:" /etc/passwd || useradd -r -M "$name" 2>/dev/null || adduser -S -D -H "$name"
done
# The bridge has a namespace of its own, out of reach of the machine's firewall.
ip netns add client
on client ip link set lo up
on client ip link add lan type bridge
on client ip link set lan up
on client ip addr add 10.9.0.9/24 dev lan
on client ip -6 addr add fd09::9/64 dev lan nodad
number=0
for ns in one two; do
    number=$((number + 1))
    ip netns add "$ns"
    on "$ns" ip link set lo up
    ip link add "port-$ns" netns client type veth peer name eth0 netns "$ns"
    on client ip link set "port-$ns" master lan up
    on "$ns" ip addr add "10.9.0.$number/24" dev eth0
    on "$ns" ip -6 addr add "fd09::$number/64" dev eth0 nodad
    on "$ns" ip link set eth0 up
    mkdir -p "$work/$ns/etc"
    cat > "$work/$ns/etc/ampulex.toml" <<TOML
[server]
name = "$ns"
[dns]
bind = ["10.9.0.$number"]
[panel]
bind = ["lan", "localhost"]
tls = "off"
TOML
done
# Nobody can take the last one, which must not cost the pair the others.
cat >> "$work/one/etc/ampulex.toml" <<TOML
[pair]
prefer = "first"
addresses = ["$V4", "$V6", "fd0a::53"]
[[dns.record]]
name = "test.example"
value = "10.0.0.1"
TOML
cat > "$work/ask.py" <<'PYTHON'
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.5)
query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x04test\x07example\0\0\x01\0\x01"
try:
    s.sendto(query, (sys.argv[1], 53))
    sys.exit(not s.recv(512).endswith(bytes([10, 0, 0, 1])))
except OSError:
    sys.exit(1)
PYTHON

start one
start two
check "an instance alone has the addresses" yes "$(wait_until 15 has one && echo yes)"
code=$(api one POST /pair/code | sed 's/.*"code":"\([^"]*\)".*/\1/')
paired=$(api two POST /pair "{\"code\":\"$code\"}")
check "the two are paired" yes "$(echo "$paired" | grep -q '"role":"second"' && echo yes || echo "$paired")"
sleep 5
check "while both work, only the preferred one has them" yes "$(only one two && echo yes)"
peer=$(api two GET /pair | sed 's/.*"dns":\[\([^]]*\)\].*/\1/')
check "the other one is told only the address that stays" '"10.9.0.1:53"' "$peer"
check "devices get answers" yes "$(both_answer && echo yes)"

on client ip link set port-one down
check "without the first, answers come back within 10 s" yes "$(within "$(outage)" 10)"
check "the other one has the addresses" yes "$(has two && echo yes)"

on client ip link set port-one up
check "the first one gets them back, and nobody else has them" yes "$(wait_until 20 only one two && echo yes)"
check "devices notice at once" yes "$(within "$(outage)" 2)"
sleep 5
check "it stays so" yes "$(only one two && both_answer && echo yes)"

# shellcheck disable=SC2154 # set in start()
kill "$pid_one"; wait "$pid_one" || true
check "one that ends leaves no address behind" yes "$(has_none one && echo yes)"
check "after that, answers come back within 10 s" yes "$(within "$(outage)" 10)"
start one
check "after its restart, it gets them back" yes "$(wait_until 20 only one two && echo yes)"

api one PUT /config "$(api one GET /config | python3 -c 'import json, sys
document = json.load(sys.stdin)
document["config"]["pair"]["addresses"] = []
print(json.dumps({"config": document["config"], "revision": document["revision"]}))')" >/dev/null
check "without the setting, nobody has them" yes "$(wait_until 10 has_none one && wait_until 10 has_none two && echo yes)"

if [ "$failures" -gt 0 ]; then
    for ns in one two; do echo "# $ns"; tail -20 "$work/$ns/log"; on "$ns" ip addr show dev eth0; api "$ns" GET /pair; done
    echo "$failures checks failed"
    exit 1
fi
echo "all checks passed"
