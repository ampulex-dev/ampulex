#!/bin/sh
# Checks the resource budgets on Linux. Fails when one is exceeded.
#
#   bench/budgets.sh <standard ampulexd> <minimal ampulexd> [load generator]
#
# The three scenarios are those of the plan: minimal and standard with 500,000
# domains, and standard with every feature on.
set -eu

standard=$(realpath "$1")
minimal=$(realpath "$2")
load=${3:+$(realpath "$3")}
work=$(mktemp -d)
failures=0
daemon=
daemons=

stop() { for pid in $daemons; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done; daemons=; }
trap 'stop; rm -rf "$work" || true' EXIT
# A process that is gone uses no memory and would pass every budget.
check_running() { # <name>
    kill -0 "$daemon" 2>/dev/null || { echo "$1 ended by itself"; cat "$work/$1/log"; exit 1; }
}

budget() { # <description> <used> <limit> <unit>
    if [ "$2" -le "$3" ]; then verdict=ok; else verdict=EXCEEDED; failures=$((failures + 1)); fi
    printf '%-8s %-44s %6s of %s %s\n' "$verdict" "$1" "$2" "$3" "$4"
}

tree() { # All processes of the daemon.
    echo "$1"
    for child in $(cat "/proc/$1/task/"*/children 2>/dev/null); do tree "$child"; done
}
# Memory that belongs to these processes, counting shared pages once.
memory() { for pid in $(tree "$daemon"); do awk '/^Pss:/ {print $2}' "/proc/$pid/smaps_rollup"; done | awk '{s += $1} END {print int(s / 1024 + 0.999)}'; }
resident() { for pid in $(tree "$daemon"); do awk '/^VmRSS/ {print $2}' "/proc/$pid/status"; done | awk '{s += $1} END {print int(s / 1024 + 0.999)}'; }
written() { for pid in $(tree "$daemon"); do awk '/^write_bytes/ {print $2}' "/proc/$pid/io"; done | awk '{s += $1} END {print s + 0}'; }
api() {
    token=$(sed 's/.*"token":"\([^"]*\)".*/\1/' "$1/data/local.json")
    curl -s -H "Authorization: Bearer $token" "http://127.0.0.1:$panel_port/api/v1$2"
}

awk 'BEGIN { srand(7); for (n = 0; n < 500000; n++) printf "||%x-%d.ads%d.example^\n", int(rand() * 1e9), n, n % 9973 }' > "$work/list.txt"
# The size of a common browser list, for the scenario with inspection.
awk 'BEGIN { for (n = 0; n < 60000; n++) print n % 2 ? "/ads/" n "/banner*.js$script,third-party" : "site" n ".example##.ad-" n }' >> "$work/list.txt"
{ for n in $(seq 1 400); do echo "host$n.example"; done; awk 'NR <= 500000 && NR % 5000 == 1 { gsub(/[|^]/, ""); print }' "$work/list.txt"; } > "$work/names.txt"

run() { # <name> <program> <extra configuration> [offset of its ports]
    dns_port=$((5453 + ${4:-0})) panel_port=$((8053 + ${4:-0}))
    directory=$work/$1
    mkdir "$directory"
    cat > "$directory/ampulex.toml" <<TOML
[dns]
bind = ["127.0.0.1"]
port = $dns_port
[[dns.record]]
name = "*.example"
value = "192.0.2.1"
[panel]
bind = ["127.0.0.1"]
port = $panel_port
[[filter.list]]
id = "bench"
url = "$work/list.txt"
$3
TOML
    "$2" --config "$directory/ampulex.toml" --data "$directory/data" 2> "$directory/log" &
    daemon=$!
    daemons="$daemons $daemon"
    for _ in $(seq 1 150); do
        api "$directory" /status 2>/dev/null | grep -q '"blocked_domains":500000' && break
        kill -0 "$daemon" || { cat "$directory/log"; exit 1; }
        sleep 0.2
    done
    case $3 in *enabled*) for _ in $(seq 1 300); do
        api "$directory" /proxy | grep -q '"rules":[1-9]' && break
        sleep 0.2
    done ;; esac
    api "$directory" /status | grep -q '"blocked_domains":500000' || { echo "$1 did not start"; cat "$directory/log"; exit 1; }
    [ -z "$load" ] || echo "         $1: $("$load" 127.0.0.1:$dns_port "$work/names.txt" 5 32)"
    sleep 5
    check_running "$1"
}

megabytes() { echo $((($(stat -c %s "$1") + 999999) / 1000000)); }
budget "minimal: program size" "$(megabytes "$minimal")" 10 MB
budget "standard: program size" "$(megabytes "$standard")" 30 MB

# Builds without the proxy are made with AWS_LC_SYS_NO_JITTER_ENTROPY=1. If that
# stops working, this takes about ten times as long.
startup() { # <program>: CPU time of the first two seconds without lists, in ms
    directory=$work/startup
    mkdir "$directory"
    printf '[dns]\nbind = ["127.0.0.1"]\nport = 5453\n[panel]\nbind = ["127.0.0.1"]\n[filter]\nlist = []\n' > "$directory/ampulex.toml"
    "$1" --config "$directory/ampulex.toml" --data "$directory/data" 2> "$directory/log" &
    daemon=$!
    daemons=$daemon
    sleep 2
    kill -0 "$daemon" || { cat "$directory/log"; exit 1; }
    used=$(cat "/proc/$daemon/task/"*/schedstat | awk '{s += $1} END {print int(s / 1e6 + 0.999)}')
    stop
}
startup "$minimal"
budget "minimal: CPU time at startup" "$used" 40 ms

run minimal "$minimal" "" 0
minimal_daemon=$daemon
budget "minimal: resident memory, 500k domains" "$(resident)" 40 MiB
run standard "$standard" "" 1
standard_daemon=$daemon
budget "standard: resident memory, 500k domains" "$(resident)" 60 MiB
daemon=$minimal_daemon; minimal_written=$(written)
daemon=$standard_daemon; standard_written=$(written)
sleep 30
check_running standard
budget "standard: disk writes in 30 idle seconds" "$(($(written) - standard_written))" 0 bytes
daemon=$minimal_daemon
check_running minimal
budget "minimal: disk writes in 30 idle seconds" "$(($(written) - minimal_written))" 0 bytes
stop

run full "$standard" '[proxy]
enabled = true
bind = ["127.0.0.1"]
[enroll]
bind = ["127.0.0.1"]
[[device]]
id = "bench"
match = ["127.0.0.1"]
policy = "default"
level = "inspect"'
budget "all features: resident memory, 500k domains" "$(resident)" 150 MiB
echo "         all features: proportional memory $(memory) MiB"

[ "$failures" -eq 0 ] || { echo "$failures budgets exceeded"; exit 1; }
