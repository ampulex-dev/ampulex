#!/bin/bash
# Compares Ampulex with other DNS filters in Docker: the same real list, the same
# names, the same upstream, four CPUs, one program at a time. Needs root, for the
# page cache and the counters of the containers.
#
#   sudo bench/compare-dns.sh <image of Ampulex> <load> <upstream> <list> [rounds]
#
# load and upstream are examples of the crate ampulex-dns. The list has AdBlock
# syntax, such as https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt.
# PROGRAMS="ampulex pihole" measures only these. Each line of results.tsv in the
# printed directory is one measurement.
set -euo pipefail
image=$1 load=$(realpath "$2") upstream=$(realpath "$3") rounds=${5:-3}
work=$(mktemp -d)
chmod 755 "$work"
cp "$4" "$work/list.txt"
cd "$work"
net=ampulex-compare gateway=172.31.7.1 server=172.31.7.2
docker network create --subnet 172.31.7.0/24 --gateway $gateway $net >/dev/null
"$upstream" $gateway:5300 10 & upstream_pid=$!
python3 -m http.server --bind $gateway 5380 >/dev/null 2>&1 & http_pid=$!
trap 'docker rm -fv ampulex-compared >/dev/null 2>&1; kill $upstream_pid $http_pid; docker network rm $net >/dev/null' EXIT

# Names in the list, names that are not, and names that nobody asked for before.
grep -oP '^\|\|\K[a-z0-9.-]+(?=\^$)' list.txt | shuf -n 400 --random-source=list.txt > blocked.txt
head -1 blocked.txt > probe.txt
# Blocky does not read AdBlock syntax. Its own syntax for a domain and all below it:
grep -oP '^\|\|\K[a-z0-9.-]+(?=\^$)' list.txt | sed 's/^/*./' > blocky.txt
seq -f 'host%g.site.example.org' 400 > allowed.txt
paste -d '\n' allowed.txt blocked.txt > known.txt
seq -f 'new%g.fresh.example.org' 60000 > fresh.txt

cat > ampulex.toml <<TOML
[dns]
bind = ["all"]
allow = ["any"]
rate_limit = 0
[[dns.pool]]
name = "main"
upstreams = ["udp://$gateway:5300"]
[panel]
bind = ["all"]
[[filter.list]]
id = "list"
url = "http://$gateway:5380/list.txt"
TOML
mkdir agh && cat > agh/AdGuardHome.yaml <<YAML
http: { address: 0.0.0.0:3000 }
dns: { bind_hosts: [0.0.0.0], port: 53, ratelimit: 0, upstream_dns: ['$gateway:5300'], bootstrap_dns: ['$gateway:5300'], cache_size: 4194304 }
filters: [{ enabled: true, url: 'http://$gateway:5380/list.txt', name: list, id: 1 }]
filtering: { protection_enabled: true, filtering_enabled: true }
schema_version: 29
YAML
cat > blocky.yml <<YAML
upstreams: { groups: { default: ['$gateway:5300'] } }
blocking: { denylists: { ads: ['http://$gateway:5380/blocky.txt'] }, clientGroupsBlock: { default: [ads] } }
ports: { dns: 53, http: 4000 }
log: { level: warn }
YAML

start() { # <program>
    # Without health checks: Docker needs 60 ms of CPU to start one, counted for the container.
    common=(-d --name ampulex-compared --network "$net" --ip "$server" --cpuset-cpus 0-3 --no-healthcheck)
    case $1 in
        ampulex) docker run "${common[@]}" -v "$work/ampulex.toml:/etc/ampulex/ampulex.toml" "$image" ;;
        adguard) rm -rf agh-run && cp -r agh agh-run && docker run "${common[@]}" -v "$work/agh-run:/opt/adguardhome/conf" adguard/adguardhome ;;
        pihole) docker run "${common[@]}" -e FTLCONF_dns_upstreams="$gateway#5300" -e FTLCONF_dns_listeningMode=all \
            -e FTLCONF_dns_rateLimit_count=0 -e FTLCONF_dns_rateLimit_interval=0 pihole/pihole ;;
        blocky) docker run "${common[@]}" -v "$work/blocky.yml:/app/config.yml" spx01/blocky ;;
    esac >/dev/null
    if [ "$1" = pihole ]; then
        until [[ $(docker exec ampulex-compared pihole status 2>/dev/null) == *listening* ]]; do sleep 0.5; done
        docker exec ampulex-compared sh -c "pihole-FTL sqlite3 /etc/pihole/gravity.db \"UPDATE adlist SET address = 'http://$gateway:5380/list.txt'\"; pihole -g" >/dev/null
    fi
}
is_filtering() { # The first bytes of a blocked answer differ, so compare the address.
    python3 - "$server" "$(cat probe.txt)" <<'PY'
import socket, sys
question = b"".join(bytes([len(l)]) + l.encode() for l in sys.argv[2].split(".")) + b"\0\0\1\0\1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.3)
try:
    s.sendto(b"\0\7\1\0\0\1\0\0\0\0\0\0" + question, (sys.argv[1], 53)); answer = s.recv(4096)
except OSError: sys.exit(1)
sys.exit(answer[3] & 15 not in (0, 3) or b"\xc0\x00\x02\x01" in answer)
PY
}
wait_for_filter() { for _ in $(seq 600); do is_filtering && return; sleep 0.1; done; echo "$1 does not block" >&2; docker logs ampulex-compared | tail -20 >&2; exit 1; }
group() { echo "/sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' ampulex-compared).scope"; }
# The proportional memory of all processes. The counters of the group leave out
# pages of files that an earlier container read first.
memory() { for pid in $(cat "$(group)/cgroup.procs"); do cat "/proc/$pid/smaps_rollup"; done | awk '/^Pss:/ {s += $2} END {printf "%.1f", s / 1024}'; }
cpu() { awk '/^usage_usec/ {print $2}' "$(group)/cpu.stat"; }
record() { printf '%s\t%s\t%s\n' "$program" "$1" "$2" | tee -a results.tsv; }
measure() { # <name> <names> <seconds> <clients> [rate]
    local before after result
    before=$(cpu)
    result=$(taskset -c 4-"$(($(nproc) - 1))" "$load" $server:53 "$2" "$3" "$4" ${5:+"$5"})
    after=$(cpu)
    record "$1: queries/s" "$(sed 's/queries\/s \([0-9]*\).*/\1/' <<< "$result")"
    for percentile in p50 p95 p99; do
        record "$1: $percentile us" "$(sed "s/.*$percentile \([0-9]*\) us.*/\1/" <<< "$result")"
    done
    record "$1: CPU us per query" "$(awk -v used=$((after - before)) -v seconds="$3" '{printf "%.1f", used / ($2 * seconds)}' <<< "$result")"
    record "$1: lost and failed" "$(sed 's/.*lost \([0-9]*\) | failed \([0-9]*\).*/\1+\2/' <<< "$result")"
}

for round in $(seq "$rounds"); do
    for program in ${PROGRAMS:-ampulex adguard pihole blocky}; do
        echo "# round $round: $program"
        sync; echo 3 > /proc/sys/vm/drop_caches
        start "$program"
        wait_for_filter "$program"
        docker restart -t 5 ampulex-compared >/dev/null
        wait_for_filter "$program"
        sleep 20
        record "memory idle, MiB" "$(memory)"
        before=$(cpu); sleep 20
        record "CPU in 20 idle seconds, ms" "$((($(cpu) - before) / 1000))"
        "$load" $server:53 known.txt 2 8 >/dev/null # Fills the cache.
        measure "known, 1 client" known.txt 8 1
        measure "known, 64 clients" known.txt 8 64
        measure "known, 5000/s" known.txt 8 64 5000
        measure "new, 2000/s" fresh.txt 30 64 2000
        record "memory after load, MiB" "$(memory)"
        docker rm -fv ampulex-compared >/dev/null
    done
done

echo
echo "Medians of $rounds rounds, from $work/results.tsv"
sort -t "$(printf '\t')" -k2,2 -k1,1 -k3,3g results.tsv | awk -F '\t' '
    function flush() { if (count) printf "%-34s %-8s %s\n", what, who, value[int((count + 1) / 2)] }
    $1 != who || $2 != what { flush(); count = 0; who = $1; what = $2 }
    { value[++count] = $3 } END { flush() }'
