#!/bin/bash
# Compares Ampulex with other filtering proxies in Docker: HTTPS through a tunnel
# and with inspection, with the same list of domains and four CPUs. Needs root,
# as compare-dns.sh, and oha (https://github.com/hatoo/oha).
#
#   sudo bench/compare-proxies.sh [rounds]
#
# The origin has a certificate of its own authority. Ampulex trusts only public
# ones, on purpose, so this builds a variant that also trusts this one.
set -euo pipefail
source=$(realpath "$(dirname "$0")/..") rounds=${1:-3}
work=$(mktemp -d)
chmod 755 "$work"
cd "$work"
net=ampulex-proxies server=172.31.8.2 origin=172.31.8.3
docker network create --subnet 172.31.8.0/24 --gateway 172.31.8.1 $net >/dev/null
trap 'docker rm -fv ampulex-compared ampulex-origin >/dev/null 2>&1; docker network rm $net >/dev/null' EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=bench root" -keyout root.key -out root.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=origin.example.org" -keyout origin.key -out origin.csr 2>/dev/null
printf 'subjectAltName=DNS:origin.example.org,DNS:x.ads7.blocked.example\nextendedKeyUsage=serverAuth\n' > ext
openssl x509 -req -in origin.csr -CA root.pem -CAkey root.key -CAcreateserial -days 30 -extfile ext -out origin.pem 2>/dev/null
# Its own authority for the proxies that need a file.
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=proxy CA" -keyout ca.key -out ca.crt 2>/dev/null
cat ca.key ca.crt > ca.pem
chmod 644 ./*

mkdir site
head -c 1000 /dev/zero | tr '\0' a > site/small.txt
head -c 100000000 /dev/zero > site/large.bin
python3 - <<'PY'
body = "".join(f'<div class="c{n}"><p>Text {n} of an ordinary page.</p><a href="/p{n}">more</a></div>\n' for n in range(1200))
open("site/page.html", "w").write(f"<!doctype html><html><head><title>Page</title></head><body>{body}</body></html>")
PY
cat > nginx.conf <<'NGINX'
worker_processes 4;
events { worker_connections 4096; }
http {
    access_log off; sendfile on; tcp_nopush on; keepalive_requests 1000000;
    types { text/html html; text/plain txt; application/octet-stream bin; }
    server { listen 443 ssl; http2 on; server_name origin.example.org; root /site;
        ssl_certificate /c/origin.pem; ssl_certificate_key /c/origin.key; ssl_protocols TLSv1.3; ssl_session_tickets off; }
}
NGINX
docker run -d --name ampulex-origin --network $net --ip $origin --cpuset-cpus 4-7 -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$work:/c:ro" -v "$work/site:/site:ro" nginx:alpine >/dev/null

docker build -q -t ampulex-bench-proxies - >/dev/null <<'DOCKER'
FROM debian:13
RUN apt-get update -q && apt-get install -y -q squid-openssl privoxy && mkdir -p /certs && chmod 777 /certs
DOCKER
seq -f 'ads%g.blocked.example' 20000 > domains.txt
sed 's/.*/||&^/' domains.txt > list.txt
cat > ampulex.toml <<TOML
[dns]
bind = ["loopback"]
allow = ["any"]
record = [{ name = "origin.example.org", value = "$origin" }, { name = "x.ads7.blocked.example", value = "$origin" }]
[panel]
bind = ["loopback"]
[filter]
list = [{ id = "list", url = "/c/list.txt" }]
[proxy]
enabled = true
bind = ["all"]
default_level = "connection"
TOML
cp ampulex.toml inspect.toml
printf '[[device]]\nid = "bench"\nmatch = ["172.31.8.1"]\npolicy = "default"\nlevel = "inspect"\n' >> inspect.toml
sed 's/^/./' domains.txt > squid-domains.txt
cat > squid.conf <<SQUID
http_port 8080 ssl-bump cert=/c/ca.pem generate-host-certificates=on dynamic_cert_mem_cache_size=16MB
sslcrtd_program /usr/lib/squid/security_file_certgen -s /tmp/ssl_db -M 16MB
tls_outgoing_options cafile=/c/root.pem
acl step1 at_step SslBump1
acl ads dstdomain "/c/squid-domains.txt"
http_access deny ads
http_access allow all
MODE
cache deny all
access_log none
cache_log /dev/null
max_filedescriptors 65536
SQUID
sed 's/^MODE/ssl_bump splice all/' squid.conf > squid-tunnel.conf
sed 's/^MODE/ssl_bump peek step1\nssl_bump bump all/' squid.conf > squid-inspect.conf
{ echo '{+block{ads}}'; sed 's/^/./' domains.txt; } > privoxy-tunnel.action
{ echo '{+https-inspection}'; echo '/'; cat privoxy-tunnel.action; } > privoxy-inspect.action
for mode in tunnel inspect; do printf 'listen-address 0.0.0.0:8080\nconfdir /etc/privoxy\nactionsfile /c/privoxy-%s.action\nca-directory /c\nca-cert-file ca.crt\nca-key-file ca.key\ncertificate-directory /certs\ntrusted-cas-file /c/root.pem\nmax-client-connections 2000\nkeep-alive-timeout 60\nconnection-sharing 1\ntoggle 1\n' $mode > privoxy-$mode.conf; done
cat > block.py <<'PY'
from mitmproxy import http
BLOCKED = set(open("/c/domains.txt").read().split())
def blocked(host):
    while host:
        if host in BLOCKED: return True
        host = host.partition(".")[2]
def http_connect(flow):
    if blocked(flow.request.host): flow.response = http.Response.make(403)
def request(flow):
    if blocked(flow.request.host): flow.response = http.Response.make(403)
PY

variant=$work/source
mkdir "$variant"
tar -C "$source" --exclude=target --exclude=node_modules --exclude=.git -cf - . | tar -C "$variant" -xf -
python3 - "$variant/crates/ampulex-proxy/src/state.rs" <<'PY'
import sys
text = open(sys.argv[1]).read()
old = "RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }"
assert old in text
open(sys.argv[1], "w").write(text.replace(old, """{
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        roots.add(CertificateDer::from_pem_file("/c/root.pem").expect("the root of the benchmark")).expect("a valid root");
        roots
    }"""))
PY
docker build -q -f "$variant/packaging/Dockerfile" -t ampulex-bench-variant "$variant" >/dev/null

start() { # <program> <tunnel|inspect>
    common=(-d --name ampulex-compared --network "$net" --ip "$server" --cpuset-cpus 0-3 --ulimit nofile=65536:65536 --no-healthcheck
        --add-host "origin.example.org:$origin" --add-host "x.ads7.blocked.example:$origin" -v "$work:/c:ro")
    case $1 in
        ampulex) [ "$2" = inspect ] && file=inspect.toml || file=ampulex.toml
            docker run "${common[@]}" -v "$work/$file:/etc/ampulex/ampulex.toml" ampulex-bench-variant ;;
        mitmproxy) [ "$2" = inspect ] && extra=() || extra=(--set 'ignore_hosts=.*')
            docker run "${common[@]}" mitmproxy/mitmproxy mitmdump -q -p 8080 -s /c/block.py --set ssl_verify_upstream_trusted_ca=/c/root.pem \
                --set flow_detail=0 "${extra[@]}" ;;
        squid) docker run "${common[@]}" ampulex-bench-proxies sh -c "/usr/lib/squid/security_file_certgen -c -s /tmp/ssl_db -M 16MB >/dev/null; chown -R proxy /tmp/ssl_db; exec squid -N -f /c/squid-$2.conf" ;;
        privoxy) docker run "${common[@]}" ampulex-bench-proxies privoxy --no-daemon "/c/privoxy-$2.conf" ;;
    esac >/dev/null
}
group() { echo "/sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' ampulex-compared).scope"; }
# See compare-dns.sh.
memory() { for pid in $(cat "$(group)/cgroup.procs"); do cat "/proc/$pid/smaps_rollup"; done | awk '/^Pss:/ {s += $2} END {printf "%.1f", s / 1024}'; }
cpu() { awk '/^usage_usec/ {print $2}' "$(group)/cpu.stat"; }
record() { printf '%s\t%s\t%s\n' "$program" "$mode: $1" "$2" | tee -a results.tsv; }
through() { taskset -c 8-"$(($(nproc) - 1))" oha --no-tui --insecure --output-format json -x http://$server:8080 --connect-to "origin.example.org:443:$origin:443" "$@"; }
measure() { # <name> <oha options...>
    local name=$1 before; shift
    before=$(cpu)
    through "$@" > result.json || { record "$name: failed" 1; return; }
    python3 - "$name" "$(($(cpu) - before))" <<'PY' | while IFS=$'\t' read -r what value; do record "$what" "$value"; done
import json, sys
name, cpu = sys.argv[1], int(sys.argv[2]); r = json.load(open("result.json"))
ok = sum(n for s, n in r["statusCodeDistribution"].items() if s == "200"); p = r["latencyPercentiles"]
print(f"{name}: requests/s\t{ok / r['summary']['total']:.0f}")
for q in ("p50", "p95", "p99"): print(f"{name}: {q} ms\t{(p[q] or 0) * 1000:.2f}")
print(f"{name}: CPU us per request\t{cpu / max(ok, 1):.0f}")
errors = sum(n for e, n in r["errorDistribution"].items() if "deadline" not in e) # Requests that the end of the test cut off.
print(f"{name}: failed\t{errors + sum(r['statusCodeDistribution'].values()) - ok}")
PY
}

# Whose certificate the client sees tells whether the proxy inspects. A proxy
# that stops inspecting, for example after failed handshakes, would look fast.
check_mode() {
    local issuer
    issuer=$(curl -skv -x http://$server:8080 -m 5 https://origin.example.org/small.txt 2>&1 | grep -i 'issuer:' || true)
    case "$mode $issuer" in
        "tunnel "*"bench root"*) ;;
        "inspect "*"bench root"* | *" ") echo "$program: expected mode: $mode | received certificate: ${issuer:-none}"; docker logs --tail 20 ampulex-compared; exit 1 ;;
        inspect*) ;;
        *) echo "$program: expected mode: tunnel | received certificate: $issuer"; exit 1 ;;
    esac
}
url=https://origin.example.org
for round in $(seq "$rounds"); do for mode in ${MODES:-tunnel inspect}; do for program in ${PROGRAMS:-ampulex mitmproxy squid privoxy}; do
    echo "# round $round: $program, $mode"
    # A new container each time, so that no measurement affects the next.
    for test in small page large new; do
        docker rm -fv ampulex-compared >/dev/null 2>&1 || true
        sync; echo 3 > /proc/sys/vm/drop_caches
        cat site/* >/dev/null # The origin does not wait for the disk.
        start "$program" "$mode"
        for _ in $(seq 100); do curl -sko /dev/null -x http://$server:8080 -m 2 $url/small.txt && break; sleep 0.2; done
        sleep 8
        check_mode
        # The origin has this name too, so only a proxy that blocks it gives no file.
        [ "$(curl -sk -x http://$server:8080 -m 5 https://x.ads7.blocked.example/small.txt | sha256sum)" != "$(sha256sum < site/small.txt)" ] || { echo "$program does not block"; exit 1; }
        [ $test != small ] || record "memory idle, MiB" "$(memory)"
        case $test in
            small) measure "1 KB, kept connections" -z 8s -c 32 $url/small.txt ;;
            page) measure "HTML page of 100 KB" -z 8s -c 8 $url/page.html ;;
            large) measure "100 MB" -n 20 -c 2 $url/large.bin ;;
            # A number of requests, because an end after some seconds breaks handshakes off.
            new) measure "new connection each time" -n 3000 -c 16 --disable-keepalive $url/small.txt ;;
        esac
        check_mode
        [ $test != new ] || record "memory after 3,000 connections, MiB" "$(memory)"
    done
    docker rm -fv ampulex-compared >/dev/null
done; done; done

echo
echo "Medians of $rounds rounds, from $work/results.tsv"
sort -t "$(printf '\t')" -k2,2 -k1,1 -k3,3g results.tsv | awk -F '\t' '
    function flush() { if (count) printf "%-52s %-10s %s\n", what, who, value[int((count + 1) / 2)] }
    $1 != who || $2 != what { flush(); count = 0; who = $1; what = $2 }
    { value[++count] = $3 } END { flush() }'
