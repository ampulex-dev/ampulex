# Compared with other filters

Measured on 2026-12-28 with `bench/compare-dns.sh` and `bench/compare-proxies.sh`, which anyone can repeat. Each program
ran alone in Docker with four CPUs of a Xeon E5-2680 v4 under WSL2, whose slow system calls limit all of them. The tables
show medians of three rounds.

## DNS

Ampulex (fa5229f), AdGuard Home 1.0.3, Pi-hole FTL 6.9.1 and Blocky 0.39.0, with the AdGuard DNS filter, an upstream that
answers after 10 ms, rate limits off and otherwise their own defaults. Half of the known names are blocked, the others are
in the cache. Blocky got the domains of the list in its own syntax. No program lost a query.

| | Ampulex | AdGuard Home | Pi-hole | Blocky |
|---|---|---|---|---|
| Memory, idle | **10.2 MiB** | 63.3 | 16.6 | 34.5 |
| Memory, after the load below | **16.4 MiB** | 140.0 | 96.2 | 47.7 |
| CPU time in 20 idle seconds | **0 ms** | 5 | 28 | 5 |
| One query at a time: p50 / p95 / p99 | **0.12 / 0.17 / 0.20 ms** | 0.41 / 0.49 / 0.52 | 0.16 / 0.20 / 0.24 | 0.33 / 0.40 / 0.44 |
| 5,000 queries/s: p50 / p95 / p99 | **0.16 / 0.23 / 0.26 ms** | 0.29 / 0.39 / 1.57 | 0.19 / 0.25 / 0.33 | 0.27 / 0.34 / 0.43 |
| 5,000 queries/s: CPU for each query | **90 µs** | 310 | 184 | 307 |
| 64 clients without a pause: queries/s | 16,428 | **17,213** | 10,098 | 15,717 |
| 64 clients: p50 / p95 / p99 | 3.90 / **4.09 / 4.18 ms** | **3.65** / 6.92 / 8.21 | 6.37 / 7.00 / 7.47 | 4.01 / 7.83 / 9.37 |
| 64 clients: CPU for each query | **61 µs** | 159 | 162 | 148 |
| 2,000 new names/s: p50 / p95 / p99 | **11.5 / 12.2 / 12.3 ms** | 11.9 / 12.5 / 12.6 | 868 / 2,042 / 2,135 | 11.8 / 12.5 / 12.6 |
| 2,000 new names/s: CPU for each query | **222 µs** | 730 | 580 | 631 |

AdGuard Home answers 5% more queries from 64 clients that never pause. It uses several CPUs for that, Ampulex one,
because `server.workers` is one unless you raise it. Pi-hole could not keep up with 2,000 new names per
second: queries waited for each other, and it answered 1,858 per second.

## Filtering proxies

Ampulex (fa5229f), Squid 6.13, Privoxy 4.0.0 and mitmproxy 12.3.2, with 20,000 blocked domains and nginx as the site. The
script checks before and after each measurement whose certificate the client sees, so a proxy that stopped inspecting
cannot pass for a fast one. Squid ran as one process and mitmproxy has one thread, so compare the CPU time, not only the
requests per second.

**HTTPS without inspection:**

| | Ampulex | Squid | Privoxy | mitmproxy |
|---|---|---|---|---|
| Memory, idle | 12.2 MiB | 43.7 | **9.5** | 88.0 |
| 1 KB on kept connections: requests/s | **51,241** | 9,526 | 38,378 | 3,621 |
| 1 KB: p50 / p95 / p99 | **0.55 / 0.94 / 1.36 ms** | 3.32 / 3.59 / 3.70 | 0.77 / 1.46 / 1.83 | 8.61 / 9.40 / 9.58 |
| 1 KB: CPU for each request | **68 µs** | 104 | 84 | 275 |
| Page of 100 KB: CPU for each request | **236 µs** | 248 | 456 | 414 |
| 100 MB: CPU for each download | **119 ms** | 211 | 446 | 346 |
| New connections/s | **2,805** | 1,344 | 2,259 | 260 |
| New connection: CPU | 1.03 ms | **0.72** | 1.42 | 3.83 |

**HTTPS with inspection:**

| | Ampulex | Squid | Privoxy | mitmproxy |
|---|---|---|---|---|
| Memory, idle | **13.0 MiB** | 44.1 | 14.4 | 89.4 |
| 1 KB on kept connections: requests/s | **21,116** | 3,406 | failed | 492 |
| 1 KB: p50 / p95 / p99 | **1.48 / 2.09 / 2.34 ms** | 9.16 / 9.64 / 9.93 | failed | 62.5 / 65.4 / 98.7 |
| 1 KB: CPU for each request | **180 µs** | 292 | failed | 2,035 |
| Page of 100 KB: CPU for each request | **0.95 ms** | 2.72 | failed | 2.64 |
| 100 MB: CPU for each download | **0.53 s** | 2.39 | failed | 0.83 |
| New connections/s | **1,020** | 192 | 567 | 106 |
| New connection: CPU | **2.97 ms** | 5.52 | 6.89 | 9.39 |

"Failed" means that thousands of the requests of a round failed, or half of the downloads. Privoxy did so only with
inspection on kept connections.

A new connection without inspection is the one place where Ampulex needs more CPU than another proxy: 1.03 ms against
0.72 ms for Squid.
