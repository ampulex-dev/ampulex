# Builds the full image:  docker build -f packaging/Dockerfile -t ampulex .
#
#   docker run -d --name ampulex -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
#     -v ampulex-config:/etc/ampulex -v ampulex-data:/var/lib ampulex

FROM oven/bun:1-alpine AS panel
WORKDIR /src/ui
COPY ui/package.json ui/bun.lock ./
RUN bun install --frozen-lockfile
COPY ui .
RUN bun run build

# Static programs need musl, but a compiler that itself runs on musl takes twice
# as long.
FROM rust:1-slim AS build
RUN apt-get update -q && apt-get install -y -q --no-install-recommends musl-tools make perl \
 && rustup target add "$(uname -m)-unknown-linux-musl"
WORKDIR /src
COPY . .
COPY --from=panel /src/ui/dist ui/dist
RUN target=$(uname -m)-unknown-linux-musl \
 && export CC_$(uname -m)_unknown_linux_musl=musl-gcc \
 && cargo build --release --locked --target "$target" -p ampulexd -p ampulex-cli \
 && mkdir -p target/release && cp "target/$target/release/ampulexd" "target/$target/release/ampulex" target/release/
# The daemon starts as root only to split into these two users.
RUN mkdir -p /image/etc/ampulex /image/usr/bin /image/var/lib \
 && cp target/release/ampulexd target/release/ampulex /image/usr/bin/ \
 && printf 'root:x:0:0::/:/\nampulex:x:953:953::/:/\nampulex-proxy:x:954:954::/:/\n' > /image/etc/passwd \
 && cp packaging/container.toml /image/etc/ampulex/ampulex.toml

# Nothing but two static programs: no shell, no libraries.
FROM scratch
COPY --from=build /image /
VOLUME ["/etc/ampulex", "/var/lib"]
EXPOSE 53/udp 53/tcp 443/tcp 853/tcp 8053 8080 8081 8082
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/bin/ampulexd", "health"]
ENTRYPOINT ["/usr/bin/ampulexd"]
