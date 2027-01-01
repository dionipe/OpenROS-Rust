# syntax=docker/dockerfile:1

# OpenROS-Rust container runtime image.
# Build from the repository root:
#   docker build -f contrib/docker/Dockerfile -t openros-rust .

ARG RUST_IMAGE=rust:1.90-bookworm
FROM ${RUST_IMAGE} AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY bin ./bin

RUN cargo build --locked --release --target x86_64-unknown-linux-musl -p openrosd

FROM debian:bookworm-slim

ENV OPENROS_CONFIG=/rw/etc/openros/config.json \
    OPENROS_IPC_SOCKET=/run/openrosd.sock \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        dropbear-bin \
        iproute2 \
        iputils-ping \
        nftables \
        openssl \
        procps \
        psmisc \
        traceroute \
        udhcpc \
        wireguard-tools \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/openrosd /bin/openrosd
COPY contrib/docker/openrosd-ssh-shell /bin/openrosd-ssh-shell
COPY contrib/docker/entrypoint.sh /usr/local/bin/openros-entrypoint

RUN chmod 0755 /bin/openrosd /bin/openrosd-ssh-shell /usr/local/bin/openros-entrypoint \
    && mkdir -p /rw /run/openros-ssh/admin/.ssh /etc/openros/packages.d /etc/dropbear

EXPOSE 22 53/udp 80 443 8291 8728 8729

ENTRYPOINT ["/usr/local/bin/openros-entrypoint"]
CMD ["openrosd", "serve"]
