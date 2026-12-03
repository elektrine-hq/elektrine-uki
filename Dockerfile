# syntax=docker/dockerfile:1

ARG RUST_IMAGE="rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c"
ARG DEBIAN_IMAGE="debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc"
ARG SOURCE_DATE_EPOCH=0
ARG NETBIRD_VERSION="0.84.1"
ARG NETBIRD_SHA256="f15fa32026307d58e41f8a7905d5f5448f902b3cb9af912f807fcc90aba18ded"

FROM ${RUST_IMAGE} AS maid-builder
ARG SOURCE_DATE_EPOCH=0
WORKDIR /build

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

COPY maid-node/Cargo.toml maid-node/Cargo.lock ./
COPY maid-node/src/ ./src/

RUN find src -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo build --locked --release --bin maid-node

FROM ${RUST_IMAGE} AS mta-builder
ARG SOURCE_DATE_EPOCH=0
WORKDIR /build

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      pkg-config \
 && rm -rf /var/lib/apt/lists/*

COPY elektrine-mta/Cargo.toml elektrine-mta/Cargo.lock ./
COPY elektrine-mta/crates/ ./crates/

RUN find crates -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo build --locked --release --bin mta-inbound --bin mta-outbound --bin monarch

FROM ${RUST_IMAGE} AS kt-witness-builder
ARG SOURCE_DATE_EPOCH=0
WORKDIR /build/elektrine-suite

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      pkg-config \
 && rm -rf /var/lib/apt/lists/*

COPY elektrine-suite/ /build/elektrine-suite/
COPY elektrine-mta/crates/elektrine-core/ /build/elektrine-mta/crates/elektrine-core/

RUN find crates ../elektrine-mta/crates/elektrine-core -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo build --locked --release --bin kt-witness

FROM ${DEBIAN_IMAGE} AS netbird-fetch
ARG NETBIRD_VERSION
ARG NETBIRD_SHA256

RUN apt-get update && apt-get install -y --no-install-recommends \
      curl \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL -o /tmp/netbird.tar.gz \
      "https://github.com/netbirdio/netbird/releases/download/v${NETBIRD_VERSION}/netbird_${NETBIRD_VERSION}_linux_amd64.tar.gz" \
 && echo "${NETBIRD_SHA256}  /tmp/netbird.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/netbird.tar.gz -C /usr/bin netbird \
 && chmod 0755 /usr/bin/netbird \
 && rm -f /tmp/netbird.tar.gz

FROM ${DEBIAN_IMAGE} AS uki-builder-base
ARG SOURCE_DATE_EPOCH=0

ENV DEBIAN_FRONTEND=noninteractive \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}

RUN apt-get update && apt-get install -y --no-install-recommends \
      mmdebstrap \
      systemd-boot-efi \
      binutils \
      cpio \
      zstd \
      xz-utils \
      squashfs-tools \
      busybox-static \
      python3 \
      ca-certificates \
      debian-archive-keyring \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY --from=maid-builder /build/target/release/maid-node /usr/local/bin/maid-node
COPY deploy/ /src/deploy/
COPY scripts/ /src/scripts/
COPY elektrine-mta/config/rspamd/ /src/elektrine-mta/config/rspamd/

RUN mkdir -p /out

FROM uki-builder-base AS uki-builder-maid-node

FROM uki-builder-base AS uki-builder-mx
COPY --from=mta-builder /build/target/release/mta-inbound /usr/local/bin/mta-inbound
COPY --from=mta-builder /build/target/release/mta-outbound /usr/local/bin/mta-outbound
COPY --from=mta-builder /build/target/release/monarch /usr/local/bin/monarch
COPY --from=kt-witness-builder /build/elektrine-suite/target/release/kt-witness /usr/local/bin/kt-witness
COPY --from=netbird-fetch /usr/bin/netbird /usr/bin/netbird
