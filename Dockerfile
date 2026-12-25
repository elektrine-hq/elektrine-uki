# syntax=docker/dockerfile:1

ARG RUST_IMAGE="rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c"
ARG DEBIAN_IMAGE="debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc"
ARG GO_IMAGE="golang:1.25-bookworm@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f"
ARG SOURCE_DATE_EPOCH=0
ARG UKI_BUILDER_DEBIAN_SNAPSHOT="20261201T000000Z"
ARG UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT="1"

FROM ${GO_IMAGE} AS caddy-builder
ARG SOURCE_DATE_EPOCH=0
ENV GOTOOLCHAIN=local
WORKDIR /build
COPY deploy/uki/caddy-elektrine-dns/go.mod deploy/uki/caddy-elektrine-dns/go.sum ./
RUN go mod download
COPY deploy/uki/caddy-elektrine-dns/main.go ./
RUN touch -d "@${SOURCE_DATE_EPOCH}" main.go \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -buildid=" -o /out/caddy-v2 .

FROM ${RUST_IMAGE} AS rust-build-tools
ARG SOURCE_DATE_EPOCH=0
ARG UKI_BUILDER_DEBIAN_SNAPSHOT="20261201T000000Z"
ARG UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT="1"
RUN set -eu; \
    install_pkgs() { \
      apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config; \
    }; \
    if [ -n "${UKI_BUILDER_DEBIAN_SNAPSHOT}" ]; then \
      echo "${UKI_BUILDER_DEBIAN_SNAPSHOT}" | grep -Eq '^[0-9]{8}T[0-9]{6}Z$' || { echo "ERROR: invalid UKI_BUILDER_DEBIAN_SNAPSHOT" >&2; exit 1; }; \
      cp -a /etc/apt/sources.list.d /tmp/apt-sources.bak 2>/dev/null || true; \
      rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list; \
      printf 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm-updates main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' \
        "${UKI_BUILDER_DEBIAN_SNAPSHOT}" "${UKI_BUILDER_DEBIAN_SNAPSHOT}" "${UKI_BUILDER_DEBIAN_SNAPSHOT}" > /etc/apt/sources.list; \
      printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "3";\n' > /etc/apt/apt.conf.d/99-snapshot; \
      if ! install_pkgs; then \
        if [ "${UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT}" = "0" ]; then \
          echo "WARN: builder snapshot ${UKI_BUILDER_DEBIAN_SNAPSHOT} unreachable; falling back to live bookworm" >&2; \
          rm -f /etc/apt/sources.list /etc/apt/apt.conf.d/99-snapshot; \
          cp -a /tmp/apt-sources.bak/. /etc/apt/sources.list.d/ 2>/dev/null || true; \
          install_pkgs; \
        else \
          echo "ERROR: pinned builder Debian snapshot ${UKI_BUILDER_DEBIAN_SNAPSHOT} failed (set UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT=0 only to opt out)" >&2; \
          exit 1; \
        fi; \
      fi; \
      rm -rf /tmp/apt-sources.bak; \
    else \
      install_pkgs; \
    fi; \
    rm -rf /var/lib/apt/lists/*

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

FROM rust-build-tools AS mta-builder
ARG SOURCE_DATE_EPOCH=0
WORKDIR /build

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

COPY elektrine-mta/Cargo.toml elektrine-mta/Cargo.lock ./
COPY elektrine-mta/crates/ ./crates/

RUN find crates -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo build --locked --release --bin mta-inbound --bin mta-outbound --bin monarch

FROM rust-build-tools AS kt-witness-builder
ARG SOURCE_DATE_EPOCH=0
WORKDIR /build/elektrine-suite

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

COPY elektrine-suite/ /build/elektrine-suite/
COPY elektrine-mta/crates/elektrine-core/ /build/elektrine-mta/crates/elektrine-core/

RUN find crates ../elektrine-mta/crates/elektrine-core -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo build --locked --release --bin kt-witness --bin elektrined

FROM ${RUST_IMAGE} AS uki-seal-builder
ARG SOURCE_DATE_EPOCH=0
WORKDIR /build

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

COPY elektrine-mta/Cargo.toml elektrine-mta/Cargo.lock ./
COPY elektrine-mta/crates/ ./crates/

RUN find crates -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo build --locked --release --bin uki-seal \
 && cp target/release/uki-seal /usr/local/bin/uki-seal-prod \
 && cargo build --locked --release --features test-hooks --bin uki-seal \
 && cp target/release/uki-seal /usr/local/bin/uki-seal-test

FROM rust-build-tools AS edge-builder
ARG SOURCE_DATE_EPOCH=0
WORKDIR /build

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

COPY elektrine-mta/Cargo.toml elektrine-mta/Cargo.lock ./
COPY elektrine-mta/crates/ ./crates/

RUN find crates -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo build --locked --release --bin elektrine-edge --bin monarch --bin elektrine-dns-mirror --bin elektrine-node-apps

FROM ${DEBIAN_IMAGE} AS uki-builder-base
ARG SOURCE_DATE_EPOCH=0
ARG UKI_BUILDER_DEBIAN_SNAPSHOT="20261201T000000Z"
ARG UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT="1"

ENV DEBIAN_FRONTEND=noninteractive \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    UKI_BUILDER_DEBIAN_SNAPSHOT=${UKI_BUILDER_DEBIAN_SNAPSHOT}

# Copy CA trust store from the digest-pinned Rust Debian Bookworm stage so
# uki-builder-base fetches snapshot.debian.org strictly over HTTPS (closing
# plaintext HTTP APT rollback/freeze attacks on systemd-boot-efi & busybox-static).
COPY --from=rust-build-tools /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

RUN set -eu; \
    install_pkgs() { \
      apt-get update && apt-get install -y --no-install-recommends \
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
        debian-archive-keyring; \
    }; \
    if [ -n "${UKI_BUILDER_DEBIAN_SNAPSHOT}" ]; then \
      echo "${UKI_BUILDER_DEBIAN_SNAPSHOT}" | grep -Eq '^[0-9]{8}T[0-9]{6}Z$' || { echo "ERROR: invalid UKI_BUILDER_DEBIAN_SNAPSHOT" >&2; exit 1; }; \
      cp -a /etc/apt/sources.list.d /tmp/apt-sources.bak 2>/dev/null || true; \
      rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list; \
      printf 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s bookworm-updates main\ndeb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' \
        "${UKI_BUILDER_DEBIAN_SNAPSHOT}" "${UKI_BUILDER_DEBIAN_SNAPSHOT}" "${UKI_BUILDER_DEBIAN_SNAPSHOT}" > /etc/apt/sources.list; \
      printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "3";\n' > /etc/apt/apt.conf.d/99-snapshot; \
      if ! install_pkgs; then \
        if [ "${UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT}" = "0" ]; then \
          echo "WARN: uki-builder-base snapshot ${UKI_BUILDER_DEBIAN_SNAPSHOT} unreachable; falling back to live bookworm" >&2; \
          rm -f /etc/apt/sources.list /etc/apt/apt.conf.d/99-snapshot; \
          cp -a /tmp/apt-sources.bak/. /etc/apt/sources.list.d/ 2>/dev/null || true; \
          install_pkgs; \
        else \
          echo "ERROR: pinned uki-builder-base Debian snapshot ${UKI_BUILDER_DEBIAN_SNAPSHOT} failed (set UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT=0 only to opt out)" >&2; \
          exit 1; \
        fi; \
      fi; \
      rm -rf /tmp/apt-sources.bak; \
    else \
      install_pkgs; \
    fi; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY --from=maid-builder /build/target/release/maid-node /usr/local/bin/maid-node
COPY --from=uki-seal-builder /usr/local/bin/uki-seal-prod /usr/local/bin/uki-seal
COPY --from=uki-seal-builder /usr/local/bin/uki-seal-test /usr/local/libexec/uki-seal-test
COPY deploy/ /src/deploy/
COPY apps/elektrine/priv/security/servury_measured_releases.json /src/apps/elektrine/priv/security/servury_measured_releases.json
COPY apps/elektrine/priv/security/vpsbg_measured_releases.json /src/apps/elektrine/priv/security/vpsbg_measured_releases.json
COPY apps/elektrine/priv/security/onidel_measured_releases.json /src/apps/elektrine/priv/security/onidel_measured_releases.json
COPY scripts/ /src/scripts/

RUN mkdir -p /out

FROM uki-builder-base AS uki-builder-maid

FROM uki-builder-base AS uki-builder-mx
COPY --from=mta-builder /build/target/release/mta-inbound /usr/local/bin/mta-inbound
COPY --from=mta-builder /build/target/release/mta-outbound /usr/local/bin/mta-outbound
COPY --from=mta-builder /build/target/release/monarch /usr/local/bin/monarch
COPY --from=kt-witness-builder /build/elektrine-suite/target/release/kt-witness /usr/local/bin/kt-witness

FROM uki-builder-base AS uki-builder-edge
COPY --from=edge-builder /build/target/release/elektrine-edge /usr/local/bin/elektrine-edge
COPY --from=edge-builder /build/target/release/monarch /usr/local/bin/monarch
COPY --from=kt-witness-builder /build/elektrine-suite/target/release/kt-witness /usr/local/bin/kt-witness
COPY --from=caddy-builder /out/caddy-v2 /usr/local/bin/caddy-v2

FROM uki-builder-base AS uki-builder-node
COPY --from=mta-builder /build/target/release/mta-inbound /usr/local/bin/mta-inbound
COPY --from=mta-builder /build/target/release/mta-outbound /usr/local/bin/mta-outbound
COPY --from=edge-builder /build/target/release/elektrine-edge /usr/local/bin/elektrine-edge
COPY --from=edge-builder /build/target/release/monarch /usr/local/bin/monarch
COPY --from=edge-builder /build/target/release/elektrine-dns-mirror /usr/local/bin/elektrine-dns-mirror
COPY --from=edge-builder /build/target/release/elektrine-node-apps /usr/local/bin/elektrine-node-apps
COPY --from=kt-witness-builder /build/elektrine-suite/target/release/kt-witness /usr/local/bin/kt-witness
COPY --from=kt-witness-builder /build/elektrine-suite/target/release/elektrined /usr/local/bin/elektrined
COPY --from=caddy-builder /out/caddy-v2 /usr/local/bin/caddy-v2
COPY deploy/uki/scripts/elektrine-node-bootstrap.sh /usr/local/sbin/elektrine-node-bootstrap
RUN chmod 0755 /usr/local/sbin/elektrine-node-bootstrap
