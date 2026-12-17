# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Contexte de build : la racine de rust-mesh  (docker build -f docker/Dockerfile .)
FROM rust:1.100-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p mesh-agent

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 nftables ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/mesh /usr/local/bin/mesh
ENV MESH_STATE_DIR=/var/lib/rust-mesh \
    MESH_SOCKET=/run/rust-mesh/meshd.sock \
    RUST_LOG=info
VOLUME /var/lib/rust-mesh
EXPOSE 51820/udp
ENTRYPOINT ["mesh", "daemon"]
