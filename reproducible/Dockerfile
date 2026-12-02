# check=skip=FromPlatformFlagConstDisallowed
# Rebuilds the account lock from source, as committed in build/. Run ./reproduce.sh, or:
#
#   docker build --no-cache --platform linux/amd64 -f reproducible/Dockerfile \
#     --output type=local,dest=out .
#
# Everything that reaches the binary is pinned: the base image by digest, the C toolchain by
# package version, rustup by checksum, Rust by rust-toolchain.toml, the crates by Cargo.lock
# (with --locked) and ckb-auth by commit. The binary also carries cargo's source paths
# (/root/.cargo/registry/..., /root/.cargo/git/...), so the user (root), CARGO_HOME and the
# source folder (/src) are fixed here as well. A builder with another cargo home, or the
# rust:1.96.0-slim-bookworm image with its clang 14, gives different bytes.

# Ubuntu 24.04 as of 2026-11, by digest; amd64, the platform the committed binary was built on.
FROM --platform=linux/amd64 ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 AS build

ENV DEBIAN_FRONTEND=noninteractive
# clang compiles ckb-std's C part for the riscv target (ckb-std 1.1 build.rs).
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      clang=1:18.0-59~exp2 \
      clang-18=1:18.1.3-1ubuntu1 \
      gcc-riscv64-unknown-elf=13.2.0-11ubuntu1+12 \
      ca-certificates curl git make \
 && rm -rf /var/lib/apt/lists/*

ENV HOME=/root CARGO_HOME=/root/.cargo RUSTUP_HOME=/root/.rustup PATH=/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ARG RUSTUP_VERSION=1.28.2
ARG RUSTUP_SHA256=20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c
RUN curl -sSf -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
 && echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - \
 && chmod +x /tmp/rustup-init \
 && /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain none \
 && rm /tmp/rustup-init

WORKDIR /src
# Installs the toolchain and the riscv target that rust-toolchain.toml names.
COPY rust-toolchain.toml ./
RUN rustup toolchain install && rustc --version && clang --version | head -1

COPY crates/ckb-contract crates/ckb-contract
RUN cd crates/ckb-contract && cargo build --release --locked

# The tests, in the same toolchain: docker build --target test -f reproducible/Dockerfile .
FROM build AS test
COPY crates/ckb-contract-tests crates/ckb-contract-tests
RUN cd crates/ckb-contract-tests && cargo test --release --locked

# sha256 and the CKB data hash (blake2b-256, personalization "ckb-default-hash") of the build.
FROM --platform=linux/amd64 ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 AS hash
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends python3-minimal \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/crates/ckb-contract/target/riscv64imac-unknown-none-elf/release/smart-account-lock /out/smart-account-lock
RUN cd /out \
 && sha256sum smart-account-lock | cut -d' ' -f1 > SHA256 \
 && python3 -c "import hashlib,sys; print('0x' + hashlib.blake2b(open(sys.argv[1],'rb').read(), digest_size=32, person=b'ckb-default-hash').hexdigest())" smart-account-lock > DATA_HASH

FROM scratch AS out
COPY --from=hash /out/ /
