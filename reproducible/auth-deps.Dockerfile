# check=skip=FromPlatformFlagConstDisallowed
# Rebuilds, from nervosnetwork/ckb-auth, auth_libecc (deployed with the lock) and
# secp256k1_data_20210801 (tests only), the way the committed ones were built, and the test stub
# accept_all.so from crates/ckb-contract-tests/test-libs. Run ./reproduce-auth-deps.sh.
# README.md (Libraries) says what matches and what does not.
FROM --platform=linux/amd64 ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 AS build

ENV DEBIAN_FRONTEND=noninteractive
# The glibc riscv cross compiler. The committed auth_libecc names this compiler in its .comment
# section: "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0". gcc builds ckb-auth's host tool that
# dumps the secp256k1 tables.
RUN apt-get update -qq \
 && apt-get install -y -qq \
      gcc-riscv64-linux-gnu=4:13.2.0-7ubuntu1 \
      gcc-13-riscv64-linux-gnu=13.3.0-6ubuntu2~24.04.1cross1 \
      gcc libc6-dev autoconf automake libtool ca-certificates git make \
 && rm -rf /var/lib/apt/lists/*

ARG UPSTREAM_COMMIT=7c207fb68feeb299ad6eb441551a2ecfe020f180
WORKDIR /root
RUN git clone -q https://github.com/nervosnetwork/ckb-auth \
 && cd ckb-auth \
 && git checkout -q "${UPSTREAM_COMMIT}" \
 && git submodule update --init --recursive -q

WORKDIR /root/ckb-auth
# Ubuntu's cross gcc turns the stack protector on by default, and these freestanding builds have
# no __stack_chk_* to link, so it is turned off (the sed reaches CFLAGS and CFLAGS_LIBECC).
RUN sed -i 's/-fPIC/-fPIC -fno-stack-protector/' Makefile \
 && mkdir -p build \
 && make build/secp256k1_data_info_20210801.h build/secp256k1_data_20210801 TARGET=riscv64-linux-gnu \
 && make build/auth_libecc TARGET=riscv64-linux-gnu

# The test stub, with no build id so that its bytes do not depend on the folder.
COPY crates/ckb-contract-tests/test-libs/accept_all.c /root/test-libs/accept_all.c
RUN riscv64-linux-gnu-gcc -O2 -fPIC -fno-stack-protector -nostdlib -shared -Wl,--build-id=none -o /root/test-libs/accept_all.so /root/test-libs/accept_all.c

FROM scratch AS out
COPY --from=build /root/ckb-auth/build/auth_libecc /root/ckb-auth/build/secp256k1_data_20210801 /root/test-libs/accept_all.so /
