.PHONY: build test reproduce reproduce-auth-deps test-container fmt clean

# Local build and tests. Needs rustup (rust-toolchain.toml picks Rust 1.96.0 and the riscv target)
# and clang 18. A local build gives the committed bytes only in the same environment as
# reproducible/Dockerfile; use `make reproduce` to compare.
build:
	cd crates/ckb-contract && cargo build --release --locked

# The lock's tests in CKB-VM (host target, ckb-testtool). Builds the lock first.
test: build
	cd crates/ckb-contract-tests && cargo test --release --locked

# Rebuild the lock in the pinned container and compare it with build/ (needs Docker).
reproduce:
	./reproduce.sh

# Rebuild the ckb-auth libraries and the test stub, and compare them (needs Docker).
reproduce-auth-deps:
	./reproduce-auth-deps.sh

# The same tests, in the pinned container (needs Docker).
test-container:
	docker build --platform linux/amd64 --target test -f reproducible/Dockerfile .

fmt:
	cd crates/ckb-contract && cargo fmt

clean:
	cd crates/ckb-contract && cargo clean
	cd crates/ckb-contract-tests && cargo clean
	rm -rf out out-auth-deps
