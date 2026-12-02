# Fuzzing the lock with ckb-script-fuzzing-toolkit, as docs.nervos.org/docs/script/fuzzing-ckb-scripts
# describes. Run on Linux (x86_64), from this directory. See README.md.
TOP := $(abspath ..)
TOOLKIT := target/toolkit
TOOLKIT_REV := 590590e5
UTILS := $(TOOLKIT)/crates/ckb-vm-fuzzing-utils/src/lib.rs
PROTO := $(TOOLKIT)/crates/protobuf-ckb-syscalls/src/lib.rs
JOBS := 1
FUZZ_ARGS :=

toolkit: $(TOOLKIT)/.patched

# ckb-std 1.1.0 types the place and bounds of exec and spawn, which the toolkit still passes as
# usize. The lock calls neither; these edits only let the toolkit build against 1.1.0.
$(TOOLKIT)/.patched:
	rm -rf $(TOOLKIT)
	git clone -q https://github.com/xxuejie/ckb-script-fuzzing-toolkit $(TOOLKIT)
	git -C $(TOOLKIT) checkout -q $(TOOLKIT_REV)
	sed -i 's/_place: usize,/_place: ckb_std::ckb_constants::Place,/; s/_bounds: usize,/_bounds: ckb_std::syscalls::traits::Bounds,/' $(PROTO)
	sed -i 's/let place = machine.registers()\[A2\].to_u64() as usize;/let place = if machine.registers()[A2].to_u64() == 0 { ckb_std::ckb_constants::Place::Cell } else { ckb_std::ckb_constants::Place::Witness };/' $(UTILS)
	sed -i 's/let bounds = machine.registers()\[A3\].to_u64() as usize;/let bounds = ckb_std::syscalls::traits::Bounds::from(machine.registers()[A3].to_u64());/' $(UTILS)
	touch $@

# The lock's own build stays in crates/ckb-contract/target, where the tests load it from, whatever
# CARGO_TARGET_DIR says for the host crates.

# Seeds: every transaction the lock's tests verify, dumped while they run on the real lock, then
# traced once per group of the lock with the binary inside swapped for one built like the fuzzer
# (no ckb-auth), so each trace follows the syscalls the fuzzer will replay.
LOCK := $(TOP)/crates/ckb-contract/target/riscv64imac-unknown-none-elf/release/smart-account-lock
seeds: toolkit
	rm -rf seeds corpus && mkdir -p seeds
	cd $(TOP)/crates/ckb-contract && env -u CARGO_TARGET_DIR cargo build --release --no-default-features
	cp $(LOCK) seeds/lock-no-auth.bin
	cd $(TOP)/crates/ckb-contract && env -u CARGO_TARGET_DIR cargo build --release
	cp $(LOCK) seeds/lock.bin
	cd $(TOP)/crates/ckb-contract-tests && FUZZ_DUMP_DIR=$(CURDIR)/seeds cargo test --release --no-fail-fast -q
	bash trace-seeds.sh seeds corpus seeds/lock.bin seeds/lock-no-auth.bin

# The same transactions traced through a lock built with fuzz-accept-signatures: it follows the
# real lock's path past each valid signature, without the library loads. Then the parser seeds.
seeds-signed: seeds/lock.bin
	cd $(TOP)/crates/ckb-contract && env -u CARGO_TARGET_DIR cargo build --release --no-default-features --features fuzz-accept-signatures
	cp $(LOCK) seeds/lock-accept.bin
	rm -rf corpus-signed corpus-parsers
	bash trace-seeds.sh seeds corpus-signed seeds/lock.bin seeds/lock-accept.bin
	python3 parser-seeds.py seeds corpus-parsers

build: toolkit
	cargo build --release

# -O: without it cargo fuzz turns on debug assertions, and ckb-std asserts that two reads of one
# item agree, which CKB-VM guarantees and replayed syscall answers do not (known/). Overflow checks
# stay on through the profile.
fuzz: toolkit
	cargo +nightly fuzz run -O --jobs $(JOBS) lock corpus -- $(FUZZ_ARGS)

# The lock past its signature checks (every signature taken as valid): the cap, the quorum count and
# the rules after them, the passkey parser.
fuzz-signed: toolkit
	cargo +nightly fuzz run -O --features accept-signatures --jobs $(JOBS) lock corpus-signed -- $(FUZZ_ARGS)

# The byte parsers alone, with their properties asserted (src/fuzz_api.rs in the lock).
fuzz-parsers: toolkit
	cargo +nightly fuzz run -O --jobs $(JOBS) parsers corpus-parsers -- $(FUZZ_ARGS)

clean:
	rm -rf target fuzz/target seeds corpus corpus-signed corpus-parsers fuzz/artifacts

.PHONY: toolkit seeds seeds-signed build fuzz fuzz-signed fuzz-parsers clean
