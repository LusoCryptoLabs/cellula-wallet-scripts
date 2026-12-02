//! The CKB-VM entry point. The lock itself is the library (src/lib.rs), so the
//! same code can also be built for the host and driven by a fuzzer.

#![no_std]
#![no_main]

mod atomics; // legacy __sync_* libcalls (ckb_types::bytes Arc); dummy-atomic covers __atomic_*

use smart_account_lock::program_entry;

ckb_std::entry!(program_entry);
// 2 MiB of heap (with the default 516 KB a witness above about 64 KB, or a passkey quorum of about
// 235, exits -1 before any signature check). The VM has 4 MiB.
ckb_std::default_alloc!({ 4 * 1024 }, { 2048 * 1024 }, 64);
