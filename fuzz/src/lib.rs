//! The fuzzing entry: one protobuf trace in, the lock's exit code out.

pub fn run(data: &[u8]) -> i8 {
    protobuf_ckb_syscalls::entry(data, smart_account_lock::program_entry)
}

/// The byte parsers alone (Config Cell, witness, passkey assertion), with their properties asserted.
pub fn parsers(data: &[u8]) {
    smart_account_lock::fuzz_api::parsers(data)
}
