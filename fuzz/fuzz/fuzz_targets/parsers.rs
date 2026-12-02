#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    smart_account_lock_fuzzer::parsers(data);
});
