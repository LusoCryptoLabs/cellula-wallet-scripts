//! Replays one input (a corpus entry or a crash) and prints the lock's exit code.

fn main() {
    let path = std::env::args().nth(1).expect("usage: smart-account-lock-fuzzer <input>");
    let data = std::fs::read(&path).expect("read input");
    let code = smart_account_lock_fuzzer::run(&data);
    println!("exit code: {code}");
    std::process::exit(code as i32);
}
