#![no_main]
#[allow(dead_code)]
#[path = "../../src/crypto.rs"]
mod crypto;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut decoder = crypto::Decoder::fuzz_new(data);
    for _ in 0..128 {
        match decoder.frame(crypto::CHUNK) {
            Ok(Some(_)) => {}
            _ => break,
        }
    }
});
