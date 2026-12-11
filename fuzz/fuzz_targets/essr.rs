#![no_main]
#![forbid(unsafe_code)]

use keri_cesr::{
    bytes::utf8_text,
    counter::{Counter, CounterCode},
    crypto::cipher::Decrypter,
    payload::PayloadType,
    texter::ByteText,
};
use libfuzzer_sys::fuzz_target;

// Deterministic public fuzz key; never a production secret.
const FIXED_PRIVATE_KEY: [u8; 32] = [0x42; 32];

fuzz_target!(|data: &[u8]| {
    let _ = PayloadType::parse_qb2(data);
    let _ = PayloadType::parse_qb64_bytes(data);
    let _ = ByteText::parse_qb2(data);
    if let Ok(text) = utf8_text(data) {
        // A payload group and its byte-text payloads must re-encode to the input.
        if let Ok(parsed) = Counter::parse_qb64(text)
            && matches!(
                parsed.counter().code(),
                CounterCode::ESSR_PAYLOADS | CounterCode::BIG_ESSR_PAYLOADS
            )
        {
            let mut rest = text.get(parsed.consumed()..).unwrap_or_default();
            for _ in 0..parsed.counter().count() {
                let Ok(payload) = ByteText::parse_qb64(rest) else { break };
                assert_eq!(payload.value().qb64().ok().as_deref(), rest.get(..payload.consumed()));
                rest = rest.get(payload.consumed()..).unwrap_or_default();
            }
        }
    }
    if let Ok(decrypter) = Decrypter::from_raw(&FIXED_PRIVATE_KEY) {
        let _ = decrypter.unseal(data);
    }
});
