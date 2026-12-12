//! Benchmarks for sealing, opening and framing ESSR payloads.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use keri_cesr::{
    crypto::{
        cipher::{Decrypter, Encrypter},
        signer::Signer,
        verifier::KeyTransferability,
    },
    texter::ByteText,
};

/// keripy splits forwarded messages into payloads of at most 16 KiB.
const PAYLOAD_SIZE: usize = 16 * 1024;

fn benchmark_essr(criterion: &mut Criterion) {
    let payload = vec![0x5a_u8; PAYLOAD_SIZE];
    let Ok(signer) = Signer::from_seed(&[0x68_u8; 32], KeyTransferability::Transferable) else {
        return;
    };
    let Ok(encrypter) = Encrypter::from_verification_key(signer.verifier()) else {
        return;
    };
    let decrypter = Decrypter::from_signer(&signer);

    criterion.bench_function("essr_seal_16_kib", |bencher| {
        bencher.iter(|| encrypter.seal(black_box(&payload)));
    });
    if let Ok(sealed) = encrypter.seal(&payload) {
        criterion.bench_function("essr_unseal_16_kib", |bencher| {
            bencher.iter(|| decrypter.unseal(black_box(&sealed)));
        });
        if let Ok(qb64) = ByteText::new(&sealed).and_then(|text| text.qb64()) {
            criterion.bench_function("essr_byte_text_parse_16_kib", |bencher| {
                bencher.iter(|| ByteText::from_qb64(black_box(&qb64)));
            });
        }
    }
}

criterion_group!(benches, benchmark_essr);
criterion_main!(benches);
