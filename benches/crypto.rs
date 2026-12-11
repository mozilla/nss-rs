// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! Benchmarks for primitives the `blapi` feature does not affect.

#![expect(clippy::unwrap_used, reason = "This is benchmark code.")]
#![expect(
    clippy::significant_drop_tightening,
    reason = "Inherent in codspeed criterion_group! macro."
)]

mod common;

use std::{hint::black_box, iter};

use common::{CIPHERS, DATA, SIZES, secret};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use nss_rs::{
    constants::TLS_VERSION_1_3,
    ec::{
        Curve, ecdh, ecdh_keygen, ecdsa_keygen, eddsa_keygen, sign_ecdsa, sign_eddsa, verify_ecdsa,
        verify_eddsa,
    },
    hash::HashAlgorithm,
    hkdf,
    hmac::HmacAlgorithm,
    random,
};
use test_fixture::fixture_init;

fn key_schedule(c: &mut Criterion) {
    let secret = secret();
    let mut group = c.benchmark_group("key_schedule");
    for (name, cipher) in CIPHERS {
        group.bench_function(BenchmarkId::new("extract", name), |b| {
            b.iter(|| {
                hkdf::extract(TLS_VERSION_1_3, black_box(cipher), Some(&secret), &secret).unwrap()
            });
        });
        group.bench_function(BenchmarkId::new("expand_label", name), |b| {
            b.iter(|| {
                hkdf::expand_label(
                    TLS_VERSION_1_3,
                    black_box(cipher),
                    &secret,
                    &[],
                    "c hs traffic",
                )
                .unwrap()
            });
        });
    }
    group.finish();
}

fn digest(c: &mut Criterion) {
    let hmac = HmacAlgorithm::HMAC_SHA2_256;
    let hmac_key = hmac.import_key(&[0x5a; 32]).unwrap();
    let mut group = c.benchmark_group("digest");
    for size in SIZES {
        let data = vec![0x5a; size];
        for (name, hash) in [
            ("sha256", HashAlgorithm::SHA2_256),
            ("sha384", HashAlgorithm::SHA2_384),
            ("sha512", HashAlgorithm::SHA2_512),
        ] {
            group.bench_function(BenchmarkId::new(name, size), |b| {
                b.iter(|| hash.digest(black_box(&data)).unwrap());
            });
        }
        group.bench_function(BenchmarkId::new("hmac_sha256", size), |b| {
            b.iter(|| hmac.hmac(&hmac_key, black_box(&data)).unwrap());
        });
    }
    group.finish();
}

fn ec(c: &mut Criterion) {
    const NIST_CURVES: [(&str, Curve); 3] = [
        ("p256", Curve::P256),
        ("p384", Curve::P384),
        ("p521", Curve::P521),
    ];

    let mut group = c.benchmark_group("ec");
    for (name, curve) in iter::once(&("x25519", Curve::X25519)).chain(NIST_CURVES.iter()) {
        group.bench_function(BenchmarkId::new("keygen", name), |b| {
            b.iter(|| ecdh_keygen(black_box(*curve)).unwrap());
        });

        let (ours, peer) = (ecdh_keygen(*curve).unwrap(), ecdh_keygen(*curve).unwrap());
        group.bench_function(BenchmarkId::new("ecdh", name), |b| {
            b.iter(|| ecdh(&ours.private, black_box(&peer.public)).unwrap());
        });
    }

    group.bench_function(BenchmarkId::new("keygen", "ed25519"), |b| {
        b.iter(|| eddsa_keygen(black_box(Curve::Ed25519)).unwrap());
    });

    let kp = eddsa_keygen(Curve::Ed25519).unwrap();
    let sig = sign_eddsa(&kp.private, DATA).unwrap();
    group.bench_function(BenchmarkId::new("sign", "ed25519"), |b| {
        b.iter(|| sign_eddsa(&kp.private, black_box(DATA)).unwrap());
    });
    group.bench_function(BenchmarkId::new("verify", "ed25519"), |b| {
        b.iter(|| assert!(verify_eddsa(&kp.public, black_box(DATA), &sig).unwrap()));
    });

    for (name, curve) in NIST_CURVES {
        // Leave the keygen benchmark for these to `ecdh_keygen`, which is close enough.

        let kp = ecdsa_keygen(curve).unwrap();
        let sig = sign_ecdsa(&kp.private, HashAlgorithm::SHA2_256, DATA).unwrap();
        group.bench_function(BenchmarkId::new("sign", name), |b| {
            b.iter(|| sign_ecdsa(&kp.private, HashAlgorithm::SHA2_256, black_box(DATA)).unwrap());
        });
        group.bench_function(BenchmarkId::new("verify", name), |b| {
            b.iter(|| {
                assert!(
                    verify_ecdsa(&kp.public, HashAlgorithm::SHA2_256, black_box(DATA), &sig)
                        .unwrap()
                );
            });
        });
    }
    group.finish();
}

/// QUIC draws connection IDs, stateless reset tokens and similar from here.
fn rng(c: &mut Criterion) {
    let mut group = c.benchmark_group("random");
    group.bench_function("1", |b| b.iter(random::<1>));
    group.bench_function("16", |b| b.iter(random::<16>));
    group.finish();
}

criterion_group! {
    name = benches;
    config = { fixture_init(); Criterion::default() };
    targets = key_schedule, digest, ec, rng
}
criterion_main!(benches);
