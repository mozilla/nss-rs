// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

#![allow(
    clippy::unwrap_used,
    clippy::allow_attributes,
    reason = "clippy in rust 1.95 doesn't respect allow-unwrap-in-tests"
)]

use nss_rs::{hash::HashAlgorithm, mldsa, mlkem};
use test_fixture::fixture_init;

// NIST ACVP ML-KEM keyGen, tcID 51 (via NSS gtests/common/testvectors/ml-kem-keygen-vectors.h).
const MLKEM1024_SEED: &[u8; 64] = &[
    0x2b, 0x53, 0x30, 0xc4, 0xf2, 0x3b, 0xfd, 0xfd, 0x5c, 0x31, 0xf0, 0x50, 0xba, 0x3b, 0x38, 0x23,
    0x53, 0x24, 0xbf, 0x03, 0x23, 0x72, 0xfc, 0x12, 0xd0, 0x4d, 0xd0, 0x89, 0x20, 0xf0, 0xbd, 0x59,
    0x0a, 0x06, 0x4d, 0x6c, 0x06, 0xce, 0xab, 0x73, 0xe5, 0x9c, 0xfc, 0xa9, 0xff, 0x64, 0x02, 0x25,
    0x5a, 0x32, 0x6a, 0xef, 0x1e, 0x9c, 0xb6, 0x78, 0xbf, 0x36, 0x92, 0x9d, 0xaf, 0xe2, 0x9a, 0x58,
];
const MLKEM1024_PK_SHA3_256: &[u8; 32] = &[
    0x88, 0xa8, 0xfd, 0x05, 0xcd, 0x6d, 0xa0, 0x66, 0xd2, 0xba, 0xb1, 0x05, 0x29, 0x9b, 0x3e, 0xe6,
    0x66, 0x05, 0xbd, 0x5a, 0x80, 0x37, 0x60, 0xaf, 0x56, 0xa6, 0x03, 0x3c, 0xb9, 0xd3, 0xb9, 0x24,
];

// libcrux nistkats-87.json (via NSS gtests/freebl_gtest/kat/mldsa_keygen.h).
const MLDSA87_SEED: &[u8; 32] = &[
    0x7c, 0x99, 0x35, 0xa0, 0xb0, 0x76, 0x94, 0xaa, 0x0c, 0x6d, 0x10, 0xe4, 0xdb, 0x6b, 0x1a, 0xdd,
    0x2f, 0xd8, 0x1a, 0x25, 0xcc, 0xb1, 0x48, 0x03, 0x2d, 0xcd, 0x73, 0x99, 0x36, 0x73, 0x7f, 0x2d,
];
const MLDSA87_PK_SHA3_256: &[u8; 32] = &[
    0xf9, 0x3e, 0xa7, 0x0e, 0x0d, 0xb3, 0x14, 0xaa, 0x75, 0x9b, 0x9c, 0x21, 0x1e, 0xe6, 0xc7, 0xc5,
    0xf0, 0x63, 0x91, 0xd9, 0xe1, 0x33, 0xe0, 0x32, 0xa2, 0x21, 0x77, 0x54, 0xc7, 0x5e, 0x0f, 0x15,
];

#[test]
fn mlkem1024_keygen_kat() {
    fixture_init();
    let v = mlkem::Variant::MlKem1024;
    let (_, pk) = mlkem::keygen_from_seed(v, MLKEM1024_SEED).unwrap();
    let pk = pk.key_data().unwrap();
    assert_eq!(pk.len(), v.n_pk());
    assert_eq!(
        HashAlgorithm::SHA3_256.digest(pk).unwrap(),
        MLKEM1024_PK_SHA3_256
    );
}

#[test]
fn mlkem_round_trip() {
    fixture_init();
    for v in [mlkem::Variant::MlKem768, mlkem::Variant::MlKem1024] {
        let (sk, pk) = mlkem::keygen_from_seed(v, &[7; mlkem::N_SK]).unwrap();
        assert_eq!(pk.key_data().unwrap().len(), v.n_pk());
        let pk = mlkem::import_public_key(v, pk.key_data().unwrap()).unwrap();
        let (ss, mut ct) = mlkem::encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), v.n_enc());
        assert_eq!(mlkem::decapsulate(&sk, &ct).unwrap(), ss);

        // Implicit rejection: a modified ciphertext gives a different secret.
        ct[0] ^= 1;
        assert_ne!(mlkem::decapsulate(&sk, &ct).unwrap(), ss);
        // NSS checks the ciphertext length.
        assert!(mlkem::decapsulate(&sk, &ct[1..]).is_err());
    }
}

#[test]
fn mlkem_bad_public_key() {
    fixture_init();
    let v = mlkem::Variant::MlKem1024;

    // One byte short: rejected on import.
    assert!(mlkem::import_public_key(v, &vec![0; v.n_pk() - 1]).is_err());

    // All 12-bit coefficients 0xfff, which is not below q = 3329.  Import only
    // checks the length; NSS applies the FIPS 203 modulus check on encapsulation.
    let pk = mlkem::import_public_key(v, &vec![0xff; v.n_pk()]).unwrap();
    assert!(mlkem::encapsulate(&pk).is_err());
}

#[test]
fn mldsa87_keygen_kat() {
    fixture_init();
    let v = mldsa::Variant::MlDsa87;
    let (_, pk) = mldsa::keygen_from_seed(v, MLDSA87_SEED).unwrap();
    let pk = pk.key_data().unwrap();
    assert_eq!(pk.len(), v.n_pk());
    assert_eq!(
        HashAlgorithm::SHA3_256.digest(pk).unwrap(),
        MLDSA87_PK_SHA3_256
    );
}

#[test]
fn mldsa_sign_verify() {
    fixture_init();
    let msg = b"sign me!";
    for v in [
        mldsa::Variant::MlDsa44,
        mldsa::Variant::MlDsa65,
        mldsa::Variant::MlDsa87,
    ] {
        let (sk, pk) = mldsa::keygen_from_seed(v, &[3; mldsa::N_SK]).unwrap();
        let pk = mldsa::import_public_key(v, pk.key_data().unwrap()).unwrap();
        let sig = mldsa::sign(&sk, msg, b"ctx").unwrap();
        assert_eq!(sig.len(), v.n_sig());
        assert!(mldsa::verify(&pk, msg, b"ctx", &sig).unwrap());
        assert!(!mldsa::verify(&pk, msg, b"", &sig).unwrap());
        assert!(!mldsa::verify(&pk, b"other", b"ctx", &sig).unwrap());

        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(!mldsa::verify(&pk, msg, b"ctx", &bad).unwrap());
        // NSS checks the signature length.
        assert!(!mldsa::verify(&pk, msg, b"ctx", &sig[1..]).unwrap());
    }
}

#[test]
fn mldsa_bad_inputs() {
    fixture_init();
    let msg = b"sign me!";
    let (sk, _) = mldsa::keygen_from_seed(mldsa::Variant::MlDsa87, &[3; mldsa::N_SK]).unwrap();
    assert!(mldsa::sign(&sk, msg, &[0; mldsa::MAX_CONTEXT_LEN + 1]).is_err());

    let (kem_sk, _) =
        mlkem::keygen_from_seed(mlkem::Variant::MlKem1024, &[7; mlkem::N_SK]).unwrap();
    assert!(mldsa::sign(&kem_sk, msg, b"").is_err());
}
