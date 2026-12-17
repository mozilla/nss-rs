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

use nss_rs::{
    mldsa, mlkem,
    p11::{PK11_HashBuf, SECOidTag},
};
use test_fixture::fixture_init;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sha3_256(data: &[u8]) -> Vec<u8> {
    let mut out = [0u8; 32];
    let rv = unsafe {
        PK11_HashBuf(
            SECOidTag::SEC_OID_SHA3_256,
            out.as_mut_ptr(),
            data.as_ptr(),
            data.len().try_into().unwrap(),
        )
    };
    assert_eq!(rv, 0);
    out.to_vec()
}

// NIST ACVP ML-KEM keyGen, tcID 51 (via NSS gtests/common/testvectors/ml-kem-keygen-vectors.h).
#[test]
fn mlkem1024_keygen_kat() {
    fixture_init();
    let seed: [u8; 64] = [
        hex("2b5330c4f23bfdfd5c31f050ba3b38235324bf032372fc12d04dd08920f0bd59"),
        hex("0a064d6c06ceab73e59cfca9ff6402255a326aef1e9cb678bf36929dafe29a58"),
    ]
    .concat()
    .try_into()
    .unwrap();
    let (_, pk) = mlkem::keygen_from_seed(mlkem::Variant::MlKem1024, &seed).unwrap();
    let pk = pk.key_data().unwrap();
    assert_eq!(pk.len(), 1568);
    assert_eq!(
        sha3_256(pk),
        hex("88a8fd05cd6da066d2bab105299b3ee66605bd5a803760af56a6033cb9d3b924")
    );
}

#[test]
fn mlkem_round_trip() {
    fixture_init();
    for v in [mlkem::Variant::MlKem768, mlkem::Variant::MlKem1024] {
        let (sk, pk) = mlkem::keygen_from_seed(v, &[7; 64]).unwrap();
        let (ss, mut ct) = mlkem::encapsulate(&pk).unwrap();
        assert_eq!(pk.key_data().unwrap().len(), v.n_pk());
        assert_eq!(ct.len(), v.n_enc());
        assert_eq!(mlkem::decapsulate(&sk, &ct).unwrap(), ss);

        ct[0] ^= 1;
        assert_ne!(mlkem::decapsulate(&sk, &ct).unwrap(), ss);
        assert!(mlkem::decapsulate(&sk, &ct[1..]).is_err());
    }
}

#[test]
fn mlkem_bad_public_key() {
    fixture_init();
    let v = mlkem::Variant::MlKem1024;
    assert!(mlkem::import_public_key(v, &[0; 1567]).is_err());
    // Coefficients must be reduced mod q (FIPS 203 modulus check).
    assert!(mlkem::encapsulate(&mlkem::import_public_key(v, &[0xff; 1568]).unwrap()).is_err());
}

// libcrux nistkats-87.json (via NSS gtests/freebl_gtest/kat/mldsa_keygen.h).
#[test]
fn mldsa87_keygen_kat() {
    fixture_init();
    let seed: [u8; 32] = hex("7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d")
        .try_into()
        .unwrap();
    let (_, pk) = mldsa::keygen_from_seed(mldsa::Variant::MlDsa87, &seed).unwrap();
    assert_eq!(
        sha3_256(pk.key_data().unwrap()),
        hex("f93ea70e0db314aa759b9c211ee6c7c5f06391d9e133e032a2217754c75e0f15")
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
        let (sk, pk) = mldsa::keygen_from_seed(v, &[3; 32]).unwrap();
        let sig = mldsa::sign(&sk, msg, b"ctx").unwrap();
        assert_eq!(sig.len(), v.n_sig());
        assert!(mldsa::verify(&pk, msg, b"ctx", &sig).unwrap());
        assert!(!mldsa::verify(&pk, msg, b"", &sig).unwrap());
        assert!(!mldsa::verify(&pk, b"other", b"ctx", &sig).unwrap());

        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(!mldsa::verify(&pk, msg, b"ctx", &bad).unwrap());
        assert!(!mldsa::verify(&pk, msg, b"ctx", &sig[1..]).unwrap());
    }
    let (sk, _) = mldsa::keygen_from_seed(mldsa::Variant::MlDsa87, &[3; 32]).unwrap();
    assert!(mldsa::sign(&sk, msg, &[0; 256]).is_err());
}
