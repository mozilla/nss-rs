// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

#![cfg(not(feature = "disable-encryption"))]
#![cfg(test)]

use nss_rs::{
    Error,
    aead::AeadAlgorithms,
    constants::{
        TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256,
        TLS_VERSION_1_2, TLS_VERSION_1_3,
    },
    hkdf::HkdfAlgorithm,
    selfencrypt::SelfEncrypt,
};
use test_fixture::fixture_init;

fn self_encrypt() -> SelfEncrypt {
    fixture_init();
    SelfEncrypt::with_algorithms(HkdfAlgorithm::HKDF_SHA2_256, AeadAlgorithms::Aes128Gcm)
        .expect("constructor works")
}

#[test]
fn se_create() {
    self_encrypt();
}

const PLAINTEXT: &[u8] = b"PLAINTEXT";
const AAD: &[u8] = b"AAD";

fn sealed() -> (SelfEncrypt, Vec<u8>) {
    let se = self_encrypt();
    let sealed = se.seal(AAD, PLAINTEXT).expect("sealing works");
    (se, sealed)
}

fn round_trip(se: &SelfEncrypt) -> Vec<u8> {
    se.open(AAD, &se.seal(AAD, PLAINTEXT).unwrap()).unwrap()
}

#[test]
fn seal_open() {
    let (se, sealed) = sealed();
    let opened = se.open(AAD, &sealed).expect("opening works");
    assert_eq!(&opened[..], PLAINTEXT);
}

#[test]
fn seal_rotate_open() {
    let (mut se, sealed) = sealed();
    se.rotate().expect("rotate should be infallible");
    let opened = se.open(AAD, &sealed).expect("opening works");
    assert_eq!(&opened[..], PLAINTEXT);
}

#[test]
fn seal_rotate_twice_open() {
    let (mut se, sealed) = sealed();
    se.rotate().expect("rotate should be infallible");
    se.rotate().expect("rotate should be infallible");
    let res = se.open(AAD, &sealed);
    assert_eq!(res.unwrap_err(), Error::SelfEncrypt);
}

#[test]
fn damage_version() {
    let (se, mut sealed) = sealed();
    sealed[0] ^= 0x80;
    let res = se.open(AAD, &sealed);
    assert_eq!(res.unwrap_err(), Error::SelfEncrypt);
}

fn assert_bad_data<T: std::fmt::Debug>(res: Result<T, Error>) {
    let Err(Error::Nss { name, .. }) = res else {
        panic!("expected SEC_ERROR_BAD_DATA, got {res:?}");
    };
    assert_eq!(name, "SEC_ERROR_BAD_DATA");
}

#[test]
fn damage_salt() {
    let (se, mut sealed) = sealed();
    sealed[4] ^= 0x10;
    let res = se.open(AAD, &sealed);
    assert_bad_data(res);
}

#[test]
fn damage_ciphertext() {
    let (se, mut sealed) = sealed();
    sealed[20] ^= 0x2f;
    let res = se.open(AAD, &sealed);
    assert_bad_data(res);
}

#[test]
fn damage_auth_tag() {
    let (se, mut sealed) = sealed();
    let idx = sealed.len() - 1;
    sealed[idx] ^= 0x3;
    let res = se.open(AAD, &sealed);
    assert_bad_data(res);
}

#[test]
fn truncate() {
    let (se, sealed) = sealed();
    let res = se.open(AAD, &sealed[0..(sealed.len() - 1)]);
    assert_bad_data(res);
}

#[test]
fn truncate_header() {
    let (se, _) = sealed();
    // Ciphertext too short to contain the salt (needs 2 byte header + 16 byte salt).
    let res = se.open(AAD, &[2, 0, 0, 0, 0]);
    assert_eq!(res.unwrap_err(), Error::SelfEncrypt);
}

#[test]
fn seal_open_all_algorithms() {
    fixture_init();
    for kdf in [
        HkdfAlgorithm::HKDF_SHA2_256,
        HkdfAlgorithm::HKDF_SHA2_384,
        HkdfAlgorithm::HKDF_SHA2_512,
    ] {
        for aead in [
            AeadAlgorithms::Aes128Gcm,
            AeadAlgorithms::Aes256Gcm,
            AeadAlgorithms::ChaCha20Poly1305,
        ] {
            let se = SelfEncrypt::with_algorithms(kdf, aead).unwrap();
            assert_eq!(round_trip(&se), PLAINTEXT, "{kdf:?} {aead:?}");
        }
    }
}

#[test]
#[expect(deprecated, reason = "Tests the deprecated constructor.")]
fn new_from_tls() {
    fixture_init();
    for cipher in [
        TLS_AES_128_GCM_SHA256,
        TLS_AES_256_GCM_SHA384,
        TLS_CHACHA20_POLY1305_SHA256,
    ] {
        let se = SelfEncrypt::new(TLS_VERSION_1_3, cipher).unwrap();
        assert_eq!(round_trip(&se), PLAINTEXT, "{cipher}");
    }
    assert_eq!(
        SelfEncrypt::new(TLS_VERSION_1_2, TLS_AES_128_GCM_SHA256).unwrap_err(),
        Error::UnsupportedVersion
    );
    assert_eq!(
        SelfEncrypt::new(TLS_VERSION_1_3, 0).unwrap_err(),
        Error::UnsupportedCipher
    );
}
