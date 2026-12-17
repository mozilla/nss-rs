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
    Error,
    ec::{
        Curve, convert_to_public, ecdh, ecdh_keygen, ecdh_keygen_extractable, ecdsa_keygen,
        ecdsa_keygen_extractable, eddsa_keygen, eddsa_keygen_extractable, export_pkcs8, export_raw,
        import_pkcs8, sign_ecdsa, sign_ecdsa_raw, sign_eddsa, verify_ecdsa, verify_ecdsa_raw,
        verify_eddsa,
    },
    hash::HashAlgorithm,
};
use test_fixture::fixture_init;

const DATA: &[u8] = b"sign me!";

#[test]
fn keygen_p256() {
    fixture_init();

    let key = ecdh_keygen(Curve::P256).unwrap();

    let raw = key.public.key_data().unwrap();
    assert_eq!(65, raw.len());
    assert_eq!(4, raw[0]);

    let alt = key.public.key_data_alt().unwrap();
    assert_eq!(67, alt.len());
    assert_eq!(&[4, 65, 4], &alt[0..3]);
    assert_eq!(&alt[2..], raw);
}

#[test]
fn keygen_p384() {
    fixture_init();

    let key = ecdh_keygen(Curve::P384).unwrap();

    let raw = key.public.key_data().unwrap();
    assert_eq!(97, raw.len());
    assert_eq!(4, raw[0]);

    let alt = key.public.key_data_alt().unwrap();
    assert_eq!(99, alt.len());
    assert_eq!(&[4, 97, 4], &alt[0..3]);
    assert_eq!(&alt[2..], raw);
}

#[test]
fn keygen_p521() {
    fixture_init();

    let key = ecdh_keygen(Curve::P521).unwrap();

    let raw = key.public.key_data().unwrap();
    assert_eq!(133, raw.len());
    assert_eq!(4, raw[0]);

    let alt = key.public.key_data_alt().unwrap();
    assert_eq!(136, alt.len());
    assert_eq!(&[4, 129, 133, 4], &alt[0..4]);
    assert_eq!(&alt[3..], raw);
}

#[test]
fn keygen_ed25519() {
    fixture_init();

    let key = eddsa_keygen(Curve::Ed25519).unwrap();

    // Not valid for HPKE because keyType = edKey
    assert!(key.public.key_data().is_err());
}

#[test]
fn ecdh_keygen_invalid() {
    fixture_init();
    assert!(matches!(
        ecdh_keygen(Curve::Ed25519),
        Err(Error::UnsupportedCurve)
    ));
    assert!(matches!(
        ecdh_keygen_extractable(Curve::Ed25519),
        Err(Error::UnsupportedCurve)
    ));
}

#[test]
fn keygen_x25519() {
    fixture_init();

    let key = ecdh_keygen(Curve::X25519).unwrap();

    assert_eq!(32, key.public.key_data().unwrap().len());
}

fn ecdh_check(curve: Curve, expected_len: usize) {
    fixture_init();

    let a = ecdh_keygen(curve).unwrap();
    let b = ecdh_keygen(curve).unwrap();
    let r1 = ecdh(&a.private, &b.public).unwrap();
    let r2 = ecdh(&b.private, &a.public).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(r1.len(), expected_len);
}

#[test]
fn ecdh_p256() {
    ecdh_check(Curve::P256, 32);
}

#[test]
fn ecdh_x25519() {
    ecdh_check(Curve::X25519, 32);
}

#[test]
fn ecdh_p384() {
    ecdh_check(Curve::P384, 48);
}

#[test]
fn ecdh_p521() {
    ecdh_check(Curve::P521, 66);
}

#[test]
fn ecdh_ed25519() {
    fixture_init();
    assert_eq!(
        ecdh_keygen(Curve::Ed25519).unwrap_err(),
        Error::UnsupportedCurve
    );
}

#[test]
fn clone() {
    fixture_init();

    let a1 = ecdh_keygen(Curve::P256).expect("ecdh_keygen");
    let a2 = a1.clone();

    let a1_debug = format!("{a1:?}");
    let a2_debug = format!("{a2:?}");
    assert_eq!(a1_debug, a2_debug);

    let b = ecdh_keygen(Curve::P256).expect("ecdh_keygen");

    let a1_b = ecdh(&a1.private, &b.public).expect("a1_b/ecdh");
    let a2_b = ecdh(&a2.private, &b.public).expect("a2_b/ecdh");

    let b_a1 = ecdh(&b.private, &a1.public).expect("b_a1/ecdh");
    let b_a2 = ecdh(&b.private, &a2.public).expect("b_a2/ecdh");

    assert_eq!(a1_b, a2_b);
    assert_eq!(a1_b, b_a1);
    assert_eq!(a1_b, b_a2);
}

/// Confirm that PKCS#8 import and export works.
#[test]
fn pkcs8_ecdh() {
    fixture_init();

    for curve in [Curve::P256, Curve::P384, Curve::P521, Curve::X25519] {
        let k = ecdh_keygen_extractable(curve).unwrap();

        let buf = export_pkcs8(&k.private).unwrap();
        let imported = import_pkcs8(&buf).unwrap();

        let other = ecdh_keygen(curve).unwrap();

        let s1 = ecdh(&k.private, &other.public).unwrap();
        let s2 = ecdh(&imported, &other.public).unwrap();
        assert_eq!(s1, s2);
    }
}

#[test]
fn pkcs8_ecdsa() {
    fixture_init();

    for curve in [Curve::P256, Curve::P384, Curve::P521] {
        let k = ecdsa_keygen_extractable(curve).unwrap();
        let buf = export_pkcs8(&k.private).unwrap();
        let imported = import_pkcs8(&buf).unwrap();
        let converted = convert_to_public(&imported).unwrap();

        let signature = sign_ecdsa(&imported, HashAlgorithm::SHA2_256, DATA).unwrap();
        assert!(verify_ecdsa(&converted, HashAlgorithm::SHA2_256, DATA, &signature).unwrap());
    }
}
#[test]
fn pkcs8_ed25519() {
    fixture_init();

    let k = eddsa_keygen_extractable(Curve::Ed25519).unwrap();
    let buf = export_pkcs8(&k.private).unwrap();
    let imported = import_pkcs8(&buf).unwrap();
    let converted = convert_to_public(&imported).unwrap();

    let signature = sign_eddsa(&imported, DATA).unwrap();
    assert!(verify_eddsa(&converted, DATA, &signature).unwrap());
}

#[test]
fn export_raw_extractable() {
    fixture_init();

    let kp = ecdh_keygen_extractable(Curve::X25519).expect("ecdh_keygen");
    let raw = export_raw(&kp.private).expect("export should work");
    assert!(!raw.is_empty());
}

#[test]
fn export_raw_nonextractable() {
    fixture_init();

    let kp = ecdh_keygen(Curve::X25519).expect("ecdh_keygen");
    export_raw(&kp.private).expect_err("should not be extractable");
}

fn ecdsa_check(curve: Curve, expected_len: usize) {
    fixture_init();

    let a = ecdsa_keygen(curve).unwrap();
    for hash in [
        HashAlgorithm::SHA2_256,
        HashAlgorithm::SHA2_384,
        HashAlgorithm::SHA2_512,
    ] {
        let signature = sign_ecdsa(&a.private, hash, DATA).unwrap();
        assert_eq!(signature.len(), expected_len);
        assert!(verify_ecdsa(&a.public, hash, DATA, &signature).unwrap());

        assert!(!verify_ecdsa(&a.public, hash, b"not DATA", &signature).unwrap());
        let mut tampered = signature.clone();
        tampered[0] ^= 1;
        assert!(!verify_ecdsa(&a.public, hash, DATA, &tampered).unwrap());

        let mut shorter = signature.clone();
        shorter.truncate(shorter.len() - 1);
        assert!(!verify_ecdsa(&a.public, hash, DATA, &shorter).unwrap());

        let mut longer = signature;
        longer.push(0);
        assert!(!verify_ecdsa(&a.public, hash, DATA, &longer).unwrap());
    }

    // NSS has no ECDSA with SHA-3.
    assert!(sign_ecdsa(&a.private, HashAlgorithm::SHA3_256, DATA).is_err());
}

#[test]
fn ecdsa_p256() {
    ecdsa_check(Curve::P256, 64);
}

#[test]
fn ecdsa_p384() {
    ecdsa_check(Curve::P384, 96);
}

#[test]
fn ecdsa_p521() {
    ecdsa_check(Curve::P521, 132);
}

fn ecdsa_raw_check(curve: Curve, expected_len: usize) {
    fixture_init();

    let a = ecdsa_keygen(curve).unwrap();
    for hash in [
        HashAlgorithm::SHA2_256,
        HashAlgorithm::SHA2_384,
        HashAlgorithm::SHA2_512,
    ] {
        let digest = hash.digest(DATA).unwrap();
        let signature = sign_ecdsa_raw(&a.private, &digest).unwrap();
        assert_eq!(signature.len(), expected_len);
        assert!(verify_ecdsa_raw(&a.public, &digest, &signature).unwrap());

        // A digest signature is interchangeable with a signature over the data.
        assert!(verify_ecdsa(&a.public, hash, DATA, &signature).unwrap());
        let data_signature = sign_ecdsa(&a.private, hash, DATA).unwrap();
        assert!(verify_ecdsa_raw(&a.public, &digest, &data_signature).unwrap());

        // Raw data is not a digest.
        assert!(!verify_ecdsa_raw(&a.public, DATA, &signature).unwrap());

        let other_digest = hash.digest(b"not DATA").unwrap();
        assert!(!verify_ecdsa_raw(&a.public, &other_digest, &signature).unwrap());

        let mut tampered = signature.clone();
        tampered[0] ^= 1;
        assert!(!verify_ecdsa_raw(&a.public, &digest, &tampered).unwrap());

        let mut shorter = signature.clone();
        shorter.truncate(shorter.len() - 1);
        assert!(!verify_ecdsa_raw(&a.public, &digest, &shorter).unwrap());

        let mut longer = signature;
        longer.push(0);
        assert!(!verify_ecdsa_raw(&a.public, &digest, &longer).unwrap());
    }
}

#[test]
fn ecdsa_raw_p256() {
    ecdsa_raw_check(Curve::P256, 64);
}

#[test]
fn ecdsa_raw_p384() {
    ecdsa_raw_check(Curve::P384, 96);
}

#[test]
fn ecdsa_raw_p521() {
    ecdsa_raw_check(Curve::P521, 132);
}

#[test]
fn ecdsa_x25519() {
    fixture_init();
    assert_eq!(
        ecdsa_keygen(Curve::X25519).unwrap_err(),
        Error::UnsupportedCurve
    );
}

#[test]
fn ecdsa_ed25519() {
    fixture_init();
    assert_eq!(
        ecdsa_keygen(Curve::Ed25519).unwrap_err(),
        Error::UnsupportedCurve
    );
    assert_eq!(
        ecdsa_keygen_extractable(Curve::Ed25519).unwrap_err(),
        Error::UnsupportedCurve
    );
}

#[test]
fn eddsa_nist() {
    fixture_init();
    for curve in [Curve::P256, Curve::P384, Curve::P521] {
        assert_eq!(eddsa_keygen(curve).unwrap_err(), Error::UnsupportedCurve);
        assert_eq!(
            eddsa_keygen_extractable(curve).unwrap_err(),
            Error::UnsupportedCurve
        );
    }
}

#[test]
fn eddsa_x25519() {
    fixture_init();
    assert_eq!(
        eddsa_keygen(Curve::X25519).unwrap_err(),
        Error::UnsupportedCurve
    );
    assert_eq!(
        eddsa_keygen_extractable(Curve::X25519).unwrap_err(),
        Error::UnsupportedCurve
    );
}

#[test]
fn ed25519() {
    fixture_init();

    let a = eddsa_keygen(Curve::Ed25519).unwrap();
    let signature = sign_eddsa(&a.private, DATA).unwrap();
    assert_eq!(signature.len(), 64);
    assert!(verify_eddsa(&a.public, DATA, &signature).unwrap());

    assert!(!verify_eddsa(&a.public, b"not DATA", &signature).unwrap());
    let mut tampered = signature.clone();
    tampered[0] ^= 1;
    assert!(!verify_eddsa(&a.public, DATA, &tampered).unwrap());

    let mut shorter = signature.clone();
    shorter.truncate(shorter.len() - 1);
    assert!(!verify_eddsa(&a.public, DATA, &shorter).unwrap());

    let mut longer = signature;
    longer.push(0);
    assert!(!verify_eddsa(&a.public, DATA, &longer).unwrap());
}

/// Check that `convert_to_public()` returns keys that work the same as the original key.
///
/// Regression test for <https://github.com/mozilla/nss-rs/issues/138>.
#[test]
fn check_convert_to_public() {
    fixture_init();

    // Verify a signature with both the original and converted keys.
    let signer = ecdsa_keygen(Curve::P256).expect("ecdsa_keygen");
    let converted_signer = convert_to_public(&signer.private).expect("convert_to_public");
    let signature = sign_ecdsa(&signer.private, HashAlgorithm::SHA2_256, DATA).expect("sign_ecdsa");
    assert!(
        verify_ecdsa(&signer.public, HashAlgorithm::SHA2_256, DATA, &signature)
            .expect("orig/verify_ecdsa")
    );
    assert!(
        verify_ecdsa(&converted_signer, HashAlgorithm::SHA2_256, DATA, &signature)
            .expect("conv/verify_ecdsa")
    );

    // Verify ecdh() derives the same value with a converted key.
    let pair = ecdh_keygen(Curve::P256).expect("ecdh_keygen");
    let other = ecdh_keygen(Curve::P256).expect("ecdh_keygen");
    let converted = convert_to_public(&pair.private).expect("convert_to_public");
    let ecdh_orig = ecdh(&other.private, &pair.public).expect("orig/ecdh");
    let ecdh_conv = ecdh(&other.private, &converted).expect("conv/ecdh");
    let ecdh_other = ecdh(&pair.private, &other.public).expect("other/ecdh");
    assert_eq!(ecdh_orig, ecdh_conv);
    assert_eq!(ecdh_orig, ecdh_other);

    for (orig, conv) in [
        (&signer.public, &converted_signer),
        (&pair.public, &converted),
    ] {
        // `key_data()` should return a raw SEC.1 encoded point in uncompressed form.
        let key_data_orig = orig.key_data().expect("orig/key_data");
        assert_eq!(65, key_data_orig.len());
        assert_eq!(4, key_data_orig[0]);

        let key_data_conv = conv.key_data().expect("conv/key_data");
        assert_eq!(key_data_orig, key_data_conv);

        // `key_data_alt()` should return the same thing, but wrapped in a DER BitString.
        let key_data_alt_orig = orig.key_data_alt().expect("orig/key_data_alt");
        assert_eq!(67, key_data_alt_orig.len());
        assert_eq!([4, 65], &key_data_alt_orig[..2]);
        assert_eq!(key_data_orig, &key_data_alt_orig[2..]);

        let key_data_alt_conv = conv.key_data_alt().expect("conv/key_data_alt");
        assert_eq!(key_data_alt_orig, key_data_alt_conv);
    }
}
