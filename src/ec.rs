// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use std::ptr;

use crate::{
    PrivateKey, PublicKey, Res, der,
    err::{Error, IntoResult as _, sec::SEC_ERROR_BAD_SIGNATURE, secstatus_to_res},
    hash::HashAlgorithm,
    init,
    item::{SECItemBorrowed, SECItemMut, ScopedSECItem},
    null_safe_slice,
    p11::{
        self, CK_FLAGS, CK_INVALID_HANDLE, CK_MECHANISM_TYPE, CKA_DERIVE, CKA_VALUE, CKD_NULL,
        CKF_DERIVE, CKF_SIGN, CKF_VERIFY, CKM_EC_EDWARDS_KEY_PAIR_GEN, CKM_EC_KEY_PAIR_GEN,
        CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKM_ECDH1_DERIVE, CKM_ECDSA, CKM_ECDSA_SHA256,
        CKM_ECDSA_SHA384, CKM_ECDSA_SHA512, CKM_EDDSA, CKM_SHA512_HMAC, KU_ALL,
        PK11_ATTR_INSENSITIVE, PK11_ATTR_PRIVATE, PK11_ATTR_PUBLIC, PK11_ATTR_SENSITIVE,
        PK11_ATTR_SESSION, PK11_ExportDERPrivateKeyInfo, PK11_GenerateKeyPairWithOpFlags,
        PK11_ImportDERPrivateKeyInfoAndReturnKey, PK11_ImportPublicKey, PK11_PubDeriveWithKDF,
        PK11_ReadRawAttribute, PK11ObjectType::PK11_TypePrivKey,
        SECKEY_DecodeDERSubjectPublicKeyInfo, SECOidTag, Slot, SubjectPublicKeyInfo, SymKey,
    },
    ssl::PRBool,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Curve {
    P256,
    P384,
    P521,
    X25519,
    Ed25519,
}

impl Curve {
    #[must_use]
    pub const fn can_sign(self) -> bool {
        matches!(self, Self::P256 | Self::P384 | Self::P521 | Self::Ed25519)
    }

    #[must_use]
    pub const fn can_ecdh(self) -> bool {
        matches!(self, Self::P256 | Self::P384 | Self::P521 | Self::X25519)
    }

    /// Whether this is a NIST curve (P-256, P-384, and P-521).
    #[must_use]
    pub const fn is_nist_curve(self) -> bool {
        matches!(self, Self::P256 | Self::P384 | Self::P521)
    }

    const fn to_mechanism(self) -> CK_MECHANISM_TYPE {
        match self {
            Self::P256 | Self::P384 | Self::P521 => CKM_EC_KEY_PAIR_GEN,
            Self::Ed25519 => CKM_EC_EDWARDS_KEY_PAIR_GEN,
            Self::X25519 => CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
        }
    }

    fn get_oid(self) -> Res<Vec<u8>> {
        let oid_tag = SECOidTag::Type::from(self);
        let oid_data_ptr = unsafe { p11::SECOID_FindOIDByTag(oid_tag) }.into_result()?;
        let oid_data = unsafe { &*oid_data_ptr };
        let oid_bytes = unsafe { null_safe_slice(oid_data.oid.data, oid_data.oid.len) };
        der::object_id(oid_bytes)
    }
}

impl From<Curve> for SECOidTag::Type {
    fn from(v: Curve) -> Self {
        match v {
            Curve::X25519 => SECOidTag::SEC_OID_X25519,
            Curve::Ed25519 => SECOidTag::SEC_OID_ED25519,
            Curve::P256 => SECOidTag::SEC_OID_ANSIX962_EC_PRIME256V1,
            Curve::P384 => SECOidTag::SEC_OID_SECG_EC_SECP384R1,
            Curve::P521 => SECOidTag::SEC_OID_SECG_EC_SECP521R1,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Keypair {
    pub public: PublicKey,
    pub private: PrivateKey,
}

fn ec_keygen(curve: Curve, flags: CK_FLAGS, sensitive: bool) -> Res<Keypair> {
    init()?;

    // Get the OID for the Curve
    let oid_bytes = curve.get_oid()?;
    let oid = SECItemBorrowed::wrap(&oid_bytes);

    let mech = curve.to_mechanism();
    let attrs = PK11_ATTR_SESSION
        | if sensitive {
            PK11_ATTR_SENSITIVE | PK11_ATTR_PRIVATE
        } else {
            PK11_ATTR_INSENSITIVE | PK11_ATTR_PUBLIC
        };

    // Get the PKCS11 slot
    let slot = Slot::internal()?;

    // Create a pointer for the public key
    let mut public_ptr = ptr::null_mut();
    let secret_ptr = unsafe {
        PK11_GenerateKeyPairWithOpFlags(
            *slot,
            mech,
            oid.as_void_ptr(),
            &raw mut public_ptr,
            attrs,
            flags,
            flags,
            ptr::null_mut(),
        )
    };
    assert_eq!(secret_ptr.is_null(), public_ptr.is_null());

    Ok(Keypair {
        public: unsafe { PublicKey::from_ptr(public_ptr) }?,
        private: unsafe { PrivateKey::from_ptr(secret_ptr) }?,
    })
}

/// Generate an ECDH key.
///
/// The secret key cannot be exported; see [`ecdh_keygen_extractable`].
///
/// (Since 0.17) This errors on an attempt to generate signing keys.
pub fn ecdh_keygen(curve: Curve) -> Res<Keypair> {
    if !curve.can_ecdh() {
        // TODO: use bool::ok_or when MSRV hits 1.98
        return Err(Error::UnsupportedCurve);
    }
    ec_keygen(curve, CK_FLAGS::from(CKF_DERIVE), true)
}

/// Generate an ECDSA key.
///
/// The secret key cannot be exported; see [`ecdsa_keygen_extractable`].
///
/// This only works for NIST curves (see [`Curve::is_nist_curve`]).
pub fn ecdsa_keygen(curve: Curve) -> Res<Keypair> {
    if !curve.can_sign() || !curve.is_nist_curve() {
        return Err(Error::UnsupportedCurve);
    }
    ec_keygen(curve, CK_FLAGS::from(CKF_SIGN | CKF_VERIFY), true)
}

/// Generate an EDDSA key.
///
/// The secret key cannot be exported; see [`eddsa_keygen_extractable`].
///
/// This only works for [`Curve::Ed25519`].
pub fn eddsa_keygen(curve: Curve) -> Res<Keypair> {
    if !curve.can_sign() || curve.is_nist_curve() {
        return Err(Error::UnsupportedCurve);
    }
    ec_keygen(curve, CK_FLAGS::from(CKF_SIGN | CKF_VERIFY), true)
}

/// Generate an extractable ECDH key.
///
/// The resulting secret key can be exported using [`export_pkcs8`] or [`export_raw`].
pub fn ecdh_keygen_extractable(curve: Curve) -> Res<Keypair> {
    if !curve.can_ecdh() {
        return Err(Error::UnsupportedCurve);
    }
    ec_keygen(curve, CK_FLAGS::from(CKF_DERIVE), false)
}

/// Generate an extractable ECDSA key.
///
/// The resulting secret key can be exported using [`export_pkcs8`] or [`export_raw`].
pub fn ecdsa_keygen_extractable(curve: Curve) -> Res<Keypair> {
    if !curve.can_sign() || !curve.is_nist_curve() {
        return Err(Error::UnsupportedCurve);
    }
    ec_keygen(curve, CK_FLAGS::from(CKF_SIGN | CKF_VERIFY), false)
}

/// Generate an extractable EDDSA key.
///
/// The resulting secret key can be exported using [`export_pkcs8`] or [`export_raw`].
pub fn eddsa_keygen_extractable(curve: Curve) -> Res<Keypair> {
    if !curve.can_sign() || curve.is_nist_curve() {
        return Err(Error::UnsupportedCurve);
    }
    ec_keygen(curve, CK_FLAGS::from(CKF_SIGN | CKF_VERIFY), false)
}

pub fn export_pkcs8(key: &PrivateKey) -> Res<Vec<u8>> {
    init()?;
    let sk =
        unsafe { ScopedSECItem::from_ptr(PK11_ExportDERPrivateKeyInfo(**key, ptr::null_mut())) }?;
    Ok(sk.into_vec())
}

pub fn import_spki(spki: &[u8]) -> Res<PublicKey> {
    init()?;
    let spki_item = SECItemBorrowed::wrap(spki);
    let spki_item_ptr = spki_item.as_ptr();
    let slot = Slot::internal()?;
    unsafe {
        let spki =
            SubjectPublicKeyInfo::from_ptr(SECKEY_DecodeDERSubjectPublicKeyInfo(spki_item_ptr))?;
        let pk = PublicKey::from_ptr(p11::SECKEY_ExtractPublicKey(
            spki.as_mut().ok_or(Error::InvalidInput)?,
        ))?;

        let handle = PK11_ImportPublicKey(*slot, *pk, PRBool::from(false));
        if handle == CK_INVALID_HANDLE {
            return Err(Error::InvalidInput);
        }

        Ok(pk)
    }
}

pub fn import_pkcs8(pki: &[u8]) -> Res<PrivateKey> {
    init()?;

    // Get the PKCS11 slot
    let slot = Slot::internal()?;
    let der_pki = SECItemBorrowed::wrap(pki);

    // Create a pointer for the private key
    let mut pk_ptr = ptr::null_mut();

    secstatus_to_res(unsafe {
        PK11_ImportDERPrivateKeyInfoAndReturnKey(
            *slot,
            der_pki.as_ptr().cast_mut(), // const_cast!
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            0,
            KU_ALL,
            &raw mut pk_ptr,
            ptr::null_mut(),
        )
    })?;

    unsafe { PrivateKey::from_ptr(pk_ptr) }
}

pub fn export_raw(key: &PrivateKey) -> Res<Vec<u8>> {
    init()?;
    let mut key_item = SECItemMut::make_empty();
    secstatus_to_res(unsafe {
        PK11_ReadRawAttribute(PK11_TypePrivKey, key.cast(), CKA_VALUE, key_item.as_mut())
    })?;
    Ok(key_item.as_slice().to_owned())
}

pub fn convert_to_public(sk: &PrivateKey) -> Res<PublicKey> {
    init()?;
    unsafe { PublicKey::from_ptr(p11::SECKEY_ConvertToPublicKey(**sk)) }
}

pub fn ecdh(sk: &PrivateKey, pk: &PublicKey) -> Res<Vec<u8>> {
    init()?;
    let sym_key = unsafe {
        SymKey::from_ptr(PK11_PubDeriveWithKDF(
            **sk,
            **pk,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            CKM_ECDH1_DERIVE,
            CKM_SHA512_HMAC, // not used
            CKA_DERIVE,
            0,
            CKD_NULL,
            ptr::null_mut(),
            ptr::null_mut(),
        ))
    }?;

    let key = sym_key.key_data()?;
    Ok(key.to_vec())
}

fn sign_internal(
    secret_key: &PrivateKey,
    data: &[u8],
    mechanism: CK_MECHANISM_TYPE,
) -> Res<Vec<u8>> {
    init()?;

    // The buffer has to be exactly the right size: Ed25519 rejects anything else.
    let expected_len = usize::try_from(unsafe { p11::PK11_SignatureLen(**secret_key) })
        .map_err(|_| Error::InvalidInput)?;
    if expected_len == 0 {
        return Err(Error::InvalidInput);
    }
    let mut sigbuf = vec![0u8; expected_len];
    let data_to_sign = SECItemBorrowed::wrap(data);
    let mut signature = SECItemBorrowed::wrap_mut(&mut sigbuf);

    secstatus_to_res(unsafe {
        p11::PK11_SignWithMechanism(
            **secret_key,
            mechanism,
            ptr::null_mut(),
            signature.as_mut_ptr(),
            data_to_sign.as_ptr(),
        )
    })?;

    let actual_len = signature.len();
    debug_assert_eq!(actual_len, expected_len);
    sigbuf.truncate(actual_len);
    Ok(sigbuf)
}

/// Pick an ECDSA mechanism, using the optionally-specified hash algorithm.
const fn ecdsa_mech(hash: HashAlgorithm) -> CK_MECHANISM_TYPE {
    match hash {
        HashAlgorithm::SHA2_256 => CKM_ECDSA_SHA256,
        HashAlgorithm::SHA2_384 => CKM_ECDSA_SHA384,
        HashAlgorithm::SHA2_512 => CKM_ECDSA_SHA512,
    }
}

/// Generate an ECDSA signature.
///
/// This signs a hash over the input with the chosen hash,
/// then generates a signature.
pub fn sign_ecdsa(secret_key: &PrivateKey, hash: HashAlgorithm, data: &[u8]) -> Res<Vec<u8>> {
    sign_internal(secret_key, data, ecdsa_mech(hash))
}

/// Generate an ECDSA signature without hashing.
///
/// In many cases, you will be looking for [`sign_ecdsa`] instead.
pub fn sign_ecdsa_raw(secret_key: &PrivateKey, data: &[u8]) -> Res<Vec<u8>> {
    sign_internal(secret_key, data, CKM_ECDSA)
}

/// Generate an EDDSA signature.
pub fn sign_eddsa(secret_key: &PrivateKey, data: &[u8]) -> Res<Vec<u8>> {
    sign_internal(secret_key, data, CKM_EDDSA)
}

fn verify_internal(
    public_key: &PublicKey,
    data: &[u8],
    signature: &[u8],
    mechanism: CK_MECHANISM_TYPE,
) -> Res<bool> {
    init()?;
    let data_to_sign = SECItemBorrowed::wrap(data);
    let signature = SECItemBorrowed::wrap(signature);

    let res = secstatus_to_res(unsafe {
        p11::PK11_VerifyWithMechanism(
            **public_key,
            mechanism,
            ptr::null_mut(),
            signature.as_ptr(),
            data_to_sign.as_ptr(),
            ptr::null_mut(),
        )
    });

    // Catch a BAD_SIGNATURE error and convert to Ok(false).
    match res {
        Ok(()) => Ok(true),
        Err(Error::Nss { code, .. }) if code == SEC_ERROR_BAD_SIGNATURE => Ok(false),
        Err(e) => Err(e),
    }
}

/// Validate an ECDSA signature.
///
/// (Since 0.17) This returns `Ok(false)` when the signature was bad.
/// Other errors are reported as `Err`.
pub fn verify_ecdsa(
    public_key: &PublicKey,
    hash: HashAlgorithm,
    data: &[u8],
    signature: &[u8],
) -> Res<bool> {
    verify_internal(public_key, data, signature, ecdsa_mech(hash))
}

/// Validate an ECDSA digest signature.
///
/// See [`sign_ecdsa_raw`] for more.
pub fn verify_ecdsa_raw(public_key: &PublicKey, data: &[u8], signature: &[u8]) -> Res<bool> {
    verify_internal(public_key, data, signature, CKM_ECDSA)
}

pub fn verify_eddsa(public_key: &PublicKey, data: &[u8], signature: &[u8]) -> Res<bool> {
    verify_internal(public_key, data, signature, CKM_EDDSA)
}

// Deprecated aliases for items used before 0.17.0.

#[deprecated(since = "0.17.0", note = "use Curve")]
pub type EcCurve = Curve;

#[deprecated(since = "0.17.0", note = "use Keypair")]
pub type EcdhKeypair = Keypair;

#[deprecated(since = "0.17.0", note = "use PublicKey")]
pub type EcdhPublicKey = PublicKey;

#[deprecated(since = "0.17.0", note = "use PrivateKey")]
pub type EcdhPrivateKey = PrivateKey;

#[deprecated(since = "0.17.0", note = "use export_pkcs8")]
pub fn export_ec_private_key_pkcs8(key: &PrivateKey) -> Res<Vec<u8>> {
    export_pkcs8(key)
}

#[deprecated(since = "0.17.0", note = "use import_spki")]
pub fn import_ec_public_key_from_spki(spki: &[u8]) -> Res<PublicKey> {
    import_spki(spki)
}

#[deprecated(since = "0.17.0", note = "use import_pkcs8")]
pub fn import_ec_private_key_pkcs8(pki: &[u8]) -> Res<PrivateKey> {
    import_pkcs8(pki)
}

#[deprecated(since = "0.17.0", note = "use export_raw")]
pub fn export_ec_private_key_from_raw(key: &PrivateKey) -> Res<Vec<u8>> {
    export_raw(key)
}

#[deprecated(since = "0.17.0", note = "use ecdh_keygen_extractable")]
#[expect(dead_code, reason = "maximum compatibility")]
pub struct Ecdh(Curve);

#[expect(deprecated, reason = "need an implementation for this")]
impl Ecdh {
    #[must_use]
    pub const fn new(curve: Curve) -> Self {
        Self(curve)
    }

    #[expect(clippy::trivially_copy_pass_by_ref, reason = "maximum compatibility")]
    pub fn generate_keypair(curve: &Curve) -> Res<Keypair> {
        ecdh_keygen_extractable(*curve)
    }
}

#[deprecated(since = "0.17.0", note = "use sign_ecdsa_raw or sign_eddsa")]
pub fn sign(private_key: &PrivateKey, data: &[u8], mechanism: CK_MECHANISM_TYPE) -> Res<Vec<u8>> {
    sign_internal(private_key, data, mechanism)
}

#[deprecated(since = "0.17.0", note = "use verify_ecdsa_raw or verify_eddsa")]
pub fn verify(
    public_key: &PublicKey,
    data: &[u8],
    signature: &[u8],
    mechanism: CK_MECHANISM_TYPE,
) -> Res<bool> {
    verify_internal(public_key, data, signature, mechanism)
}
