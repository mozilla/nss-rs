// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! ML-KEM (FIPS 203).

use std::ptr;

use crate::{
    PrivateKey, PublicKey, Res,
    err::{Error, IntoResult as _, secstatus_to_res},
    init,
    item::{SECItemBorrowed, ScopedSECItem},
    p11::{
        self, CK_FLAGS, CKF_DERIVE, CKM_HKDF_DERIVE, PK11_ATTR_INSENSITIVE, PK11_ATTR_PUBLIC,
        PK11_ATTR_SESSION, SECOidTag, SymKey,
    },
    pqkey,
};

pub const SEED_LEN: usize = 64;
pub const SHARED_SECRET_LEN: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Variant {
    MlKem768,
    MlKem1024,
}

impl Variant {
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }

    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }

    const fn oid(self) -> SECOidTag::Type {
        match self {
            Self::MlKem768 => SECOidTag::SEC_OID_ML_KEM_768,
            Self::MlKem1024 => SECOidTag::SEC_OID_ML_KEM_1024,
        }
    }
}

/// Deterministically generate a key pair from a 64-byte `d || z` seed.
///
/// Returns the private key and the encoded encapsulation key.
pub fn keygen_from_seed(variant: Variant, seed: &[u8; SEED_LEN]) -> Res<(PrivateKey, Vec<u8>)> {
    init()?;
    let sk = pqkey::import_seed(variant.oid(), seed)?;
    let pk = unsafe { p11::SECKEY_ConvertToPublicKey(*sk) }.into_result()?;
    let pk = pqkey::public_value(&pk)?;
    if pk.len() != variant.public_key_len() {
        return Err(Error::Internal);
    }
    Ok((sk, pk))
}

/// Import an encoded encapsulation key.
///
/// NSS performs the FIPS 203 input checks on import.
pub fn import_public_key(variant: Variant, pk: &[u8]) -> Res<PublicKey> {
    init()?;
    if pk.len() != variant.public_key_len() {
        return Err(Error::InvalidInput);
    }
    pqkey::import_public(variant.oid(), pk)
}

const fn attrs() -> u32 {
    PK11_ATTR_SESSION | PK11_ATTR_INSENSITIVE | PK11_ATTR_PUBLIC
}

fn shared_secret(key: &SymKey) -> Res<[u8; SHARED_SECRET_LEN]> {
    key.key_data()?.try_into().map_err(|_| Error::Internal)
}

/// Encapsulate to an encoded encapsulation key.
///
/// Returns the shared secret and the ciphertext.
pub fn encapsulate(variant: Variant, pk: &[u8]) -> Res<([u8; SHARED_SECRET_LEN], Vec<u8>)> {
    let pk = import_public_key(variant, pk)?;
    let mut key = ptr::null_mut();
    let mut ct = ptr::null_mut();
    secstatus_to_res(unsafe {
        p11::PK11_Encapsulate(
            *pk,
            CKM_HKDF_DERIVE,
            attrs(),
            CK_FLAGS::from(CKF_DERIVE),
            &raw mut key,
            &raw mut ct,
        )
    })?;
    let key = SymKey::from_ptr(key)?;
    let ct: ScopedSECItem = ct.into_result()?;
    Ok((shared_secret(&key)?, ct.into_vec()))
}

/// Decapsulate a ciphertext.
pub fn decapsulate(variant: Variant, sk: &PrivateKey, ct: &[u8]) -> Res<[u8; SHARED_SECRET_LEN]> {
    init()?;
    if ct.len() != variant.ciphertext_len() {
        return Err(Error::InvalidInput);
    }
    let ct = SECItemBorrowed::wrap(ct);
    let mut key = ptr::null_mut();
    secstatus_to_res(unsafe {
        p11::PK11_Decapsulate(
            **sk,
            ct.as_ptr(),
            CKM_HKDF_DERIVE,
            attrs(),
            CK_FLAGS::from(CKF_DERIVE),
            &raw mut key,
        )
    })?;
    shared_secret(&SymKey::from_ptr(key)?)
}
