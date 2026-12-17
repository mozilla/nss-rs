// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! ML-KEM (FIPS 203).
//!
//! Lengths follow the HPKE (RFC 9180) names: `N_SK`, `n_pk`, `n_enc` and `N_SECRET`.

use std::ptr;

use crate::{
    PrivateKey, PublicKey, Res,
    err::{Error, IntoResult as _, secstatus_to_res},
    init,
    item::{SECItemBorrowed, ScopedSECItem},
    key,
    p11::{
        self, CK_FLAGS, CKF_DERIVE, CKM_HKDF_DERIVE, PK11_ATTR_INSENSITIVE, PK11_ATTR_PUBLIC,
        PK11_ATTR_SESSION, SECOidTag, SymKey,
    },
};

/// The length of the `d || z` seed that a private key is generated from.
pub const N_SK: usize = 64;
/// The length of the shared secret.
pub const N_SECRET: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Variant {
    MlKem768,
    MlKem1024,
}

impl Variant {
    /// The length of an encapsulation key.
    #[must_use]
    pub const fn n_pk(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }

    /// The length of a ciphertext.
    #[must_use]
    pub const fn n_enc(self) -> usize {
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

/// Deterministically generate a key pair from a `d || z` seed.
pub fn keygen_from_seed(variant: Variant, seed: &[u8; N_SK]) -> Res<(PrivateKey, PublicKey)> {
    init()?;
    let sk = key::import_seed(variant.oid(), seed)?;
    let pk = key::convert_to_public(&sk)?;
    Ok((sk, pk))
}

/// Import an encoded encapsulation key.
///
/// Only the length is checked here.  NSS applies the FIPS 203 modulus check
/// when the key is used by [`encapsulate`].
pub fn import_public_key(variant: Variant, pk: &[u8]) -> Res<PublicKey> {
    init()?;
    if pk.len() != variant.n_pk() {
        return Err(Error::InvalidInput);
    }
    key::import_raw_public(variant.oid(), pk)
}

const fn attrs() -> u32 {
    PK11_ATTR_SESSION | PK11_ATTR_INSENSITIVE | PK11_ATTR_PUBLIC
}

fn shared_secret(key: &SymKey) -> Res<[u8; N_SECRET]> {
    key.key_data()?.try_into().map_err(|_| Error::Internal)
}

/// Encapsulate to an encapsulation key.
///
/// Returns the shared secret and the ciphertext.
pub fn encapsulate(pk: &PublicKey) -> Res<([u8; N_SECRET], Vec<u8>)> {
    init()?;
    let mut key = ptr::null_mut();
    let mut ct = ptr::null_mut();
    secstatus_to_res(unsafe {
        p11::PK11_Encapsulate(
            **pk,
            CKM_HKDF_DERIVE,
            attrs(),
            CK_FLAGS::from(CKF_DERIVE),
            &raw mut key,
            &raw mut ct,
        )
    })?;
    let key = SymKey::from_ptr(key)?;
    let ct: ScopedSECItem = ct.into_result()?;
    // NSS allocates the ciphertext, so this copies it once more.
    Ok((shared_secret(&key)?, ct.into_vec()))
}

/// Decapsulate a ciphertext.
///
/// NSS rejects a ciphertext of the wrong length for the key.
pub fn decapsulate(sk: &PrivateKey, ct: &[u8]) -> Res<[u8; N_SECRET]> {
    init()?;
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
