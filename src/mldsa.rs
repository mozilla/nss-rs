// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! Pure ML-DSA (FIPS 204).
//!
//! Lengths follow the HPKE (RFC 9180) style: `N_SK`, `n_pk` and `n_sig`.

use std::ptr;

use crate::{
    PrivateKey, PublicKey, Res,
    err::{Error, sec::SEC_ERROR_BAD_SIGNATURE, secstatus_to_res},
    init,
    item::{ParamItem, SECItemBorrowed},
    key,
    p11::{self, CK_SIGN_ADDITIONAL_CONTEXT, CKH_HEDGE_PREFERRED, CKM_ML_DSA, SECOidTag},
};

/// The length of the seed (ξ) that a private key is generated from.
pub const N_SK: usize = 32;
pub const MAX_CONTEXT_LEN: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Variant {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Variant {
    /// The length of a public key.
    #[must_use]
    pub const fn n_pk(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// The length of a signature.
    #[must_use]
    pub const fn n_sig(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    const fn oid(self) -> SECOidTag::Type {
        match self {
            Self::MlDsa44 => SECOidTag::SEC_OID_ML_DSA_44,
            Self::MlDsa65 => SECOidTag::SEC_OID_ML_DSA_65,
            Self::MlDsa87 => SECOidTag::SEC_OID_ML_DSA_87,
        }
    }
}

/// Deterministically generate a key pair from a seed (ξ).
pub fn keygen_from_seed(variant: Variant, seed: &[u8; N_SK]) -> Res<(PrivateKey, PublicKey)> {
    init()?;
    let sk = key::import_seed(variant.oid(), seed)?;
    let pk = key::convert_to_public(&sk)?;
    Ok((sk, pk))
}

/// Import an encoded public key.
pub fn import_public_key(variant: Variant, pk: &[u8]) -> Res<PublicKey> {
    init()?;
    if pk.len() != variant.n_pk() {
        return Err(Error::InvalidInput);
    }
    key::import_raw_public(variant.oid(), pk)
}

fn context(ctx: &[u8]) -> Res<CK_SIGN_ADDITIONAL_CONTEXT> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidInput);
    }
    Ok(CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: CKH_HEDGE_PREFERRED.into(),
        pContext: ctx.as_ptr().cast_mut(),
        ulContextLen: ctx.len().try_into()?,
    })
}

/// Sign `msg` with context string `ctx`, using hedged randomness.
pub fn sign(sk: &PrivateKey, msg: &[u8], ctx: &[u8]) -> Res<Vec<u8>> {
    init()?;
    let params = context(ctx)?;
    let params = ParamItem::wrap(&params);
    let len = usize::try_from(unsafe { p11::PK11_SignatureLen(**sk) })
        .map_err(|_| Error::InvalidInput)?;
    if len == 0 {
        return Err(Error::InvalidInput);
    }
    let mut sig = vec![0u8; len];
    let mut sig_item = SECItemBorrowed::wrap_mut(&mut sig);
    let msg = SECItemBorrowed::wrap(msg);
    secstatus_to_res(unsafe {
        p11::PK11_SignWithMechanism(
            **sk,
            CKM_ML_DSA,
            params.as_ptr(),
            sig_item.as_mut_ptr(),
            msg.as_ptr(),
        )
    })?;
    if sig_item.len() != len {
        return Err(Error::Internal);
    }
    Ok(sig)
}

/// Verify a signature over `msg` with context string `ctx`.
///
/// Returns `Ok(false)` for a bad signature, including one of the wrong length.
pub fn verify(pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Res<bool> {
    init()?;
    let params = context(ctx)?;
    let params = ParamItem::wrap(&params);
    let sig = SECItemBorrowed::wrap(sig);
    let msg = SECItemBorrowed::wrap(msg);
    match secstatus_to_res(unsafe {
        p11::PK11_VerifyWithMechanism(
            **pk,
            CKM_ML_DSA,
            params.as_ptr(),
            sig.as_ptr(),
            msg.as_ptr(),
            ptr::null_mut(),
        )
    }) {
        Ok(()) => Ok(true),
        Err(Error::Nss { code, .. }) if code == SEC_ERROR_BAD_SIGNATURE => Ok(false),
        Err(e) => Err(e),
    }
}
