// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! Pure ML-DSA (FIPS 204).

use std::ptr;

use crate::{
    PrivateKey, PublicKey, Res,
    err::{Error, IntoResult as _, sec::SEC_ERROR_BAD_SIGNATURE, secstatus_to_res},
    init,
    item::{ParamItem, SECItemBorrowed},
    p11::{self, CK_SIGN_ADDITIONAL_CONTEXT, CKH_HEDGE_PREFERRED, CKM_ML_DSA, SECOidTag},
    pqkey,
};

pub const SEED_LEN: usize = 32;
pub const MAX_CONTEXT_LEN: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Variant {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Variant {
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    #[must_use]
    pub const fn signature_len(self) -> usize {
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

/// Deterministically generate a key pair from a 32-byte seed (ξ).
///
/// Returns the private key and the encoded public key.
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

/// Import an encoded public key.
pub fn import_public_key(variant: Variant, pk: &[u8]) -> Res<PublicKey> {
    init()?;
    if pk.len() != variant.public_key_len() {
        return Err(Error::InvalidInput);
    }
    pqkey::import_public(variant.oid(), pk)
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
pub fn sign(variant: Variant, sk: &PrivateKey, msg: &[u8], ctx: &[u8]) -> Res<Vec<u8>> {
    init()?;
    let params = context(ctx)?;
    let params = ParamItem::wrap(&params);
    let mut sig = vec![0u8; variant.signature_len()];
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
    if sig_item.len() != variant.signature_len() {
        return Err(Error::Internal);
    }
    Ok(sig)
}

/// Verify a signature over `msg` with context string `ctx`.
///
/// Returns `Ok(false)` for a bad signature.
pub fn verify(variant: Variant, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Res<bool> {
    if sig.len() != variant.signature_len() {
        return Ok(false);
    }
    let pk = import_public_key(variant, pk)?;
    let params = context(ctx)?;
    let params = ParamItem::wrap(&params);
    let sig = SECItemBorrowed::wrap(sig);
    let msg = SECItemBorrowed::wrap(msg);
    match secstatus_to_res(unsafe {
        p11::PK11_VerifyWithMechanism(
            *pk,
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
