// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! Shared helpers for ML-KEM and ML-DSA keys (RFC 9881, RFC 9935).

use crate::{
    PrivateKey, PublicKey, Res, der, ec,
    err::{Error, IntoResult as _},
    null_safe_slice,
    p11::{self, SECOidTag},
};

fn algorithm_identifier(tag: SECOidTag::Type) -> Res<Vec<u8>> {
    let oid = unsafe { p11::SECOID_FindOIDByTag(tag) }.into_result()?;
    let oid = unsafe { &*oid };
    let oid = der::object_id(unsafe { null_safe_slice(oid.oid.data, oid.oid.len) })?;
    der::sequence(&[&oid])
}

/// Import a private key from its seed, using the seed-only `PrivateKeyInfo` encoding.
pub fn import_seed(tag: SECOidTag::Type, seed: &[u8]) -> Res<PrivateKey> {
    let mut choice = Vec::with_capacity(2 + seed.len());
    der::write_tag_and_length(&mut choice, 0x80, seed.len())?;
    choice.extend_from_slice(seed);
    let pki = der::sequence(&[
        &der::integer(&[0])?,
        &algorithm_identifier(tag)?,
        &der::octet_string(&choice)?,
    ])?;
    ec::import_pkcs8(&pki)
}

/// Import a raw public key.
pub fn import_public(tag: SECOidTag::Type, raw: &[u8]) -> Res<PublicKey> {
    let spki = der::sequence(&[&algorithm_identifier(tag)?, &der::bit_string(raw)?])?;
    ec::import_spki(&spki)
}

/// The raw encoding of an ML-KEM or ML-DSA public key.
pub fn public_value(pk: &PublicKey) -> Res<Vec<u8>> {
    let pk = unsafe { pk.as_ref() }.ok_or(Error::InvalidInput)?;
    let item = match pk.keyType {
        p11::KeyType_kyberKey => unsafe { &pk.u.kyber.as_ref().publicValue },
        p11::KeyType_mldsaKey => unsafe { &pk.u.mldsa.as_ref().publicValue },
        _ => return Err(Error::InvalidInput),
    };
    Ok(unsafe { null_safe_slice(item.data, item.len) }.to_vec())
}
