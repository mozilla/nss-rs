// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! Public and private keys, and their import.

use std::{
    fmt::{self, Debug, Formatter},
    ptr,
};

use zeroize::Zeroizing;

use crate::{
    der,
    err::{Error, IntoResult as _, Res, secstatus_to_res},
    init,
    item::{SECItemBorrowed, SECItemMut},
    nss_prelude::SECITEM_ZfreeItem,
    null_safe_slice,
    p11::{
        self, CK_INVALID_HANDLE, CKA_EC_POINT, CKA_VALUE, KU_ALL,
        PK11_ImportDERPrivateKeyInfoAndReturnKey, PK11_ImportPublicKey, PK11_ReadRawAttribute,
        PK11ObjectType, SECKEY_CopyPrivateKey, SECKEY_CopyPublicKey,
        SECKEY_DecodeDERSubjectPublicKeyInfo, SECKEY_DestroyPrivateKey, SECKEY_DestroyPublicKey,
        SECKEYPrivateKey, SECKEYPublicKey, SECOidTag, Slot, hex_with_len,
    },
    ssl::PRBool,
};

scoped_ptr!(PublicKey, SECKEYPublicKey, SECKEY_DestroyPublicKey);
impl_clone!(PublicKey, SECKEY_CopyPublicKey);

impl PublicKey {
    /// Get the public key in the encoding that its algorithm defines.
    ///
    /// * [P256], [P384] and [P521]: the uncompressed SEC1 point.
    /// * [X25519]: the 32-byte u-coordinate.
    /// * ML-KEM: the encapsulation key `ek` (FIPS 203).
    /// * ML-DSA: the public key `pk` (FIPS 204).
    ///
    /// For EC keys this is [the HPKE serialization][0].
    ///
    /// # Errors
    ///
    /// * [`Error::InvalidInput`][]: for other key types.
    ///
    /// [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1.1
    /// [P256]: crate::ec::Curve::P256
    /// [P384]: crate::ec::Curve::P384
    /// [P521]: crate::ec::Curve::P521
    /// [X25519]: crate::ec::Curve::X25519
    pub fn key_data(&self) -> Res<&[u8]> {
        let ptr = unsafe { self.ptr.as_ref() }.ok_or(Error::InvalidInput)?;

        // This is data embedded in the key struct, so we can treat it as a borrow.
        let item = match ptr.keyType {
            p11::KeyType_ecKey | p11::KeyType_ecMontKey => unsafe {
                &ptr.u.ec.as_ref().publicValue
            },
            p11::KeyType_kyberKey => unsafe { &ptr.u.kyber.as_ref().publicValue },
            p11::KeyType_mldsaKey => unsafe { &ptr.u.mldsa.as_ref().publicValue },
            _ => return Err(Error::InvalidInput),
        };
        Ok(unsafe { item.as_slice() })
    }

    /// Get the DER-encoded serialization of an EC point.
    pub fn key_data_alt(&self) -> Res<Vec<u8>> {
        let mut key_item = SECItemMut::make_empty();
        secstatus_to_res(unsafe {
            PK11_ReadRawAttribute(
                PK11ObjectType::PK11_TypePubKey,
                (**self).cast(),
                CKA_EC_POINT,
                key_item.as_mut(),
            )
        })?;
        Ok(key_item.as_slice().to_owned())
    }
}

impl Debug for PublicKey {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        if let Ok(b) = self.key_data() {
            write!(f, "PublicKey {}", hex_with_len(b))
        } else {
            write!(f, "Opaque PublicKey")
        }
    }
}

scoped_ptr!(PrivateKey, SECKEYPrivateKey, SECKEY_DestroyPrivateKey);
impl_clone!(PrivateKey, SECKEY_CopyPrivateKey);

impl PrivateKey {
    /// Get the bits of the private key.
    ///
    /// # Errors
    ///
    /// When the key cannot be exported, which can be because the type is not supported
    /// or because the key data cannot be extracted from the PKCS#11 module.
    ///
    /// # Panics
    ///
    /// When the values are too large to fit.  So never.
    pub fn key_data(&self) -> Res<Vec<u8>> {
        let mut key_item = SECItemMut::make_empty();
        secstatus_to_res(unsafe {
            PK11_ReadRawAttribute(
                PK11ObjectType::PK11_TypePrivKey,
                (**self).cast(),
                CKA_VALUE,
                key_item.as_mut(),
            )
        })?;
        let slc = unsafe { null_safe_slice(key_item.as_ref().data, key_item.as_ref().len) };
        let key = Vec::from(slc);
        // The data that `key_item` refers to needs to be freed, but we can't
        // use the scoped `Item` implementation.  This is OK as long as nothing
        // panics between `PK11_ReadRawAttribute` succeeding and here.
        unsafe {
            SECITEM_ZfreeItem(key_item.as_mut(), PRBool::from(false));
        }
        Ok(key)
    }
}
unsafe impl Send for PrivateKey {}

impl Debug for PrivateKey {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        if let Ok(b) = self.key_data() {
            write!(f, "PrivateKey {}", hex_with_len(b))
        } else {
            write!(f, "Opaque PrivateKey")
        }
    }
}

/// Import a DER-encoded `SubjectPublicKeyInfo`.
pub fn import_spki(spki: &[u8]) -> Res<PublicKey> {
    init()?;
    let spki_item = SECItemBorrowed::wrap(spki);
    let spki_item_ptr = spki_item.as_ptr();
    let slot = Slot::internal()?;
    unsafe {
        let spki = SECKEY_DecodeDERSubjectPublicKeyInfo(spki_item_ptr).into_result()?;
        let pk: PublicKey = p11::SECKEY_ExtractPublicKey(spki.as_mut().ok_or(Error::InvalidInput)?)
            .into_result()?;

        let handle = PK11_ImportPublicKey(*slot, *pk, PRBool::from(false));
        if handle == CK_INVALID_HANDLE {
            return Err(Error::InvalidInput);
        }

        Ok(pk)
    }
}

/// Import a DER-encoded PKCS#8 `PrivateKeyInfo`.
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

    PrivateKey::from_ptr(pk_ptr)
}

/// Get the public key that corresponds to a private key.
pub fn convert_to_public(sk: &PrivateKey) -> Res<PublicKey> {
    init()?;
    unsafe { p11::SECKEY_ConvertToPublicKey(**sk) }.into_result()
}

fn algorithm_identifier(tag: SECOidTag::Type) -> Res<Vec<u8>> {
    let oid = unsafe { p11::SECOID_FindOIDByTag(tag) }.into_result()?;
    let oid = unsafe { &*oid };
    let oid = der::object_id(unsafe { null_safe_slice(oid.oid.data, oid.oid.len) })?;
    der::sequence(&[&oid])
}

/// Import a private key from the seed-only `PrivateKeyInfo` encoding (RFC 9881, RFC 9935).
///
/// The seed is copied exactly once, into a buffer that is zeroed on drop.
pub(crate) fn import_seed(tag: SECOidTag::Type, seed: &[u8]) -> Res<PrivateKey> {
    let version = der::integer(&[0])?;
    let alg = algorithm_identifier(tag)?;
    let mut seed_hdr = Vec::with_capacity(der::MAX_TAG_AND_LENGTH_BYTES);
    der::write_tag_and_length(&mut seed_hdr, 0x80, seed.len())?;
    let mut octets_hdr = Vec::with_capacity(der::MAX_TAG_AND_LENGTH_BYTES);
    der::write_tag_and_length(
        &mut octets_hdr,
        der::TAG_OCTET_STRING,
        seed_hdr.len() + seed.len(),
    )?;
    let len = version.len() + alg.len() + octets_hdr.len() + seed_hdr.len() + seed.len();

    // Sized up front so that it never reallocates and leaves a copy behind.
    let mut pki = Zeroizing::new(Vec::with_capacity(der::MAX_TAG_AND_LENGTH_BYTES + len));
    der::write_tag_and_length(&mut pki, der::TAG_SEQUENCE, len)?;
    for part in [&version, &alg, &octets_hdr, &seed_hdr] {
        pki.extend_from_slice(part);
    }
    pki.extend_from_slice(seed);
    import_pkcs8(&pki)
}

/// Import a raw public key as a `SubjectPublicKeyInfo` with the given algorithm.
pub(crate) fn import_raw_public(tag: SECOidTag::Type, raw: &[u8]) -> Res<PublicKey> {
    let spki = der::sequence(&[&algorithm_identifier(tag)?, &der::bit_string(raw)?])?;
    import_spki(&spki)
}
