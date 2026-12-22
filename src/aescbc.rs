// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use std::{os::raw::c_uint, ptr::null_mut};

use crate::{
    Error, IntoResult as _, Res, SymKey, init,
    item::SECItemBorrowed,
    p11::{
        AES_BLOCK_SIZE, CKA_FLAGS_ONLY, CKF_DECRYPT, CKF_ENCRYPT, CKM_AES_CBC, PK11_Decrypt,
        PK11_Encrypt, PK11_ImportSymKeyWithFlags, PK11Origin, PRBool, Slot,
    },
};

/// Unpadded AES-CBC encryption.
///
/// Inputs need to be an exact multiple of the AES block size (16 bytes).
/// Supports AES-128-CBC, AES-192-CBC, and AES-256-CBC, based on the key size
/// (16, 24, or 32 bytes respectively).
pub struct Unpadded(SymKey);

impl Unpadded {
    const BLOCK_SIZE: usize = AES_BLOCK_SIZE as usize;
    const DEFAULT_IV: &[u8] = &[0u8; Self::BLOCK_SIZE];

    pub fn import_key(key: &[u8]) -> Res<Self> {
        init()?;
        let slot = Slot::internal()?;
        let key_item = SECItemBorrowed::wrap(key);
        let ptr = unsafe {
            PK11_ImportSymKeyWithFlags(
                *slot,
                CKM_AES_CBC,
                PK11Origin::PK11_OriginUnwrap,
                CKA_FLAGS_ONLY,
                key_item.as_ptr().cast_mut(), // const_cast!
                CKF_ENCRYPT | CKF_DECRYPT,
                PRBool::from(false),
                null_mut(),
            )
        };
        Ok(Self(unsafe { SymKey::from_ptr(ptr) }?))
    }

    fn sanitize(iv: Option<&[u8]>, data_len: usize) -> Res<(SECItemBorrowed<&[u8]>, c_uint)> {
        init()?;

        let iv = iv.unwrap_or(Self::DEFAULT_IV);
        if iv.len() != Self::BLOCK_SIZE {
            return Err(Error::InvalidInput);
        }

        let in_len = c_uint::try_from(data_len)?;
        if !data_len.is_multiple_of(Self::BLOCK_SIZE) {
            return Err(Error::InvalidInput);
        }

        Ok((SECItemBorrowed::wrap(iv), in_len))
    }

    /// AES-CBC encryption for input that is a multiple of the AES block size (16 bytes).
    ///
    /// Uses the zero IV if `iv` is None.
    /// It is only safe to rely on the default IV if every encryption uses a distinct key.
    pub fn encrypt(&self, iv: Option<&[u8]>, data: &[u8]) -> Res<Vec<u8>> {
        let (params, in_len) = Self::sanitize(iv, data.len())?;
        let mut out_len: c_uint = 0;
        let mut out = vec![0; data.len()];
        unsafe {
            PK11_Encrypt(
                *self.0,
                CKM_AES_CBC,
                params.as_ptr().cast_mut(),
                out.as_mut_ptr(),
                &raw mut out_len,
                in_len,
                data.as_ptr(),
                in_len,
            )
        }
        .into_result()?;
        // CKM_AES_CBC should have output length equal to input length.
        debug_assert_eq!(out_len, in_len);

        Ok(out)
    }

    /// AES-CBC decryption for input that is a multiple of the AES block size (16 bytes).
    ///
    /// Uses the zero IV if `iv` is None; see [`Self::encrypt`].
    pub fn decrypt(&self, iv: Option<&[u8]>, data: &[u8]) -> Res<Vec<u8>> {
        let (params, in_len) = Self::sanitize(iv, data.len())?;
        let mut out_len: c_uint = 0;
        let mut out = vec![0; data.len()];
        unsafe {
            PK11_Decrypt(
                *self.0,
                CKM_AES_CBC,
                params.as_ptr().cast_mut(),
                out.as_mut_ptr(),
                &raw mut out_len,
                in_len,
                data.as_ptr(),
                in_len,
            )
        }
        .into_result()?;
        // CKM_AES_CBC should have output length equal to input length.
        debug_assert_eq!(out_len, in_len);

        Ok(out)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod test {
    use test_fixture::fixture_init;

    use super::Unpadded;
    use crate::Error;

    const KEY: &[u8] = &[0x42; 32];

    #[test]
    fn iv_length() {
        const DATA: &[u8] = &[0xa5; Unpadded::BLOCK_SIZE];

        fixture_init();
        let cbc = Unpadded::import_key(KEY).unwrap();

        for len in [Unpadded::BLOCK_SIZE - 1, Unpadded::BLOCK_SIZE + 1] {
            let iv = vec![0x17; len];
            assert_eq!(cbc.encrypt(Some(&iv), DATA), Err(Error::InvalidInput));
            assert_eq!(cbc.decrypt(Some(&iv), DATA), Err(Error::InvalidInput));
        }

        let iv = [0x17; Unpadded::BLOCK_SIZE];
        let ct = cbc.encrypt(Some(&iv), DATA).unwrap();
        assert_eq!(cbc.decrypt(Some(&iv), &ct).unwrap(), DATA);
    }

    #[test]
    fn data_length() {
        fixture_init();
        let cbc = Unpadded::import_key(KEY).unwrap();

        for blocks in 1..=3 {
            let len = Unpadded::BLOCK_SIZE * blocks;
            for bad in [len - 1, len + 1] {
                let data = vec![0xa5; bad];
                assert_eq!(cbc.encrypt(None, &data), Err(Error::InvalidInput));
                assert_eq!(cbc.decrypt(None, &data), Err(Error::InvalidInput));
            }

            let data = vec![0xa5; len];
            let ct = cbc.encrypt(None, &data).unwrap();
            assert_eq!(ct.len(), len);
            assert_eq!(cbc.decrypt(None, &ct).unwrap(), data);
        }
    }

    #[test]
    fn encrypt_decrypt() {
        const IV: &[u8] = &[0x17; Unpadded::BLOCK_SIZE];
        const PLAINTEXT: &[u8] = &[0xa5; Unpadded::BLOCK_SIZE * 3];
        const ZERO_IV: Option<&[u8]> = Some(Unpadded::DEFAULT_IV);

        fixture_init();
        let cbc = Unpadded::import_key(KEY).unwrap();

        // Use the default IV.
        let no_iv = cbc.encrypt(None, PLAINTEXT).unwrap();
        assert_eq!(no_iv.len(), PLAINTEXT.len());
        assert_ne!(no_iv, PLAINTEXT);
        assert_eq!(cbc.decrypt(None, &no_iv).unwrap(), PLAINTEXT);

        // Specify an IV.
        let with_iv = cbc.encrypt(Some(IV), PLAINTEXT).unwrap();
        assert_eq!(with_iv.len(), PLAINTEXT.len());
        assert_ne!(with_iv, PLAINTEXT);
        assert_ne!(with_iv, no_iv);
        assert_eq!(cbc.decrypt(Some(IV), &with_iv).unwrap(), PLAINTEXT);

        // An explicit zero IV is the same as the default.
        assert_eq!(cbc.encrypt(ZERO_IV, PLAINTEXT).unwrap(), no_iv);
        assert_eq!(cbc.decrypt(ZERO_IV, &no_iv).unwrap(), PLAINTEXT);
    }

    /// Round-trip with AES-128, AES-192, and AES-256 keys.
    #[test]
    fn key_sizes() {
        const IV: &[u8] = &[0x17; Unpadded::BLOCK_SIZE];
        const PLAINTEXT: &[u8] = &[0xa5; Unpadded::BLOCK_SIZE * 2];

        fixture_init();
        for key_len in [16, 24, 32] {
            let cbc = Unpadded::import_key(&KEY[..key_len]).unwrap();
            let ct = cbc.encrypt(Some(IV), PLAINTEXT).unwrap();
            assert_eq!(ct.len(), PLAINTEXT.len());
            assert_ne!(ct, PLAINTEXT);
            assert_eq!(cbc.decrypt(Some(IV), &ct).unwrap(), PLAINTEXT);
        }
    }

    /// NIST SP 800-38A, F.2.5 CBC-AES256.Encrypt (and F.2.6 Decrypt).
    #[test]
    fn known_answer() {
        const KEY: &[u8] = &[
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        const IV: &[u8] = &[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        const PLAINTEXT: &[u8] = &[
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb,
            0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
            0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
        ];
        const CIPHERTEXT: &[u8] = &[
            0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b,
            0xfb, 0xd6, 0x9c, 0xfc, 0x4e, 0x96, 0x7e, 0xdb, 0x80, 0x8d, 0x67, 0x9f, 0x77, 0x7b,
            0xc6, 0x70, 0x2c, 0x7d, 0x39, 0xf2, 0x33, 0x69, 0xa9, 0xd9, 0xba, 0xcf, 0xa5, 0x30,
            0xe2, 0x63, 0x04, 0x23, 0x14, 0x61, 0xb2, 0xeb, 0x05, 0xe2, 0xc3, 0x9b, 0xe9, 0xfc,
            0xda, 0x6c, 0x19, 0x07, 0x8c, 0x6a, 0x9d, 0x1b,
        ];

        fixture_init();
        let cbc = Unpadded::import_key(KEY).unwrap();
        assert_eq!(cbc.encrypt(Some(IV), PLAINTEXT).unwrap(), CIPHERTEXT);
        assert_eq!(cbc.decrypt(Some(IV), CIPHERTEXT).unwrap(), PLAINTEXT);
    }
}
