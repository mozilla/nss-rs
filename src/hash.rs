// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use std::os::raw::c_int;

use crate::{
    Res,
    err::IntoResult as _,
    init,
    p11::{self, PK11_HashBuf, SECOidTag},
};

//
// Constants
//

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    SHA2_256,
    SHA2_384,
    SHA2_512,
    SHA3_256,
    SHA3_384,
    SHA3_512,
}

impl HashAlgorithm {
    #[must_use]
    const fn oid(self) -> SECOidTag::Type {
        match self {
            Self::SHA2_256 => SECOidTag::SEC_OID_SHA256,
            Self::SHA2_384 => SECOidTag::SEC_OID_SHA384,
            Self::SHA2_512 => SECOidTag::SEC_OID_SHA512,
            Self::SHA3_256 => SECOidTag::SEC_OID_SHA3_256,
            Self::SHA3_384 => SECOidTag::SEC_OID_SHA3_384,
            Self::SHA3_512 => SECOidTag::SEC_OID_SHA3_512,
        }
    }

    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::SHA2_256 => p11::SHA256_LENGTH as usize,
            Self::SHA2_384 => p11::SHA384_LENGTH as usize,
            Self::SHA2_512 => p11::SHA512_LENGTH as usize,
            Self::SHA3_256 => p11::SHA3_256_LENGTH as usize,
            Self::SHA3_384 => p11::SHA3_384_LENGTH as usize,
            Self::SHA3_512 => p11::SHA3_512_LENGTH as usize,
        }
    }

    pub fn digest(self, data: &[u8]) -> Res<Vec<u8>> {
        init()?;

        let data_len = c_int::try_from(data.len())?;
        let mut digest = vec![0u8; self.size()];
        unsafe { PK11_HashBuf(self.oid(), digest.as_mut_ptr(), data.as_ptr(), data_len) }
            .into_result()?;
        Ok(digest)
    }
}

#[deprecated(since = "0.17.0", note = "Use HashAlgorithm::size")]
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "API compatibility on deprecated interface"
)]
#[must_use]
pub const fn hash_alg_to_hash_len(alg: &HashAlgorithm) -> usize {
    alg.size()
}

#[deprecated(since = "0.17.0", note = "Use HashAlgorithm::digest")]
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "API compatibility on deprecated interface"
)]
pub fn hash(alg: &HashAlgorithm, data: &[u8]) -> Res<Vec<u8>> {
    alg.digest(data)
}
