// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use std::{os::raw::c_uint, ptr::null_mut};

use crate::{
    aead::AeadAlgorithms,
    ec::{Curve, Keypair, ecdh_keygen},
    err::{Error, IntoResult as _, Res},
    init,
    item::{SECItem, SECItemBorrowed, ScopedSECItem},
    p11::{self, PublicKey, SymKey},
};

macro_rules! hpke_algorithm_id {
    // t = target type
    // h = the HPKE-native type from the p11 bindings
    // n = the name to give the variant (`t::n` is the target)
    // v = the integer value allocated to that variant in the HPKE spec
    ($t:ident: $m:ident { $($n:ident = $v:ident),+ $(,)? }) => {
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
#[expect(clippy::cast_possible_truncation, reason = "constants")]
pub enum $t {
    $($n = p11::$m::$v as u16),+
}

impl TryFrom<u16> for $t {
    type Error = Error;
              fn try_from(v: u16) -> Res<Self> {
                  match p11::$m::Type::from(v) {
                      $(p11::$m::$v => Ok(Self::$n),)+
                      _ => Err(Error::UnknownIdentifier),
                  }
              }
          }

          impl From<$t> for p11::$m::Type {
              fn from(v: $t) -> Self {
                  match v { $($t::$n => p11::$m::$v,)+ }
              }
          }

impl From<$t> for u16 {
    fn from(value: $t) -> Self {
        value as u16
    }
}
    };
}

// NSS only implements HPKE for P-256, P-384, and X25519.
// The other KEMs are listed so that their identifiers can be parsed,
// but `Config::supported` returns `false` for them
// and attempts to create an HPKE context with them will fail.
hpke_algorithm_id!(KemAlgorithm: HpkeKemId {
      P256Sha256 = HpkeDhKemP256Sha256,
      P384Sha384 = HpkeDhKemP384Sha384,
      P521Sha512 = HpkeDhKemP521Sha512,
      X25519Sha256 = HpkeDhKemX25519Sha256,
      X448Sha512 = HpkeDhKemX448Sha512,
      // Mlkem768X25519 = HpkeKemXWing, // Not landed in NSS yet.
});

impl TryFrom<KemAlgorithm> for Curve {
    type Error = Error;
    fn try_from(value: KemAlgorithm) -> Res<Self> {
        match value {
            KemAlgorithm::P256Sha256 => Ok(Self::P256),
            KemAlgorithm::P384Sha384 => Ok(Self::P384),
            KemAlgorithm::P521Sha512 => Ok(Self::P521),
            KemAlgorithm::X25519Sha256 => Ok(Self::X25519),
            KemAlgorithm::X448Sha512 => Err(Error::UnsupportedCurve),
        }
    }
}

impl KemAlgorithm {
    /// Whether NSS supports HPKE with this KEM.
    #[must_use]
    pub fn supported(self) -> bool {
        // NSS doesn't constrain the combination of algorithms,
        // so any KDF and AEAD will do here.
        Config {
            kem: self,
            ..Config::default()
        }
        .supported()
    }

    /// Generate a key pair for use with this KEM.
    ///
    /// The private key is not extractable.
    ///
    /// # Errors
    /// If NSS doesn't support HPKE with this KEM, or if key generation fails.
    pub fn generate_key_pair(self) -> Res<Keypair> {
        if !self.supported() {
            return Err(Error::UnsupportedCurve);
        }
        ecdh_keygen(Curve::try_from(self)?)
    }

    /// The length of a KEM shared secret (`Nsecret`).
    #[must_use]
    pub const fn n_secret(self) -> usize {
        match self {
            Self::P256Sha256 | Self::X25519Sha256 /* | Self::Mlkem768X25519 */ => 32,
            Self::P384Sha384 => 48,
            Self::P521Sha512 | Self::X448Sha512 => 64,
        }
    }

    /// The length of an encapsulated key (`Nenc`).
    #[must_use]
    pub const fn n_enc(self) -> usize {
        // DH-based KEMs encapsulate an encoded ephemeral public key.
        self.n_pk()
    }

    /// The length of an encoded public key (`Npk`).
    #[must_use]
    pub const fn n_pk(self) -> usize {
        match self {
            Self::X25519Sha256 => 32,
            Self::X448Sha512 => 56,
            Self::P256Sha256 => 65,
            Self::P384Sha384 => 97,
            Self::P521Sha512 => 133,
            // Self::Mlkem768X25519 => 1216,
        }
    }

    /// The length of an encoded private key (`Nsk`).
    #[must_use]
    pub const fn n_sk(self) -> usize {
        match self {
            Self::P256Sha256 | Self::X25519Sha256 /* | Self::Mlkem768X25519 */ => 32,
            Self::P384Sha384 => 48,
            Self::X448Sha512 => 56,
            Self::P521Sha512 => 66,
        }
    }

    /// Decode a public key for this KEM,
    /// using the `SerializePublicKey` encoding from RFC 9180.
    ///
    /// # Errors
    /// If NSS doesn't support HPKE with this KEM, or if the encoding is invalid.
    pub fn decode_public_key(self, k: &[u8]) -> Res<PublicKey> {
        if self.n_pk() != k.len() {
            return Err(Error::InvalidInput);
        }
        // NSS uses a context for this, but we don't want that API. A dummy works fine.
        let context = Context::new(Config {
            kem: self,
            ..Config::default()
        })?;
        let mut ptr: *mut p11::SECKEYPublicKey = null_mut();
        unsafe {
            p11::PK11_HPKE_Deserialize(
                *context,
                k.as_ptr(),
                c_uint::try_from(k.len())?,
                &raw mut ptr,
            )
        }
        .into_result()?;
        PublicKey::from_ptr(ptr)
    }

    /// Encode a public key for this KEM,
    /// using the `SerializePublicKey` encoding from RFC 9180.
    ///
    /// NSS can't check that the key is for this KEM,
    /// but a key with the wrong length is rejected.
    ///
    /// # Errors
    /// If NSS doesn't support HPKE with this KEM,
    /// if the key isn't an EC key, or if its length doesn't match this KEM.
    pub fn encode_public_key(self, pk: &PublicKey) -> Res<Vec<u8>> {
        if !self.supported() {
            return Err(Error::UnsupportedCurve);
        }
        let mut len: c_uint = 0;
        // First ask for the length, so that a mismatched key is not copied.
        unsafe { p11::PK11_HPKE_Serialize(**pk, null_mut(), &raw mut len, 0) }.into_result()?;
        if usize::try_from(len)? != self.n_pk() {
            return Err(Error::InvalidInput);
        }
        let mut buf = vec![0; self.n_pk()];
        unsafe {
            p11::PK11_HPKE_Serialize(
                **pk,
                buf.as_mut_ptr(),
                &raw mut len,
                c_uint::try_from(buf.len())?,
            )
        }
        .into_result()?;
        buf.truncate(usize::try_from(len)?);
        Ok(buf)
    }
}

hpke_algorithm_id!(KdfAlgorithm: HpkeKdfId {
    HkdfSha256 = HpkeKdfHkdfSha256,
    HkdfSha384 = HpkeKdfHkdfSha384,
    HkdfSha512 = HpkeKdfHkdfSha512,
    Shake128 = HpkeKdfShake128,
    Shake256 = HpkeKdfShake256,
    TurboShake128 = HpkeKdfTurboShake128,
    TurboShake256 = HpkeKdfTurboShake256,
});

impl KdfAlgorithm {
    /// The output length of the KDF's `Extract()` function (`Nh`).
    #[must_use]
    pub const fn n_h(self) -> usize {
        match self {
            Self::HkdfSha256 => p11::SHA256_LENGTH as usize,
            Self::HkdfSha384 => p11::SHA384_LENGTH as usize,
            Self::HkdfSha512 => p11::SHA512_LENGTH as usize,
            // These aren't supported by NSS; the values come from RFC 9180.
            Self::Shake128 | Self::TurboShake128 => 32,
            Self::Shake256 | Self::TurboShake256 => 64,
        }
    }
}

impl TryFrom<KdfAlgorithm> for crate::hkdf::HkdfAlgorithm {
    type Error = Error;
    fn try_from(value: KdfAlgorithm) -> Res<Self> {
        match value {
            KdfAlgorithm::HkdfSha256 => Ok(Self::HKDF_SHA2_256),
            KdfAlgorithm::HkdfSha384 => Ok(Self::HKDF_SHA2_384),
            KdfAlgorithm::HkdfSha512 => Ok(Self::HKDF_SHA2_512),
            KdfAlgorithm::Shake128
            | KdfAlgorithm::Shake256
            | KdfAlgorithm::TurboShake128
            | KdfAlgorithm::TurboShake256 => Err(Error::UnsupportedHash),
        }
    }
}

impl From<AeadAlgorithms> for p11::HpkeAeadId::Type {
    fn from(v: AeadAlgorithms) -> Self {
        match v {
            AeadAlgorithms::Aes128Gcm => p11::HpkeAeadId::HpkeAeadAes128Gcm,
            AeadAlgorithms::Aes256Gcm => p11::HpkeAeadId::HpkeAeadAes256Gcm,
            AeadAlgorithms::ChaCha20Poly1305 => p11::HpkeAeadId::HpkeAeadChaCha20Poly1305,
        }
    }
}

/// Configuration for `Hpke`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Config {
    kem: KemAlgorithm,
    kdf: KdfAlgorithm,
    aead: AeadAlgorithms,
}

impl Config {
    #[must_use]
    pub const fn new(kem: KemAlgorithm, kdf: KdfAlgorithm, aead: AeadAlgorithms) -> Self {
        Self { kem, kdf, aead }
    }

    #[must_use]
    pub const fn kem(self) -> KemAlgorithm {
        self.kem
    }

    #[must_use]
    pub const fn kdf(self) -> KdfAlgorithm {
        self.kdf
    }

    #[must_use]
    pub const fn aead(self) -> AeadAlgorithms {
        self.aead
    }

    #[must_use]
    pub fn supported(self) -> bool {
        if init().is_err() {
            return false;
        }
        unsafe {
            p11::PK11_HPKE_ValidateParameters(
                p11::HpkeKemId::Type::from(self.kem),
                p11::HpkeKdfId::Type::from(self.kdf),
                p11::HpkeAeadId::Type::from(self.aead),
            )
        }
        .into_result()
        .is_ok()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            kem: KemAlgorithm::X25519Sha256,
            kdf: KdfAlgorithm::HkdfSha256,
            aead: AeadAlgorithms::Aes128Gcm,
        }
    }
}

pub trait Exporter {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey>;
    fn export_raw(&self, info: &[u8], len: usize) -> Res<Vec<u8>> {
        self.export(info, len)?.key_data().map(Vec::from)
    }
}

// `scoped_ptr` declares `Context` as public, so avoid exposing it.
mod context {
    use std::{
        os::raw::c_uint,
        ptr::{null, null_mut},
    };

    use crate::{
        IntoResult as _, Res,
        hpke::{Config, Exporter},
        init,
        item::SECItemBorrowed,
        p11::{self, HpkeContext, PRBool, SymKey},
    };

    unsafe fn destroy_hpke_context(cx: *mut HpkeContext) {
        unsafe {
            p11::PK11_HPKE_DestroyContext(cx, PRBool::from(true));
        }
    }

    scoped_ptr!(Context, HpkeContext, destroy_hpke_context);

    impl Context {
        pub fn new(config: Config) -> Res<Self> {
            init()?;
            let ptr = unsafe {
                p11::PK11_HPKE_NewContext(
                    p11::HpkeKemId::Type::from(config.kem),
                    p11::HpkeKdfId::Type::from(config.kdf),
                    p11::HpkeAeadId::Type::from(config.aead),
                    null_mut(),
                    null(),
                )
            };
            Self::from_ptr(ptr)
        }
    }

    // SAFETY: NSS doesn't tie contexts to the thread that created it.
    // `Context` is not `Sync`, so there can be no concurrent access.
    unsafe impl Send for Context {}

    impl Exporter for Context {
        fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
            let mut out: *mut p11::PK11SymKey = null_mut();

            unsafe {
                p11::PK11_HPKE_ExportSecret(
                    **self,
                    SECItemBorrowed::try_wrap(info)?.as_ptr(),
                    c_uint::try_from(len)?,
                    &raw mut out,
                )
            }
            .into_result()?;
            SymKey::from_ptr(out)
        }
    }
}

use context::Context;

#[expect(clippy::module_name_repetitions)]
pub struct HpkeS {
    context: Context,
    config: Config,
}

impl HpkeS {
    /// Create a new context that uses the KEM mode for sending.
    ///
    /// NSS generates a fresh ephemeral key pair for the KEM.
    pub fn new(config: Config, pk_r: &PublicKey, info: &[u8]) -> Res<Self> {
        Self::setup(config, pk_r, None, info)
    }

    /// Create a new context that uses the KEM mode for sending,
    /// with the provided ephemeral key pair.
    ///
    /// The key pair should be freshly generated and used only here.
    /// This exists to support deterministic testing; prefer [`HpkeS::new`].
    pub fn with_keypair(
        config: Config,
        pk_r: &PublicKey,
        ephemeral: &Keypair,
        info: &[u8],
    ) -> Res<Self> {
        Self::setup(config, pk_r, Some(ephemeral), info)
    }

    fn setup(
        config: Config,
        pk_r: &PublicKey,
        ephemeral: Option<&Keypair>,
        info: &[u8],
    ) -> Res<Self> {
        let context = Context::new(config)?;
        let (pk_e, sk_e) =
            ephemeral.map_or((null_mut(), null_mut()), |kp| (*kp.public, *kp.private));
        unsafe {
            p11::PK11_HPKE_SetupS(
                *context,
                pk_e,
                sk_e,
                **pk_r,
                SECItemBorrowed::try_wrap(info)?.as_ptr(),
            )
        }
        .into_result()?;
        Ok(Self { context, config })
    }

    #[must_use]
    pub const fn config(&self) -> Config {
        self.config
    }

    /// Get the encapsulated KEM secret.
    ///
    /// This borrows from the context, so it needs to be copied
    /// before calling [`HpkeS::seal`].
    pub fn enc(&self) -> Res<&[u8]> {
        // This item is owned by the context, so we can't use a `ScopedSECItem`.
        let r = unsafe { p11::PK11_HPKE_GetEncapPubKey(*self.context) }.into_result()?;
        // SAFETY: NSS sets this item during setup and doesn't change it
        // until the context is destroyed, so borrowing it for the
        // lifetime of `&self` is safe.
        Ok(unsafe { (*r).as_slice() })
    }

    pub fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Res<Vec<u8>> {
        let mut out: *mut SECItem = null_mut();
        unsafe {
            p11::PK11_HPKE_Seal(
                *self.context,
                SECItemBorrowed::try_wrap(aad)?.as_ptr(),
                SECItemBorrowed::try_wrap(pt)?.as_ptr(),
                &raw mut out,
            )
        }
        .into_result()?;
        let v = ScopedSECItem::from_ptr(out)?;
        Ok(v.into_vec())
    }
}

impl Exporter for HpkeS {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
        self.context.export(info, len)
    }
}

impl std::fmt::Debug for HpkeS {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkeS")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[expect(clippy::module_name_repetitions)]
pub struct HpkeR {
    context: Context,
    config: Config,
}

impl HpkeR {
    /// Create a new context that uses the KEM mode for receiving.
    ///
    /// NSS needs both halves of the receiver's key pair.
    pub fn new(config: Config, keypair: &Keypair, enc: &[u8], info: &[u8]) -> Res<Self> {
        if enc.len() != config.kem.n_enc() {
            return Err(Error::InvalidInput);
        }
        let context = Context::new(config)?;
        unsafe {
            p11::PK11_HPKE_SetupR(
                *context,
                *keypair.public,
                *keypair.private,
                SECItemBorrowed::try_wrap(enc)?.as_ptr(),
                SECItemBorrowed::try_wrap(info)?.as_ptr(),
            )
        }
        .into_result()?;
        Ok(Self { context, config })
    }

    #[must_use]
    pub const fn config(&self) -> Config {
        self.config
    }

    pub fn open(&mut self, aad: &[u8], ct: &[u8]) -> Res<Vec<u8>> {
        let mut out: *mut SECItem = null_mut();
        unsafe {
            p11::PK11_HPKE_Open(
                *self.context,
                SECItemBorrowed::try_wrap(aad)?.as_ptr(),
                SECItemBorrowed::try_wrap(ct)?.as_ptr(),
                &raw mut out,
            )
        }
        .into_result()?;
        let v = ScopedSECItem::from_ptr(out)?;
        Ok(v.into_vec())
    }
}

impl Exporter for HpkeR {
    fn export(&self, info: &[u8], len: usize) -> Res<SymKey> {
        self.context.export(info, len)
    }
}

impl std::fmt::Debug for HpkeR {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkeR")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod test {
    use test_fixture::fixture_init;

    use crate::{
        Error,
        ec::{Curve, Keypair, convert_to_public, ecdh_keygen, import_pkcs8},
        hpke::{
            AeadAlgorithms, Config, Context, Exporter as _, HpkeR, HpkeS, KdfAlgorithm,
            KemAlgorithm,
        },
    };

    const INFO: &[u8] = b"info";
    const AAD: &[u8] = b"aad";
    const PT: &[u8] = b"message";

    #[test]
    fn make() {
        fixture_init();
        let cfg = Config::default();
        let kp_r = cfg.kem().generate_key_pair().unwrap();
        let hpke_s = HpkeS::new(cfg, &kp_r.public, INFO).unwrap();
        let hpke_r = HpkeR::new(cfg, &kp_r, hpke_s.enc().unwrap(), INFO).unwrap();
        assert_eq!(hpke_s.config(), cfg);
        assert_eq!(hpke_r.config(), cfg);
    }

    fn seal_open(aead: AeadAlgorithms) {
        fixture_init();
        let cfg = Config {
            aead,
            ..Config::default()
        };
        assert!(cfg.supported());
        let kp_r = cfg.kem().generate_key_pair().unwrap();
        // Send
        let mut hpke_s = HpkeS::new(cfg, &kp_r.public, INFO).unwrap();
        let enc = hpke_s.enc().unwrap().to_vec();
        let ct = hpke_s.seal(AAD, PT).unwrap();

        // Receive
        let mut hpke_r = HpkeR::new(cfg, &kp_r, &enc, INFO).unwrap();
        let pt = hpke_r.open(AAD, &ct).unwrap();
        assert_eq!(&pt[..], PT);
    }

    #[test]
    fn seal_open_gcm128() {
        seal_open(AeadAlgorithms::Aes128Gcm);
    }

    #[test]
    fn seal_open_gcm256() {
        seal_open(AeadAlgorithms::Aes256Gcm);
    }

    #[test]
    fn seal_open_chacha() {
        seal_open(AeadAlgorithms::ChaCha20Poly1305);
    }

    #[test]
    fn export() {
        const CONTEXT: &[u8] = b"context";
        const LEN: usize = 30;

        fixture_init();
        let cfg = Config::default();
        let kp_r = cfg.kem().generate_key_pair().unwrap();

        let hpke_s = HpkeS::new(cfg, &kp_r.public, INFO).unwrap();
        let enc = hpke_s.enc().unwrap();
        let s_export = hpke_s.export(CONTEXT, LEN).unwrap();

        let hpke_r = HpkeR::new(cfg, &kp_r, enc, INFO).unwrap();
        let r_export = hpke_r.export(CONTEXT, LEN).unwrap();

        assert_eq!(s_export.key_data().unwrap(), r_export.key_data().unwrap());
    }

    #[test]
    fn generate_key_pair() {
        fixture_init();
        for kem in [
            KemAlgorithm::P256Sha256,
            KemAlgorithm::P384Sha384,
            KemAlgorithm::X25519Sha256,
        ] {
            assert!(kem.supported());
            let cfg = Config {
                kem,
                ..Config::default()
            };
            let kp_r = kem.generate_key_pair().unwrap();
            let mut hpke_s = HpkeS::new(cfg, &kp_r.public, INFO).unwrap();
            let enc = hpke_s.enc().unwrap().to_vec();
            let ct = hpke_s.seal(AAD, PT).unwrap();
            let mut hpke_r = HpkeR::new(cfg, &kp_r, &enc, INFO).unwrap();
            assert_eq!(hpke_r.open(AAD, &ct).unwrap(), PT);
        }
    }

    #[test]
    fn public_key_encoding() {
        fixture_init();
        for kem in [
            KemAlgorithm::P256Sha256,
            KemAlgorithm::P384Sha384,
            KemAlgorithm::X25519Sha256,
        ] {
            let Keypair { public, .. } = kem.generate_key_pair().unwrap();
            let encoded = kem.encode_public_key(&public).unwrap();
            assert_eq!(encoded.len(), kem.n_pk());
            let decoded = kem.decode_public_key(&encoded).unwrap();
            assert_eq!(kem.encode_public_key(&decoded).unwrap(), encoded);
        }
    }

    #[test]
    fn public_key_encoding_mismatch() {
        fixture_init();
        let Keypair { public, .. } = KemAlgorithm::P256Sha256.generate_key_pair().unwrap();
        assert!(
            KemAlgorithm::X25519Sha256
                .encode_public_key(&public)
                .is_err()
        );
        assert_eq!(
            KemAlgorithm::P521Sha512
                .encode_public_key(&public)
                .unwrap_err(),
            Error::UnsupportedCurve
        );
        assert!(KemAlgorithm::X25519Sha256.decode_public_key(&[]).is_err());
        assert!(
            KemAlgorithm::P521Sha512
                .decode_public_key(&[4; 133])
                .is_err()
        );
    }

    #[test]
    fn sizes() {
        fixture_init();
        for kem in [
            KemAlgorithm::P256Sha256,
            KemAlgorithm::P384Sha384,
            KemAlgorithm::X25519Sha256,
        ] {
            for aead in [
                AeadAlgorithms::Aes128Gcm,
                AeadAlgorithms::Aes256Gcm,
                AeadAlgorithms::ChaCha20Poly1305,
            ] {
                let cfg = Config {
                    kem,
                    aead,
                    ..Config::default()
                };
                let Keypair { public: pk_r, .. } = kem.generate_key_pair().unwrap();
                let mut hpke_s = HpkeS::new(cfg, &pk_r, INFO).unwrap();
                assert_eq!(hpke_s.enc().unwrap().len(), kem.n_enc());
                assert_eq!(hpke_s.seal(AAD, PT).unwrap().len(), PT.len() + aead.n_t());
            }
        }
    }

    #[test]
    fn debug_config() {
        fixture_init();
        let cfg = Config::default();
        let kp_r = cfg.kem().generate_key_pair().unwrap();
        let hpke_s = HpkeS::new(cfg, &kp_r.public, INFO).unwrap();
        let hpke_r = HpkeR::new(cfg, &kp_r, hpke_s.enc().unwrap(), INFO).unwrap();
        let expected = "config: Config { kem: X25519Sha256, kdf: HkdfSha256, aead: Aes128Gcm }, ..";
        assert_eq!(format!("{hpke_s:?}"), format!("HpkeS {{ {expected} }}"));
        assert_eq!(format!("{hpke_r:?}"), format!("HpkeR {{ {expected} }}"));
    }

    #[test]
    fn send_context() {
        fixture_init();
        let context = std::thread::spawn(|| Context::new(Config::default()).unwrap())
            .join()
            .unwrap();
        drop(context);
    }

    #[test]
    fn unsupported_kem() {
        fixture_init();
        for kem in [
            KemAlgorithm::P521Sha512,
            KemAlgorithm::X448Sha512,
            // KemAlgorithm::Mlkem768X25519,
        ] {
            let cfg = Config {
                kem,
                ..Config::default()
            };
            assert!(!cfg.supported());
            assert!(!kem.supported());
            assert_eq!(
                kem.generate_key_pair().unwrap_err(),
                Error::UnsupportedCurve
            );
            // Any key will do, as this should fail before it is used.
            let Keypair { public: pk_r, .. } = ecdh_keygen(Curve::X25519).unwrap();
            assert!(HpkeS::new(cfg, &pk_r, INFO).is_err());
        }
    }

    #[test]
    fn recv_bad_enc() {
        fixture_init();
        let keys = KemAlgorithm::X25519Sha256.generate_key_pair().unwrap();
        let res = HpkeR::new(Config::default(), &keys, &[1], INFO);
        assert!(matches!(res, Err(Error::InvalidInput)));
    }

    /// A key pair where the public and private halves belong to different keys.
    fn mismatched_keypair(kem: KemAlgorithm) -> Keypair {
        Keypair {
            public: kem.generate_key_pair().unwrap().public,
            private: kem.generate_key_pair().unwrap().private,
        }
    }

    /// NSS doesn't check that the halves of a key pair match during setup,
    /// so `HpkeR::new` succeeds, but the resulting context can't open anything.
    #[test]
    fn recv_mismatched_keypair() {
        fixture_init();
        let cfg = Config::default();
        let kp_r = cfg.kem().generate_key_pair().unwrap();
        let mut hpke_s = HpkeS::new(cfg, &kp_r.public, INFO).unwrap();
        let enc = hpke_s.enc().unwrap().to_vec();
        let ct = hpke_s.seal(AAD, PT).unwrap();

        let bad = mismatched_keypair(cfg.kem());
        if let Ok(mut hpke_r) = HpkeR::new(cfg, &bad, &enc, INFO) {
            assert!(hpke_r.open(AAD, &ct).is_err());
        }
    }

    /// As above, a mismatched ephemeral key pair produces an `enc` that
    /// doesn't correspond to the key used for the DH, so the receiver can't open.
    #[test]
    fn send_mismatched_keypair() {
        fixture_init();
        let cfg = Config::default();
        let kp_r = cfg.kem().generate_key_pair().unwrap();
        let bad = mismatched_keypair(cfg.kem());
        if let Ok(mut hpke_s) = HpkeS::with_keypair(cfg, &kp_r.public, &bad, INFO) {
            let enc = hpke_s.enc().unwrap().to_vec();
            let ct = hpke_s.seal(AAD, PT).unwrap();
            let mut hpke_r = HpkeR::new(cfg, &kp_r, &enc, INFO).unwrap();
            assert!(hpke_r.open(AAD, &ct).is_err());
        }
    }

    #[test]
    fn open_damaged_ciphertext() {
        fixture_init();
        let cfg = Config::default();
        let kp_r = cfg.kem().generate_key_pair().unwrap();
        let mut hpke_s = HpkeS::new(cfg, &kp_r.public, INFO).unwrap();
        let enc = hpke_s.enc().unwrap().to_vec();
        let ct = hpke_s.seal(AAD, PT).unwrap();

        // Flip a bit in the body and in the tag, and try truncation.
        for i in [0, ct.len() - 1] {
            let mut damaged = ct.clone();
            damaged[i] ^= 1;
            let mut hpke_r = HpkeR::new(cfg, &kp_r, &enc, INFO).unwrap();
            assert!(hpke_r.open(AAD, &damaged).is_err());
        }
        let mut hpke_r = HpkeR::new(cfg, &kp_r, &enc, INFO).unwrap();
        assert!(hpke_r.open(AAD, &ct[..ct.len() - 1]).is_err());
    }

    #[test]
    fn config_accessors() {
        let cfg = Config::new(
            KemAlgorithm::P384Sha384,
            KdfAlgorithm::HkdfSha512,
            AeadAlgorithms::ChaCha20Poly1305,
        );
        assert_eq!(cfg.kem(), KemAlgorithm::P384Sha384);
        assert_eq!(cfg.kdf(), KdfAlgorithm::HkdfSha512);
        assert_eq!(cfg.aead(), AeadAlgorithms::ChaCha20Poly1305);
    }

    #[test]
    fn kdf_mappings() {
        use crate::hkdf::HkdfAlgorithm;

        for (kdf, n_h) in [
            (KdfAlgorithm::HkdfSha256, 32),
            (KdfAlgorithm::HkdfSha384, 48),
            (KdfAlgorithm::HkdfSha512, 64),
            (KdfAlgorithm::Shake128, 32),
            (KdfAlgorithm::Shake256, 64),
            (KdfAlgorithm::TurboShake128, 32),
            (KdfAlgorithm::TurboShake256, 64),
        ] {
            assert_eq!(kdf.n_h(), n_h, "{kdf:?}");
        }

        for (kdf, hkdf) in [
            (KdfAlgorithm::HkdfSha256, HkdfAlgorithm::HKDF_SHA2_256),
            (KdfAlgorithm::HkdfSha384, HkdfAlgorithm::HKDF_SHA2_384),
            (KdfAlgorithm::HkdfSha512, HkdfAlgorithm::HKDF_SHA2_512),
        ] {
            assert_eq!(HkdfAlgorithm::try_from(kdf).unwrap(), hkdf);
        }
        for kdf in [
            KdfAlgorithm::Shake128,
            KdfAlgorithm::Shake256,
            KdfAlgorithm::TurboShake128,
            KdfAlgorithm::TurboShake256,
        ] {
            assert_eq!(
                HkdfAlgorithm::try_from(kdf).unwrap_err(),
                Error::UnsupportedHash
            );
        }
    }

    /// Check conversion to and from the RFC 9180 identifiers.
    #[test]
    fn kem_identifiers() {
        for (kem, id) in [
            (KemAlgorithm::P256Sha256, 0x10),
            (KemAlgorithm::P384Sha384, 0x11),
            (KemAlgorithm::P521Sha512, 0x12),
            (KemAlgorithm::X25519Sha256, 0x20),
            (KemAlgorithm::X448Sha512, 0x21),
        ] {
            assert_eq!(u16::from(kem), id, "{kem:?}");
            assert_eq!(KemAlgorithm::try_from(id).unwrap(), kem);
        }

        for unknown in [0x00, 0x13, 0x22, 0xff] {
            assert_eq!(
                KemAlgorithm::try_from(unknown).unwrap_err(),
                Error::UnknownIdentifier
            );
        }
    }

    /// Check conversion to and from the RFC 9180 identifiers.
    #[test]
    fn kdf_identifiers() {
        for (kdf, id) in [
            (KdfAlgorithm::HkdfSha256, 0x01),
            (KdfAlgorithm::HkdfSha384, 0x02),
            (KdfAlgorithm::HkdfSha512, 0x03),
            (KdfAlgorithm::Shake128, 0x10),
            (KdfAlgorithm::Shake256, 0x11),
            (KdfAlgorithm::TurboShake128, 0x12),
            (KdfAlgorithm::TurboShake256, 0x13),
        ] {
            assert_eq!(u16::from(kdf), id, "{kdf:?}");
            assert_eq!(KdfAlgorithm::try_from(id).unwrap(), kdf);
        }

        for unknown in [0x00, 0x04, 0x14, 0xff] {
            assert_eq!(
                KdfAlgorithm::try_from(unknown).unwrap_err(),
                Error::UnknownIdentifier
            );
        }
    }

    /// Check `Nsecret`, `Nsk`, and `Npk` (and `Nenc`) against RFC 9180, Table 2.
    #[test]
    fn kem_lengths() {
        for (kem, n_secret, n_sk, n_pk) in [
            (KemAlgorithm::P256Sha256, 32, 32, 65),
            (KemAlgorithm::P384Sha384, 48, 48, 97),
            (KemAlgorithm::P521Sha512, 64, 66, 133),
            (KemAlgorithm::X25519Sha256, 32, 32, 32),
            (KemAlgorithm::X448Sha512, 64, 56, 56),
        ] {
            assert_eq!(kem.n_secret(), n_secret, "{kem:?} n_secret");
            assert_eq!(kem.n_sk(), n_sk, "{kem:?} n_sk");
            assert_eq!(kem.n_pk(), n_pk, "{kem:?} n_pk");
            assert_eq!(kem.n_enc(), n_pk, "{kem:?} n_enc");
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Build a PKCS#8 `PrivateKeyInfo` for an X25519 key.
    fn x25519_keypair(sk: &str, pk: &str) -> Keypair {
        let mut pkcs8 = hex(concat!(
            "3061020100300e06072a8648ce3d020106032b656e",
            "044c304a020101",
            "0420"
        ));
        pkcs8.extend_from_slice(&hex(sk));
        pkcs8.extend_from_slice(&hex("a123032100"));
        pkcs8.extend_from_slice(&hex(pk));
        let private = import_pkcs8(&pkcs8).unwrap();
        let public = convert_to_public(&private).unwrap();
        Keypair { public, private }
    }

    /// RFC 9180, Appendix A.1.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode.
    #[test]
    fn rfc9180_a_1_1() {
        const PK_EM: &str = "890e346283bf75af9d786a526c4a191b84d0110c794b6aa7e9a0b6205fe2c10c";
        const PK_RM: &str = "8bd766c487fa9266ce3ac898827439aea2fa9c0099ab62da954b06f979f2141b";
        const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
        const ENCRYPTIONS: &[(&str, &str)] = &[
            (
                "436f756e742d30",
                "1d2ae93bff2fc322a909669c94372cdd2ac0da261face2a706e417a952272f6e5eaa20d0cd15fc28ee52026c4d",
            ),
            (
                "436f756e742d31",
                "db308d0077b75c29fd4ebbf3e3ee57312af210d2d2a795e882e8da0e5ae5a0775684fc8530aa0c31aea69755b7",
            ),
        ];
        const EXPORTED: &str = "d703147bd36b0218fed1af62840ef3a15869d1c64bc68b4df87371ffc9f9ad95";

        fixture_init();
        let cfg = Config::new(
            KemAlgorithm::X25519Sha256,
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithms::Aes128Gcm,
        );
        let info = hex("4f6465206f6e2061204772656369616e2055726e");
        let ephemeral = x25519_keypair(
            "ee9fcf08d07241b13b93f2cf6dbdd56f94e940d788c3e4c860f757a08974a883",
            PK_EM,
        );
        let receiver = x25519_keypair(
            "c867f27c253f720c7074f9b4a495f2c690060629e249f86991bb55edf804f7bd",
            PK_RM,
        );

        let pk_r = cfg.kem().decode_public_key(&hex(PK_RM)).unwrap();
        assert_eq!(
            cfg.kem().encode_public_key(&receiver.public).unwrap(),
            hex(PK_RM)
        );
        let mut hpke_s = HpkeS::with_keypair(cfg, &pk_r, &ephemeral, &info).unwrap();
        let enc = hpke_s.enc().unwrap().to_vec();
        assert_eq!(enc, hex(PK_EM));

        let mut hpke_r = HpkeR::new(cfg, &receiver, &enc, &info).unwrap();
        for (aad, ct) in ENCRYPTIONS {
            let (aad, ct) = (hex(aad), hex(ct));
            assert_eq!(hpke_s.seal(&aad, &hex(PT)).unwrap(), ct);
            assert_eq!(hpke_r.open(&aad, &ct).unwrap(), hex(PT));
        }

        assert_eq!(hpke_s.export_raw(&[], 32).unwrap(), hex(EXPORTED));
        assert_eq!(hpke_r.export_raw(&[], 32).unwrap(), hex(EXPORTED));
    }
}
