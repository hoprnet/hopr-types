use std::marker::PhantomData;

use crate::primitive::prelude::{GeneralError::ParseError, *};
use sha2::Sha512;

use crate::crypto::prelude::*;

const ECDSA_SIGNATURE_SIZE: usize = 64;

type RawSignature = ([u8; ECDSA_SIGNATURE_SIZE], u8);

fn batch_capacity_from_size_hint((lower, upper): (usize, Option<usize>)) -> usize {
    upper.unwrap_or(lower)
}

/// Trait for ECDSA signature engines.
pub trait EcdsaEngine {
    /// Sign the given `hash` with the private key from the `chain_keypair`.
    fn sign_hash(hash: &Hash, chain_keypair: &ChainKeypair) -> Result<RawSignature, CryptoError>;
    /// Verify the given `signature` against the `hash` and the `public_key`.
    fn verify_hash(
        signature: &RawSignature,
        hash: &Hash,
        public_key: &PublicKey,
    ) -> Result<bool, CryptoError>;
    /// Recover the signer public key from the `signature` and the `hash`.
    fn recover_from_hash(signature: &RawSignature, hash: &Hash) -> Result<PublicKey, CryptoError>;
}

/// ECDSA signing engine based on the pure Rust [`k256`](https://docs.rs/k256/latest/k256/) crate.
///
/// This is usually slower than [`NativeEcdsaSigningEngine`], but pure Rust-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct K256EcdsaSigningEngine;
impl EcdsaEngine for K256EcdsaSigningEngine {
    fn sign_hash(hash: &Hash, chain_keypair: &ChainKeypair) -> Result<RawSignature, CryptoError> {
        let key = k256::ecdsa::SigningKey::from_slice(chain_keypair.secret().as_ref())
            .map_err(|_| CryptoError::InvalidInputValue("chain_keypair"))?;
        let (sig, rec) = key.sign_prehash_recoverable(hash.as_ref());

        Ok((sig.to_bytes().into(), rec.to_byte()))
    }

    fn verify_hash(
        signature: &RawSignature,
        hash: &Hash,
        public_key: &PublicKey,
    ) -> Result<bool, CryptoError> {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;

        let pub_key =
            k256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key.to_uncompressed_bytes())
                .map_err(|_| CryptoError::InvalidInputValue("public key"))?;

        if let Ok(signature) = k256::ecdsa::Signature::try_from(signature.0.as_ref()) {
            Ok(pub_key.verify_prehash(hash.as_ref(), &signature).is_ok())
        } else {
            Err(CryptoError::InvalidInputValue("signature"))
        }
    }

    fn recover_from_hash(signature: &RawSignature, hash: &Hash) -> Result<PublicKey, CryptoError> {
        let sig = k256::ecdsa::Signature::from_bytes(&signature.0.into())
            .map_err(|_| CryptoError::InvalidInputValue("signature.sig"))?;

        let recid = k256::ecdsa::RecoveryId::try_from(signature.1)
            .map_err(|_| CryptoError::InvalidInputValue("signature.recid"))?;

        let recovered_key =
            k256::ecdsa::VerifyingKey::recover_from_prehash(hash.as_ref(), &sig, recid)
                .map_err(|_| CryptoError::SignatureVerification)?;

        (*recovered_key.as_affine()).try_into()
    }
}

/// Number of signatures a thread makes with [`NativeEcdsaSigningEngine`] between two
/// re-randomizations of its `secp256k1` context.
///
/// The re-randomization renews the blinding of the base-point multiplication of the secret
/// nonce (`R = k·G`); the chain key itself only enters a signature through scalar arithmetic.
/// The blinding is a defense in depth against side channels on top of the constant-time
/// multiplication (leaked nonce bits reveal the key), and renewing it costs about as much as
/// a signature. With this interval, at most that many nonce multiplications of a thread share
/// one blinding. `1` re-randomizes before every signature.
///
/// Threat model: an attacker who can measure a side channel of that multiplication (timing,
/// power, electromagnetic or microarchitectural leakage) on the machine that signs. The
/// multiplication is constant-time either way; the blinding only makes what still leaks harder
/// to combine across signatures, and with an interval above `1` up to that many signatures can
/// be combined under one blinding. The seed is fresh random bytes, not the secret key XORed
/// with the message as in `secp256k1`'s own signing call.
///
/// The cost of renewing is spread over the interval, so it falls as `1/interval`: about 6 % of
/// a re-randomization per signature at 16, 3 % at 32 and 1.6 % at 64. Most of the saving is
/// therefore reached well below 64; 64 is the value that was measured under load, smaller
/// intervals were not measured separately.
///
/// The context is the thread's, so anything else that re-randomizes it on the same thread,
/// such as [`PublicKey::from_privkey`], renews the blinding earlier. Do not count on that for
/// the threads that process packets: the per-packet challenges are derived with
/// [`PublicKey::from_privkey_no_rerandomize`], which leaves the context alone, so there this
/// interval is the only periodic renewal.
///
/// On a debug build with the `fixed-rng` feature the random bytes are deterministic, and so is
/// the blinding. That feature is for tests only and insecure as a whole.
const SIGNATURES_PER_CONTEXT_RERANDOMIZATION: u32 = 64;
const _: () = assert!(SIGNATURES_PER_CONTEXT_RERANDOMIZATION.is_power_of_two());

/// ECDSA signing engine based on the fast [`secp256k1`](https://docs.rs/secp256k1/latest/secp256k1/) crate.
///
/// The crate uses bindings to the Bitcoin secp256k1 C library.
///
/// Signing re-randomizes the thread's `secp256k1` context with fresh random bytes before the
/// first signature of a thread and then before every 64th one, not after every signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeEcdsaSigningEngine;

impl EcdsaEngine for NativeEcdsaSigningEngine {
    fn sign_hash(hash: &Hash, chain_keypair: &ChainKeypair) -> Result<RawSignature, CryptoError> {
        let sk = secp256k1::SecretKey::from_secret_bytes(chain_keypair.secret().clone().into())
            .map_err(|_| CryptoError::InvalidInputValue("chain_keypair"))?;

        use secp256k1::ffi::CPtr;

        thread_local! {
            static SIGNATURES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        }
        // `RecoverableSignature::sign_ecdsa_recoverable` re-blinds the thread's context after
        // every signature, seeded with the secret key XORed with the message, which costs about
        // as much as the signature itself. Re-blind before the first signature of a thread and before
        // every `SIGNATURES_PER_CONTEXT_RERANDOMIZATION`-th one after it instead, with fresh
        // random bytes. The signature itself is the same RFC 6979 one.
        // The counter advances only after the re-blinding has happened: if it panics and the
        // panic is caught, the next signature on this thread tries again instead of running up
        // to a whole interval on the old (or the fixed default) blinding.
        let count = SIGNATURES.get();
        if count.is_multiple_of(SIGNATURES_PER_CONTEXT_RERANDOMIZATION) {
            secp256k1::rerandomize_global_context(&crate::crypto_random::random_bytes::<32>());
        }
        SIGNATURES.set(count.wrapping_add(1));

        let msg = secp256k1::Message::from_digest(hash.into());
        let mut raw = secp256k1::ffi::recovery::RecoverableSignature::new();
        // SAFETY: `ctx` is the thread's context, valid for the duration of the closure, during
        // which nothing else can borrow it mutably; `raw` is a plain byte buffer that
        // `secp256k1_ecdsa_sign_recoverable` fills, and it is only read when the call reported
        // success; `msg` is 32 bytes and `sk` a valid secret key by construction; the nonce
        // function is libsecp256k1's RFC 6979 one, which takes no extra data.
        #[allow(unsafe_code)]
        let res = unsafe {
            secp256k1::with_raw_global_context(
                |ctx| {
                    secp256k1::ffi::recovery::secp256k1_ecdsa_sign_recoverable(
                        ctx.as_ptr(),
                        &mut raw,
                        msg.as_c_ptr(),
                        sk.as_c_ptr(),
                        secp256k1::ffi::secp256k1_nonce_function_rfc6979,
                        std::ptr::null(),
                    )
                },
                None,
            )
        };
        if res != 1 {
            return Err(CryptoError::CalculationError);
        }
        let sig = secp256k1::ecdsa::RecoverableSignature::from(raw);
        let (recid, sig) = sig.serialize_compact();
        Ok((sig, recid.to_u8()))
    }

    fn verify_hash(
        signature: &RawSignature,
        hash: &Hash,
        public_key: &PublicKey,
    ) -> Result<bool, CryptoError> {
        let pk = secp256k1::PublicKey::from_slice(&public_key.to_uncompressed_bytes())
            .map_err(|_| CryptoError::InvalidInputValue("public key"))?;

        let sig = secp256k1::ecdsa::Signature::from_compact(&signature.0)
            .map_err(|_| CryptoError::InvalidInputValue("signature"))?;

        Ok(
            secp256k1::ecdsa::verify(&sig, secp256k1::Message::from_digest(hash.into()), &pk)
                .is_ok(),
        )
    }

    fn recover_from_hash(signature: &RawSignature, hash: &Hash) -> Result<PublicKey, CryptoError> {
        let sig = secp256k1::ecdsa::RecoverableSignature::from_compact(
            &signature.0,
            secp256k1::ecdsa::RecoveryId::from_u8_masked(signature.1),
        )
        .map_err(|_| CryptoError::InvalidInputValue("signature"))?;

        let pk = sig
            .recover_ecdsa(secp256k1::Message::from_digest(hash.into()))
            .map_err(|_| CryptoError::SignatureVerification)?;

        PublicKey::try_from(pk.serialize_uncompressed().as_ref())
            .map_err(|_| CryptoError::CalculationError)
    }
}

/// Represents an ECDSA signature based on the secp256k1 curve with a recoverable public key.
/// When signing messages, Keccak256 is used as the hash function;
/// `sign_hash` operates on an arbitrary pre-computed hash.
///
/// This signature encodes the 2-bit recovery information into the
/// uppermost bits from MSB of the `S` value, which are never used by this ECDSA
/// instantiation over secp256k1.
///
/// The instance holds the byte array consisting of `R` and `S` values with the recovery bit
/// already embedded in `S`.
///
/// See [EIP-2098](https://eips.ethereum.org/EIPS/eip-2098) for details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ChainSignature<E>(
    #[cfg_attr(feature = "serde", serde(with = "serde_bytes"))] [u8; ECDSA_SIGNATURE_SIZE],
    PhantomData<E>,
);

impl<E: EcdsaEngine> ChainSignature<E> {
    fn new(raw: RawSignature) -> Self {
        let mut ret = Self(raw.0, PhantomData);

        // Embed the parity recovery bit into the S value
        let parity = raw.1 & 0x01;
        ret.0[Self::SIZE / 2] &= 0x7f;
        ret.0[Self::SIZE / 2] |= parity << 7;

        ret
    }

    /// Returns the raw signature, without the encoded public key recovery bit and
    /// the recovery parity bit as a separate value.
    pub fn raw_signature(&self) -> RawSignature {
        let mut raw_sig = self.0;
        let parity: u8 = (raw_sig[Self::SIZE / 2] & 0x80 != 0).into();
        raw_sig[Self::SIZE / 2] &= 0x7f;
        (raw_sig, parity)
    }

    /// Signs the given message using the chain private key.
    #[inline]
    pub fn sign_message(message: &[u8], chain_keypair: &ChainKeypair) -> Self {
        Self::sign_hash(&Hash::create(&[message]), chain_keypair)
    }

    /// Signs the given hash using the raw private key.
    #[inline]
    pub fn sign_hash(hash: &Hash, chain_keypair: &ChainKeypair) -> Self {
        Self::new(
            E::sign_hash(hash, chain_keypair)
                .expect("signing cannot fail: keypair always contains a valid secret key"),
        )
    }

    /// Verifies this signature against the given message and a public key object
    #[inline]
    pub fn verify_message(
        &self,
        message: &[u8],
        public_key: &PublicKey,
    ) -> crate::crypto::errors::Result<bool> {
        self.verify_hash(&Hash::create(&[message]), public_key)
    }

    /// Verifies this signature against the given hash and a public key object
    #[inline]
    pub fn verify_hash(
        &self,
        hash: &Hash,
        public_key: &PublicKey,
    ) -> crate::crypto::errors::Result<bool> {
        E::verify_hash(&self.raw_signature(), hash, public_key)
    }

    /// Recovers signer public key if this signature is a valid signature of the given `msg`.
    #[inline]
    pub fn recover_from_msg(&self, msg: &[u8]) -> crate::crypto::errors::Result<PublicKey> {
        self.recover_from_hash(&Hash::create(&[msg]))
    }

    /// Recovers signer public key if this signature is a valid signature of the given `hash`.
    pub fn recover_from_hash(&self, hash: &Hash) -> crate::crypto::errors::Result<PublicKey> {
        // We saved only the parity bit in the S value, so test both x-coordinate signs.
        let (sig, parity) = self.raw_signature();
        for alt in [0u8, 2u8] {
            if let Ok(pk) = E::recover_from_hash(&(sig, parity | alt), hash) {
                return Ok(pk);
            }
        }
        Err(CryptoError::CalculationError)
    }
}

impl<E> AsRef<[u8]> for ChainSignature<E> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<E> TryFrom<&[u8]> for ChainSignature<E> {
    type Error = GeneralError;

    fn try_from(value: &[u8]) -> std::result::Result<Self, Self::Error> {
        Ok(Self(
            value
                .try_into()
                .map_err(|_| ParseError("Signature".into()))?,
            PhantomData,
        ))
    }
}

impl<E> BytesRepresentable for ChainSignature<E> {
    const SIZE: usize = ECDSA_SIGNATURE_SIZE;
}

/// Default ECDSA signature type using the native secp256k1 signing engine.
#[cfg(not(feature = "rust-ecdsa"))]
pub type Signature = ChainSignature<NativeEcdsaSigningEngine>;

/// ECDSA signature type using the pure-Rust k256 signing engine.
///
/// Active when the `rust-ecdsa` feature is enabled.
#[cfg(feature = "rust-ecdsa")]
pub type Signature = ChainSignature<K256EcdsaSigningEngine>;

/// Represents an EdDSA signature using the Ed25519 Edwards curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OffchainSignature(
    #[cfg_attr(feature = "serde", serde(with = "serde_bytes"))] [u8; Self::SIZE],
);

impl OffchainSignature {
    /// Sign the given message using the [`OffchainKeypair`].
    pub fn sign_message(msg: &[u8], signing_keypair: &OffchainKeypair) -> Self {
        // The expanded secret key (`SHA-512(secret)`) and the verifying key were derived once,
        // when the keypair was created; neither depends on the message.
        let material = signing_keypair.signing_material();
        let expanded: &[u8; 64] = material
            .expanded
            .as_ref()
            .try_into()
            .expect("cannot fail: the expanded secret key is always 64 bytes");
        let expanded_sk = ed25519_dalek::hazmat::ExpandedSecretKey::from_bytes(expanded);

        // The verifying key comes from the SAME keypair, avoiding Double Public Key Signing Function Oracle Attack
        // on Ed25519 See https://github.com/MystenLabs/ed25519-unsafe-libs for details
        ed25519_dalek::hazmat::raw_sign::<Sha512>(&expanded_sk, msg, &material.verifying).into()
    }

    /// Signs every message of `msgs` using the [`OffchainKeypair`].
    ///
    /// Returns exactly the signatures [`sign_message`](Self::sign_message) gives for each message
    /// (Ed25519 is deterministic), in the same order. The only difference is how the commitments
    /// `R = r * B` are serialized: one shared field inversion for the whole batch
    /// (`EdwardsPoint::compress_batch_alloc`) instead of one inversion per signature.
    pub fn sign_messages<M: AsRef<[u8]>>(
        msgs: &[M],
        signing_keypair: &OffchainKeypair,
    ) -> Vec<Self> {
        use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};
        use sha2::Digest;

        if msgs.len() < 2 {
            return msgs
                .iter()
                .map(|msg| Self::sign_message(msg.as_ref(), signing_keypair))
                .collect();
        }

        let material = signing_keypair.signing_material();
        let expanded: &[u8; 64] = material
            .expanded
            .as_ref()
            .try_into()
            .expect("cannot fail: the expanded secret key is always 64 bytes");
        // Clamps and reduces the scalar exactly as a single signature does; zeroized on drop.
        let expanded_sk = ed25519_dalek::hazmat::ExpandedSecretKey::from_bytes(expanded);

        // What follows is a copy of the arithmetic of `ExpandedSecretKey::raw_sign_byupdate` of
        // ed25519-dalek 3.0.0 (`src/signing.rs`, reached through `hazmat::raw_sign`), with the
        // compression of `R` moved out of the loop. Compare it with that function again when the
        // dependency is updated; the test `offchain_signatures_must_equal_the_reference_implementation`
        // only catches a difference in the result.
        //
        // r = H(prefix || msg), R = r * B (constant-time fixed-base multiplication, as in `raw_sign`)
        let mut nonces = Vec::with_capacity(msgs.len());
        let mut commitments = Vec::with_capacity(msgs.len());
        for msg in msgs {
            let r = Scalar::from_hash(
                Sha512::new()
                    .chain_update(expanded_sk.hash_prefix)
                    .chain_update(msg.as_ref()),
            );
            commitments.push(EdwardsPoint::mul_base(&r));
            nonces.push(r);
        }

        // s = H(R || A || msg) * a + r
        let signatures = EdwardsPoint::compress_batch_alloc(&commitments)
            .into_iter()
            .zip(msgs)
            .zip(&nonces)
            .map(|((compressed_r, msg), r)| {
                let k = Scalar::from_hash(
                    Sha512::new()
                        .chain_update(compressed_r.as_bytes())
                        .chain_update(material.verifying.as_bytes())
                        .chain_update(msg.as_ref()),
                );
                let s = (k * expanded_sk.scalar) + r;

                let mut signature = [0u8; Self::SIZE];
                signature[..32].copy_from_slice(compressed_r.as_bytes());
                signature[32..].copy_from_slice(s.as_bytes());
                Self(signature)
            })
            .collect();

        // The nonces are as secret as the key: one of them and its signature reveal the scalar.
        nonces.iter_mut().for_each(zeroize::Zeroize::zeroize);
        commitments.iter_mut().for_each(zeroize::Zeroize::zeroize);

        signatures
    }

    /// Verify this signature of the given message and [OffchainPublicKey].
    ///
    /// Returns `false` if `public_key` is not a valid point on the Ed25519 curve.
    ///
    /// Note that taking the compact key costs nothing over taking an expanded one:
    /// `ed25519_dalek::VerifyingKey` stores both forms, so building it from a point compresses
    /// it, which is the same single field exponentiation as decompressing the compact bytes.
    pub fn verify_message(&self, msg: &[u8], public_key: &OffchainPublicKey) -> bool {
        let sgn = ed25519_dalek::Signature::from_slice(&self.0)
            .expect("cannot fail: OffchainSignature always contains a valid signature");

        ed25519_dalek::VerifyingKey::try_from(public_key.as_ref())
            .is_ok_and(|pk| pk.verify_strict(msg, &sgn).is_ok())
    }

    /// Performs optimized signature verification of multiple signed messages and public keys.
    ///
    /// Returns `false` if any of the public keys is not a valid point on the Ed25519 curve; such
    /// a key could not have produced a valid signature anyway, and callers that need to know
    /// *which* entry failed already fall back to verifying entries individually.
    pub fn verify_batch<
        M: AsRef<[u8]>,
        I: IntoIterator<Item = ((M, OffchainSignature), OffchainPublicKey)>,
    >(
        entries: I,
    ) -> bool {
        let entries = entries.into_iter();
        let capacity = batch_capacity_from_size_hint(entries.size_hint());

        // Build all batch inputs in one pass. `owned_msgs` keeps the message bytes alive
        // for the borrowed slices passed to dalek. Prefer the upper bound because
        // `filter_map` keeps it from the source iterator while its lower bound is zero.
        let mut owned_msgs: Vec<M> = Vec::with_capacity(capacity);
        let mut signatures: Vec<ed25519_dalek::Signature> = Vec::with_capacity(capacity);
        let mut pub_keys: Vec<ed25519_dalek::VerifyingKey> = Vec::with_capacity(capacity);

        // Building a `VerifyingKey` costs a point decompression, and batches are overwhelmingly
        // "many messages from one peer" - acknowledgements arrive grouped per sender - so do it
        // once per distinct key. A linear scan beats a hash map because the number of distinct
        // keys is typically one; the memo is capped so that a batch of many distinct keys cannot
        // turn that scan into quadratic work.
        const MEMO_CAPACITY: usize = 8;
        let mut seen = arrayvec::ArrayVec::<
            (OffchainPublicKey, ed25519_dalek::VerifyingKey),
            MEMO_CAPACITY,
        >::new();

        for ((msg, sig), pk) in entries {
            let verifying = match seen.iter().find(|(seen_key, _)| *seen_key == pk) {
                Some((_, verifying)) => *verifying,
                None => match ed25519_dalek::VerifyingKey::try_from(pk.as_ref()) {
                    Ok(verifying) => {
                        let _ = seen.try_push((pk, verifying));
                        verifying
                    }
                    Err(_) => return false,
                },
            };

            owned_msgs.push(msg);
            signatures.push(ed25519_dalek::Signature::from_bytes(&sig.0));
            pub_keys.push(verifying);
        }

        let msgs: Vec<&[u8]> = owned_msgs.iter().map(AsRef::as_ref).collect();

        ed25519_dalek::verify_batch(&msgs, &signatures, &pub_keys).is_ok()
    }
}

impl AsRef<[u8]> for OffchainSignature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for OffchainSignature {
    type Error = GeneralError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Ok(ed25519_dalek::Signature::from_slice(value)
            .map_err(|_| ParseError("OffchainSignature".into()))?
            .into())
    }
}

impl BytesRepresentable for OffchainSignature {
    /// Size of the EdDSA signature using Ed25519.
    const SIZE: usize = ed25519_dalek::Signature::BYTE_SIZE;
}

impl From<ed25519_dalek::Signature> for OffchainSignature {
    fn from(value: ed25519_dalek::Signature) -> Self {
        let mut ret = Self([0u8; Self::SIZE]);
        ret.0.copy_from_slice(value.to_bytes().as_ref());
        ret
    }
}

impl TryFrom<([u8; 32], [u8; 32])> for OffchainSignature {
    type Error = GeneralError;

    fn try_from(value: ([u8; 32], [u8; 32])) -> std::result::Result<Self, Self::Error> {
        Ok(ed25519_dalek::Signature::from_components(value.0, value.1).into())
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::Signer;
    use hex_literal::hex;

    use super::*;
    use crate::crypto::keypairs::Keypair;

    const PRIVATE_KEY: [u8; 32] =
        hex!("e17fe86ce6e99f4806715b0c9412f8dad89334bf07f72d5834207a9d8f19d7f8");

    #[test]
    fn native_chain_signatures_must_equal_the_reference_implementations() -> anyhow::Result<()> {
        // In a new thread, so that the count starts at zero, and across several
        // re-randomizations of the thread's context
        std::thread::spawn(|| -> anyhow::Result<()> {
            let kp = ChainKeypair::from_secret(&PRIVATE_KEY)?;
            let sk = secp256k1::SecretKey::from_secret_bytes(PRIVATE_KEY)?;

            // All signatures first: secp256k1's own function below re-randomizes the context
            // after every call, which would leave no two of ours under one blinding.
            let signatures = (0..(3 * SIGNATURES_PER_CONTEXT_RERANDOMIZATION + 2))
                .map(|i| {
                    let hash = Hash::create(&[&i.to_be_bytes()]);
                    NativeEcdsaSigningEngine::sign_hash(&hash, &kp)
                        .map(|signature| (hash, signature))
                })
                .collect::<Result<Vec<_>, _>>()?;

            for (i, (hash, signature)) in signatures.into_iter().enumerate() {
                let (recid, reference) =
                    secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
                        secp256k1::Message::from_digest(hash.into()),
                        &sk,
                    )
                    .serialize_compact();
                assert_eq!((reference, recid.to_u8()), signature, "secp256k1 at {i}");
                assert_eq!(
                    K256EcdsaSigningEngine::sign_hash(&hash, &kp)?,
                    signature,
                    "k256 at {i}"
                );

                assert!(NativeEcdsaSigningEngine::verify_hash(
                    &signature,
                    &hash,
                    kp.public()
                )?);
                assert_eq!(
                    kp.public(),
                    &NativeEcdsaSigningEngine::recover_from_hash(&signature, &hash)?
                );
            }
            Ok(())
        })
        .join()
        .expect("signing thread must not panic")
    }

    #[test]
    fn offchain_signatures_must_equal_the_reference_implementation() -> anyhow::Result<()> {
        for _ in 0..3 {
            let kp = OffchainKeypair::random();
            let reference = ed25519_dalek::SigningKey::from_bytes(kp.secret().as_ref().try_into()?);
            assert_eq!(reference.verifying_key().as_bytes(), kp.public().as_ref());

            for count in [0usize, 1, 2, 33] {
                // Messages of different lengths, including the empty one
                let msgs = (0..count)
                    .map(|i| crate::crypto_random::random_bytes::<128>()[..(i * 7) % 129].to_vec())
                    .collect::<Vec<_>>();

                let batch = OffchainSignature::sign_messages(&msgs, &kp);
                assert_eq!(count, batch.len());

                for (msg, signature) in msgs.iter().zip(batch) {
                    let expected = reference.sign(msg).to_bytes();
                    assert_eq!(expected.as_slice(), signature.as_ref());
                    assert_eq!(
                        expected.as_slice(),
                        OffchainSignature::sign_message(msg, &kp).as_ref()
                    );
                    assert!(signature.verify_message(msg, kp.public()));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn chain_signature_serialize() -> anyhow::Result<()> {
        let msg = b"test000000";
        let kp = ChainKeypair::from_secret(&PRIVATE_KEY)?;
        let sgn = Signature::sign_message(msg, &kp);

        let deserialized = Signature::try_from(sgn.as_ref())?;
        assert_eq!(sgn, deserialized, "signatures don't match");

        Ok(())
    }

    #[test]
    fn chain_signature_engines_must_be_compatible() -> anyhow::Result<()> {
        let msg = b"test12345";
        let ck = ChainKeypair::random();
        let sgn_1 = ChainSignature::<NativeEcdsaSigningEngine>::sign_message(msg, &ck);
        let sgn_2 = ChainSignature::<K256EcdsaSigningEngine>::sign_message(msg, &ck);

        let sgn_1_k256 = ChainSignature::<K256EcdsaSigningEngine>::try_from(sgn_1.as_ref())?;
        let sgn_2_native = ChainSignature::<NativeEcdsaSigningEngine>::try_from(sgn_2.as_ref())?;

        assert!(sgn_1_k256.verify_message(msg, ck.public())?);
        assert!(sgn_2_native.verify_message(msg, ck.public())?);

        Ok(())
    }

    #[test]
    fn chain_signature_sign_and_recover() -> anyhow::Result<()> {
        let msg = hex!("eff80b9f035b1d369c6a60f362ac7c8b8c3b61b76d151d1be535145ccaa3e83e");
        let hash = Hash::create(&[&msg]);

        let kp = ChainKeypair::from_secret(&PRIVATE_KEY)?;

        let signature1 = Signature::sign_message(&msg, &kp);
        let signature2 = Signature::sign_hash(&hash, &kp);

        let pub_key1 = PublicKey::from_privkey(&PRIVATE_KEY)?;
        let pub_key2 = signature1.recover_from_msg(&msg)?;
        let pub_key3 = signature2.recover_from_hash(&hash)?;

        assert_eq!(pub_key1, *kp.public());
        assert_eq!(pub_key1, pub_key2, "recovered public key does not match");
        assert_eq!(pub_key1, pub_key3, "recovered public key does not match");

        assert!(
            signature1.verify_message(&msg, &pub_key1)?,
            "signature 1 verification failed with pub key 1"
        );
        assert!(
            signature1.verify_message(&msg, &pub_key2)?,
            "signature 1 verification failed with pub key 2"
        );
        assert!(
            signature1.verify_message(&msg, &pub_key3)?,
            "signature 1 verification failed with pub key 3"
        );

        assert!(
            signature2.verify_hash(&hash, &pub_key1)?,
            "signature 2 verification failed with pub key 1"
        );
        assert!(
            signature2.verify_hash(&hash, &pub_key2)?,
            "signature 2 verification failed with pub key 2"
        );
        assert!(
            signature2.verify_hash(&hash, &pub_key3)?,
            "signature 2 verification failed with pub key 3"
        );

        Ok(())
    }

    #[test]
    fn offchain_signature_signing() -> anyhow::Result<()> {
        let msg = b"test12345";
        let keypair = OffchainKeypair::from_secret(&PRIVATE_KEY)?;

        let key = ed25519_dalek::SecretKey::try_from(PRIVATE_KEY)?;
        let kp = ed25519_dalek::SigningKey::from_bytes(&key);
        let pk = ed25519_dalek::VerifyingKey::from(&kp);

        let sgn = kp.sign(msg);
        assert!(pk.verify_strict(msg, &sgn).is_ok(), "blomp");

        let sgn_1 = OffchainSignature::sign_message(msg, &keypair);
        let sgn_2 = OffchainSignature::try_from(sgn_1.as_ref())?;

        assert!(
            sgn_1.verify_message(msg, keypair.public()),
            "cannot verify message via sig 1"
        );
        assert!(
            sgn_2.verify_message(msg, keypair.public()),
            "cannot verify message via sig 2"
        );
        assert_eq!(sgn_1, sgn_2, "signatures must be equal");

        let keypair = OffchainKeypair::from_secret(&PRIVATE_KEY)?;
        let sig = OffchainSignature::sign_message("my test msg".as_bytes(), &keypair);
        assert!(sig.verify_message("my test msg".as_bytes(), keypair.public()));

        Ok(())
    }

    #[test]
    fn offchain_signature_batch_verify() -> anyhow::Result<()> {
        let msgs = (0..100)
            .map(|i| format!("test_msg_{i}").as_bytes().to_vec())
            .collect::<Vec<_>>();

        let kps = (0..100)
            .map(|_| OffchainKeypair::random())
            .collect::<Vec<_>>();

        let tuples = (0..100)
            .map(|i| {
                let kp = &kps[i];
                let sig = OffchainSignature::sign_message(&msgs[i], kp);
                ((msgs[i].clone(), sig), *kp.public())
            })
            .collect::<Vec<_>>();

        assert!(OffchainSignature::verify_batch(tuples));
        Ok(())
    }

    #[test]
    fn verify_batch_capacity_uses_filter_map_upper_bound() {
        let entries = [Some(1), None, Some(2)]
            .into_iter()
            .filter_map(|entry| entry);

        assert_eq!(3, batch_capacity_from_size_hint(entries.size_hint()));
        assert_eq!(4, batch_capacity_from_size_hint((4, None)));
    }
}
