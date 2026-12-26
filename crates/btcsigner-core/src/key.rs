//! Key loading and address/script derivation (`no_std + alloc`).
//!
//! `LoadedKey` intentionally does NOT derive `Debug` to prevent accidental secret leakage.

use alloc::format;
use alloc::vec::Vec;

use bitcoin::{
    hashes::Hash,
    key::{Keypair, TweakedPublicKey},
    secp256k1::{Parity, Secp256k1, SecretKey},
    taproot::TapTweakHash,
    Address, CompressedPublicKey, Network, NetworkKind, PrivateKey, PubkeyHash, PublicKey,
    ScriptBuf, WPubkeyHash,
};

use crate::error::{Error, Result};

/// A private key together with its derived public key and target network.
pub struct LoadedKey {
    pub private: PrivateKey,
    pub public: PublicKey,
    pub network: Network,
    pub compressed: bool,
}

impl LoadedKey {
    /// Load a key from raw 32-byte secret (compressed, on `network`).
    pub fn from_secret(secret: [u8; 32], network: Network) -> Result<Self> {
        let secret = SecretKey::from_slice(&secret).map_err(|_| Error::msg("bad secret key"))?;
        let private = PrivateKey::new(secret, network);
        Self::from_private(private, network)
    }

    /// Load a key from WIF, inferring `Bitcoin` (mainnet) or `Testnet` from the WIF prefix.
    pub fn from_wif(wif: &str) -> Result<Self> {
        let private = PrivateKey::from_wif(wif.trim()).map_err(|_| Error::msg("invalid WIF"))?;
        let network = network_from_kind(private.network);
        Self::from_private(private, network)
    }

    /// Load a key from WIF and strictly verify its mainnet/testnet kind matches `network`.
    pub fn from_wif_network(wif: &str, network: Network) -> Result<Self> {
        let private = PrivateKey::from_wif(wif.trim()).map_err(|_| Error::msg("invalid WIF"))?;
        let expected_kind = NetworkKind::from(network);
        if private.network != expected_kind {
            return Err(Error::owned(format!(
                "WIF key is a {} key, but selected network is {}",
                kind_name(private.network),
                network_name(network)
            )));
        }
        Self::from_private(private, network)
    }

    fn from_private(private: PrivateKey, network: Network) -> Result<Self> {
        let secp = Secp256k1::signing_only();
        let public = private.public_key(&secp);
        let compressed = private.compressed;
        Ok(Self {
            private,
            public,
            network,
            compressed,
        })
    }

    pub fn secret(&self) -> SecretKey {
        self.private.inner
    }

    /// Serialized public key bytes matching the WIF compression (33 or 65 bytes).
    pub fn pubkey_bytes(&self) -> Vec<u8> {
        if self.compressed {
            self.public.inner.serialize().to_vec()
        } else {
            self.public.inner.serialize_uncompressed().to_vec()
        }
    }

    /// Always the 33-byte compressed form (needed for P2WPKH / SegWit v0).
    pub fn compressed_pubkey_bytes(&self) -> Vec<u8> {
        self.public.inner.serialize().to_vec()
    }

    /// Always the 65-byte uncompressed form.
    pub fn uncompressed_pubkey_bytes(&self) -> Vec<u8> {
        self.public.inner.serialize_uncompressed().to_vec()
    }

    /// Hex-encoded public key matching the WIF compression (66 or 130 chars).
    pub fn pubkey_hex(&self) -> alloc::string::String {
        crate::hex_util::encode_hex(&self.pubkey_bytes())
    }

    /// Hex-encoded 33-byte compressed public key (66 chars).
    pub fn compressed_pubkey_hex(&self) -> alloc::string::String {
        crate::hex_util::encode_hex(&self.compressed_pubkey_bytes())
    }

    /// Returns `true` if `pubkey_bytes` (33B compressed or 65B uncompressed) matches this key.
    pub fn matches_pubkey_bytes(&self, pubkey_bytes: &[u8]) -> bool {
        match pubkey_bytes.len() {
            33 => pubkey_bytes == self.public.inner.serialize(),
            65 => pubkey_bytes == self.public.inner.serialize_uncompressed(),
            _ => false,
        }
    }

    pub fn p2wpkh_script(&self) -> ScriptBuf {
        let wpkh = WPubkeyHash::hash(&self.compressed_pubkey_bytes());
        ScriptBuf::new_p2wpkh(&wpkh)
    }

    pub fn p2pkh_script(&self) -> ScriptBuf {
        let pkh = PubkeyHash::hash(&self.pubkey_bytes());
        ScriptBuf::new_p2pkh(&pkh)
    }

    /// Derive the key-path-only (merkle root = `None`, BIP341/BIP86) tweaked Taproot `Keypair`
    /// using `Secp256k1::signing_only()` so we never link libsecp256k1's ~1 MB verification table
    /// into Pico flash or Web WASM.
    pub fn p2tr_tweaked_keypair(&self) -> Keypair {
        p2tr_tweaked_keypair_from_secret(&self.secret())
    }

    /// Key-path-only (merkle root = `None`, BIP341/BIP86) tweaked Taproot output public key.
    pub fn p2tr_tweaked_pubkey(&self) -> TweakedPublicKey {
        let (xonly, _parity) = self.p2tr_tweaked_keypair().x_only_public_key();
        TweakedPublicKey::dangerous_assume_tweaked(xonly)
    }

    /// Key-path-only (merkle root = `None`) P2TR `scriptPubKey` (`OP_1 <32B tweaked x-only pubkey>`).
    pub fn p2tr_script(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr_tweaked(self.p2tr_tweaked_pubkey())
    }

    /// `None` when the key is uncompressed (P2WPKH requires a compressed key).
    pub fn p2wpkh_address(&self) -> Option<Address> {
        if self.compressed {
            Some(Address::p2wpkh(
                &CompressedPublicKey(self.public.inner),
                self.network,
            ))
        } else {
            None
        }
    }

    /// Key-path-only (merkle root = `None`) P2TR Bech32m address (`bc1p...` / `tb1p...`).
    /// `None` when the key is uncompressed.
    pub fn p2tr_address(&self) -> Option<Address> {
        if self.compressed {
            Some(Address::p2tr_tweaked(
                self.p2tr_tweaked_pubkey(),
                self.network,
            ))
        } else {
            None
        }
    }

    pub fn p2pkh_address(&self) -> Address {
        Address::p2pkh(&self.public, self.network)
    }
}

fn network_from_kind(kind: NetworkKind) -> Network {
    match kind {
        NetworkKind::Main => Network::Bitcoin,
        NetworkKind::Test => Network::Testnet,
    }
}

fn kind_name(kind: NetworkKind) -> &'static str {
    match kind {
        NetworkKind::Main => "mainnet",
        NetworkKind::Test => "testnet",
    }
}

fn network_name(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "mainnet",
        Network::Testnet => "testnet",
        Network::Testnet4 => "testnet4",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

/// Compute the BIP341/BIP86 key-path-only (`merkle_root = None`) tweaked Taproot keypair
/// using only `Secp256k1::signing_only()`:
/// 1. Derive internal x-only pubkey `P` and its Y-parity.
/// 2. If `P` has odd Y, negate the secret scalar so `d*G` has even Y.
/// 3. Compute `t = tagged_hash("TapTweak", P)` and add `t` to `d` modulo `n`.
pub(crate) fn p2tr_tweaked_keypair_from_secret(secret: &SecretKey) -> Keypair {
    let secp = Secp256k1::signing_only();
    let kp = Keypair::from_secret_key(&secp, secret);
    let (internal_xonly, parity) = kp.x_only_public_key();
    let sk = match parity {
        Parity::Even => kp.secret_key(),
        Parity::Odd => kp.secret_key().negate(),
    };
    let tweak = TapTweakHash::from_key_and_tweak(internal_xonly, None).to_scalar();
    let tweaked_sk = sk
        .add_tweak(&tweak)
        .expect("TapTweak scalar addition cannot fail for valid secret");
    Keypair::from_secret_key(&secp, &tweaked_sk)
}
