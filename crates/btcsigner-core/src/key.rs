//! Key loading and address/script derivation (`no_std + alloc`).
//!
//! `LoadedKey` intentionally does NOT derive `Debug` to prevent accidental secret leakage.

use alloc::format;
use alloc::vec::Vec;

use bitcoin::{
    hashes::Hash,
    secp256k1::{Secp256k1, SecretKey},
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
                kind_name(expected_kind)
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

    /// Always the 33-byte compressed form (needed for P2WPKH).
    pub fn compressed_pubkey_bytes(&self) -> Vec<u8> {
        self.public.inner.serialize().to_vec()
    }

    pub fn p2wpkh_script(&self) -> ScriptBuf {
        let wpkh = WPubkeyHash::hash(&self.compressed_pubkey_bytes());
        ScriptBuf::new_p2wpkh(&wpkh)
    }

    pub fn p2pkh_script(&self) -> ScriptBuf {
        let pkh = PubkeyHash::hash(&self.pubkey_bytes());
        ScriptBuf::new_p2pkh(&pkh)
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
