//! Key loading and address/script derivation from a WIF private key.

use bitcoin::{
    hashes::Hash,
    secp256k1::{Secp256k1, SecretKey},
    Address, CompressedPublicKey, Network, NetworkKind, PrivateKey, PublicKey, PubkeyHash, ScriptBuf,
    WPubkeyHash,
};

use crate::{anyhow, Result};

/// A private key loaded from WIF, together with the data we derive from it.
pub struct LoadedKey {
    pub private: PrivateKey,
    pub public: PublicKey,
    pub network: Network,
    pub compressed: bool,
}

impl LoadedKey {
    pub fn from_wif(wif: &str) -> Result<Self> {
        let private = PrivateKey::from_wif(wif)?;
        let network = network_from_kind(private.network);
        Self::from_private(private, network)
    }

    /// Like [`from_wif`], but with an explicit network. A WIF only records
    /// mainnet vs. testnet, so it cannot distinguish testnet3/testnet4/signet;
    /// use this to disambiguate when it matters.
    pub fn from_wif_network(wif: &str, network: Network) -> Result<Self> {
        let private = PrivateKey::from_wif(wif)?;
        let expected_kind = NetworkKind::from(network);
        if private.network != expected_kind {
            return Err(anyhow!(
                "WIF key is a {} key, but --network selects a {} network",
                kind_name(private.network),
                kind_name(expected_kind)
            ));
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
