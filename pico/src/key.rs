//! Key loading / address derivation (from a raw secret key).

use alloc::vec::Vec;

use bitcoin::{
    hashes::Hash,
    secp256k1::{Secp256k1, SecretKey},
    Address, CompressedPublicKey, Network, PrivateKey, PublicKey, PubkeyHash, ScriptBuf, WPubkeyHash,
};

use crate::error::{Error, Result};

pub struct LoadedKey {
    pub private: PrivateKey,
    pub public: PublicKey,
    pub network: Network,
    pub compressed: bool,
}

impl LoadedKey {
    pub fn from_secret(secret: [u8; 32], network: Network) -> Result<Self> {
        let secret = SecretKey::from_slice(&secret).map_err(|_| Error::msg("bad secret"))?;
        let private = PrivateKey::new(secret, network);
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

    pub fn pubkey_bytes(&self) -> Vec<u8> {
        if self.compressed {
            self.public.inner.serialize().to_vec()
        } else {
            self.public.inner.serialize_uncompressed().to_vec()
        }
    }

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
