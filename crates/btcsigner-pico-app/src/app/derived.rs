//! One unlocked slot. Only the three selected leaves survive the unlock operation.
use super::*;

pub(super) struct DerivedKey {
    pub(super) secrets: [[u8; 32]; 3],
    pub(super) addresses: [String<64>; 3],
    pub(super) public: [String<66>; 3],
    pub(super) tweaked: String<64>,
}

impl DerivedKey {
    pub(super) fn derive(seed: &[u8; 64], network: Network, path: Coordinates) -> Result<Self> {
        let mut result = Self {
            secrets: [[0; 32]; 3],
            addresses: Default::default(),
            public: Default::default(),
            tweaked: String::new(),
        };
        path.derive(seed, network, &mut result.secrets)?;
        for (i, purpose) in Purpose::ALL.into_iter().enumerate() {
            let mut k = LoadedKey::from_secret(result.secrets[i], network)?;
            let address = match purpose {
                Purpose::Segwit => k.p2wpkh_address().unwrap(),
                Purpose::Taproot => {
                    let output = k.p2tr_tweaked_pubkey();
                    let _ = write!(result.tweaked, "{}", output);
                    bitcoin::Address::p2tr_tweaked(output, network)
                }
                Purpose::LegacyPkh => k.p2pkh_address(),
            };
            k.private.inner.non_secure_erase();
            let _ = write!(result.addresses[i], "{}", address);
            if purpose == Purpose::Taproot {
                let _ = write!(result.public[i], "{}", k.public.inner.x_only_public_key().0);
            } else {
                let _ = write!(result.public[i], "{}", k.public);
            }
        }
        Ok(result)
    }
}

impl Drop for DerivedKey {
    fn drop(&mut self) {
        zeroize_bytes(self.secrets.as_flattened_mut());
    }
}

// Review, self-output recognition and signing must use exactly the same keys.
pub(super) struct SigningKeys(Vec<LoadedKey, { MAX_KEYS * 3 }>);

impl SigningKeys {
    pub(super) fn load(keys: &[KeyEntry], network: Network) -> Result<Self> {
        let mut loaded = Self(Vec::new());
        for key in keys {
            let Some(d) = &key.derived else { continue };
            for (purpose, &secret) in Purpose::ALL.into_iter().zip(&d.secrets) {
                let k = LoadedKey::from_secret(secret, network)?.with_purpose(purpose);
                loaded
                    .0
                    .push(k)
                    .map_err(|_| Error::msg("too many signing keys"))?;
            }
        }
        Ok(loaded)
    }
}

impl core::ops::Deref for SigningKeys {
    type Target = [LoadedKey];
    fn deref(&self) -> &[LoadedKey] {
        &self.0
    }
}

impl Drop for SigningKeys {
    fn drop(&mut self) {
        for key in &mut self.0 {
            key.private.inner.non_secure_erase();
        }
    }
}
