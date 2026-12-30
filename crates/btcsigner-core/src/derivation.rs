//! Restricted BIP32 coordinates. No caller-supplied path strings or discovery.
use crate::error::{Error, Result};
use bitcoin::{
    Network,
    bip32::{ChildNumber, Xpriv},
    secp256k1::Secp256k1,
};
use core::fmt;

pub const MAX_CHILD: u32 = 0x7fff_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Segwit,
    Taproot,
    LegacyPkh,
}

impl Purpose {
    pub const ALL: [Self; 3] = [Self::Segwit, Self::Taproot, Self::LegacyPkh];
    pub fn number(self) -> u32 {
        match self {
            Self::Segwit => 84,
            Self::Taproot => 86,
            Self::LegacyPkh => 44,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Segwit => "P2WPKH",
            Self::Taproot => "P2TR",
            Self::LegacyPkh => "P2PKH",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Coordinates {
    account: u32,
    change: bool,
    index: u32,
}
impl Coordinates {
    pub fn new(account: u32, change: bool, index: u32) -> Option<Self> {
        (account <= MAX_CHILD && index <= MAX_CHILD).then_some(Self {
            account,
            change,
            index,
        })
    }
    pub fn account(self) -> u32 {
        self.account
    }
    pub fn change(self) -> bool {
        self.change
    }
    pub fn index(self) -> u32 {
        self.index
    }

    fn children(self, network: Network, purpose: Purpose) -> [ChildNumber; 5] {
        use ChildNumber::{Hardened, Normal};
        [
            Hardened {
                index: purpose.number(),
            },
            Hardened {
                index: u32::from(network != Network::Bitcoin),
            },
            Hardened {
                index: self.account,
            },
            Normal {
                index: self.change as u32,
            },
            Normal { index: self.index },
        ]
    }
    pub fn path(self, network: Network, purpose: Purpose) -> impl fmt::Display {
        struct Path([ChildNumber; 5]);
        impl fmt::Display for Path {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("m")?;
                for n in self.0 {
                    write!(f, "/{n}")?;
                }
                Ok(())
            }
        }
        Path(self.children(network, purpose))
    }
}

struct Node(Xpriv);
impl Drop for Node {
    fn drop(&mut self) {
        self.0.private_key.non_secure_erase();
        unsafe { core::ptr::write_volatile(&mut self.0.chain_code, [0u8; 32].into()) };
    }
}

impl Coordinates {
    /// Write into caller-owned buffers so the caller can erase even a partial result.
    pub fn derive(self, seed: &[u8; 64], network: Network, out: &mut [[u8; 32]; 3]) -> Result<()> {
        let secp = Secp256k1::signing_only();
        let master =
            Node(Xpriv::new_master(network, seed).map_err(|_| Error::msg("invalid BIP32 root"))?);
        for (purpose, secret) in Purpose::ALL.into_iter().zip(out) {
            let path = self.children(network, purpose);
            let leaf = Node(
                master
                    .0
                    .derive_priv(&secp, &path)
                    .map_err(|_| Error::msg("invalid BIP32 child"))?,
            );
            secret.copy_from_slice(leaf.0.private_key.as_ref());
        }
        Ok(())
    }
}
