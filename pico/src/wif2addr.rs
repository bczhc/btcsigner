//! WIF / secret -> P2WPKH address, thin wrappers over the `bitcoin` crate
//! (no hand-rolled base58 / bech32).

use core::fmt::Write as _;

use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Address, CompressedPublicKey, Network, NetworkKind, PrivateKey};
use heapless::String;

/// Decode a WIF and derive the P2WPKH (bech32) address for its key.
pub fn wif_to_p2wpkh(wif: &[u8]) -> Result<String<64>, &'static str> {
    let wif_str = core::str::from_utf8(wif).map_err(|_| "WIF not UTF-8")?;
    let private = PrivateKey::from_wif(wif_str).map_err(|_| "invalid WIF")?;
    if !private.compressed {
        return Err("uncompressed WIF (no P2WPKH)");
    }
    let secp = Secp256k1::signing_only();
    let public = private.public_key(&secp);
    let network = match private.network {
        NetworkKind::Main => Network::Bitcoin,
        NetworkKind::Test => Network::Testnet,
    };
    let addr = Address::p2wpkh(&CompressedPublicKey(public.inner), network);
    let mut s = String::<64>::new();
    write!(s, "{}", addr).unwrap();
    Ok(s)
}

/// Derive the P2WPKH (bech32) address directly from a 32-byte secret key.
pub fn secret_to_p2wpkh(secret: &[u8; 32], network: Network) -> Result<String<64>, &'static str> {
    let sk = bitcoin::secp256k1::SecretKey::from_slice(secret).map_err(|_| "bad secret")?;
    let private = PrivateKey::new(sk, network);
    let secp = Secp256k1::signing_only();
    let public = private.public_key(&secp);
    let addr = Address::p2wpkh(&CompressedPublicKey(public.inner), network);
    let mut s = String::<64>::new();
    write!(s, "{}", addr).unwrap();
    Ok(s)
}
