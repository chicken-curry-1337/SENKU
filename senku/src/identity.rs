use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Device identity: an ed25519 signing key plus a persistent Noise_XX static
/// key. device_id = SHA-256(pubkey) (spec 8.1); the Noise static is bound to
/// the identity by signing the handshake hash in HELLO.
pub(crate) struct Identity {
    signing: SigningKey,
    noise_static: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct PairingPayload {
    pub v: u32,
    pub name: String,
    /// ed25519 pubkey, hex (32 bytes)
    pub pubkey: String,
    /// one-time pairing token, hex
    pub token: String,
}

impl Identity {
    pub(crate) fn generate() -> Result<Identity> {
        let mut seed = [0u8; 32];
        fill_random(&mut seed)?;
        let mut noise = [0u8; 32];
        fill_random(&mut noise)?;
        Ok(Identity { signing: SigningKey::from_bytes(&seed), noise_static: noise })
    }

    pub(crate) fn restore(seed: [u8; 32], noise_static: [u8; 32]) -> Identity {
        Identity { signing: SigningKey::from_bytes(&seed), noise_static }
    }

    pub(crate) fn seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub(crate) fn noise_static(&self) -> [u8; 32] {
        self.noise_static
    }

    pub(crate) fn pubkey(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub(crate) fn device_id(&self) -> [u8; 32] {
        device_id_of(&self.pubkey())
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing.sign(msg).to_bytes().to_vec()
    }
}

pub(crate) fn device_id_of(pubkey: &[u8]) -> [u8; 32] {
    let h = Sha256::digest(pubkey);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h);
    out
}

pub(crate) fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Crypto(format!("entropy source: {e}")))
}

pub(crate) fn random_hex(n: usize) -> Result<String> {
    let mut buf = vec![0u8; n];
    fill_random(&mut buf)?;
    Ok(hex::encode(buf))
}

pub(crate) fn verify_sig(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let key: [u8; 32] = pubkey
        .try_into()
        .map_err(|_| Error::InvalidOp("pubkey must be 32 bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&key)
        .map_err(|e| Error::Crypto(format!("bad pubkey: {e}")))?;
    let signature = Signature::from_slice(sig)
        .map_err(|e| Error::Crypto(format!("bad signature: {e}")))?;
    vk.verify_strict(msg, &signature)
        .map_err(|e| Error::Crypto(format!("signature check failed: {e}")))
}

pub(crate) fn build_pairing_payload(name: &str, pubkey: &[u8]) -> Result<String> {
    let payload = PairingPayload {
        v: 1,
        name: name.to_string(),
        pubkey: hex::encode(pubkey),
        token: random_hex(32)?,
    };
    Ok(serde_json::to_string(&payload)?)
}

pub(crate) fn parse_pairing(s: &str) -> Result<PairingPayload> {
    let p: PairingPayload = serde_json::from_str(s)?;
    if p.v != 1 {
        return Err(Error::InvalidOp(format!("unsupported pairing payload v{}", p.v)));
    }
    let pubkey = hex::decode(&p.pubkey)
        .map_err(|_| Error::InvalidOp("bad pubkey hex in pairing payload".into()))?;
    if pubkey.len() != 32 {
        return Err(Error::InvalidOp("pubkey must be 32 bytes".into()));
    }
    if p.token.is_empty() {
        return Err(Error::InvalidOp("pairing token missing".into()));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_is_key_derived() {
        let id = Identity::generate().unwrap();
        assert_eq!(id.device_id(), device_id_of(&id.pubkey()));
        let restored = Identity::restore(id.seed(), id.noise_static());
        assert_eq!(restored.device_id(), id.device_id());
        assert_eq!(restored.pubkey(), id.pubkey());
    }

    #[test]
    fn sign_and_verify() {
        let id = Identity::generate().unwrap();
        let other = Identity::generate().unwrap();
        let msg = b"transcript";
        let sig = id.sign(msg);
        assert!(verify_sig(&id.pubkey(), msg, &sig).is_ok());
        assert!(verify_sig(&other.pubkey(), msg, &sig).is_err());
        let mut tampered = sig.clone();
        tampered[0] ^= 1;
        assert!(verify_sig(&id.pubkey(), msg, &tampered).is_err());
    }

    #[test]
    fn pairing_payload_roundtrip() {
        let id = Identity::generate().unwrap();
        let s = build_pairing_payload("laptop", &id.pubkey()).unwrap();
        let p = parse_pairing(&s).unwrap();
        assert_eq!(p.name, "laptop");
        assert_eq!(p.pubkey, hex::encode(id.pubkey()));
        assert!(!p.token.is_empty());
        assert!(parse_pairing("{not json").is_err());
        assert!(parse_pairing(r#"{"v":2,"name":"x","pubkey":"","token":"t"}"#).is_err());
    }
}
