//! Composite ML-DSA-44 / Ed25519 signature scheme (ssh-mldsa44-ed25519)
//!
//! Implements draft-ietf-sshm-composite-sigs-01 (adapted for Ed25519):
//! - M' = "CompositeAlgorithmSignatures2025" || Label || u8(len(ctx)) || ctx || SHA512(M)
//!   with ctx = "" in the SSH protocol (context material = Label used as ML-DSA ctx),
//! - mldsa_sig = ML-DSA-44.Sign(sk, M', ctx = Label)
//! - sig = mldsa_sig(2420) || ed25519_sig(64)  (no mpints)

use crate::error::SshError;
use bytes::{Buf, BufMut, BytesMut};
use ml_dsa::{Keypair, MlDsa44, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};

/// SSH wire algorithm name
pub const SSH_ALGORITHM: &str = "ssh-mldsa44-ed25519";
/// Algorithm label used both as M' label and as ML-DSA context
pub const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// ML-DSA-44 public key size (FIPS 204)
pub const MLDSA44_PUBLICKEY_LEN: usize = 1312;
/// ML-DSA-44 signature size
pub const MLDSA44_SIG_LEN: usize = 2420;
/// Ed25519 public key size
pub const ED25519_PUB_LEN: usize = 32;
/// Total public blob content size
pub const PK_LEN: usize = MLDSA44_PUBLICKEY_LEN + ED25519_PUB_LEN; // 1344
/// Ed25519 signature size
pub const ED25519_SIG_LEN: usize = 64;
/// Total signature blob size
pub const SIG_LEN: usize = MLDSA44_SIG_LEN + ED25519_SIG_LEN; // 2484

/// Composite private key material: 32-byte ML-DSA seed + 32-byte Ed25519 seed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Composite44Key {
    pub seed: [u8; 32],
    pub ed25519_seed: [u8; 32],
}

impl Composite44Key {
    pub fn new(seed: [u8; 32], ed25519_seed: [u8; 32]) -> Self {
        Self { seed, ed25519_seed }
    }

    /// ML-DSA-44 public key derived from the seed
    pub fn mldsa_public_key(&self) -> [u8; MLDSA44_PUBLICKEY_LEN] {
        let sk = SigningKey::<MlDsa44>::from_seed(&hybrid_array::Array::from(self.seed));
        let vk = sk.verifying_key();
        let enc = vk.encode();
        let mut out = [0u8; MLDSA44_PUBLICKEY_LEN];
        out.copy_from_slice(enc.as_slice());
        out
    }

    /// Ed25519 public key derived from the seed
    pub fn ed25519_public_key(&self) -> [u8; ED25519_PUB_LEN] {
        let sk = ed25519_dalek::SigningKey::from_bytes(&self.ed25519_seed);
        sk.verifying_key().to_bytes()
    }

    /// SSH public-key blob: string(algo) || string(mldsa_pk || ed25519_pk)
    pub fn ssh_public_key_blob(&self) -> Vec<u8> {
        let mldsa_pk = self.mldsa_public_key();
        let ed_pk = self.ed25519_public_key();
        let mut inner = Vec::with_capacity(PK_LEN);
        inner.extend_from_slice(&mldsa_pk);
        inner.extend_from_slice(&ed_pk);
        let mut blob = BytesMut::new();
        blob.put_u32(SSH_ALGORITHM.len() as u32);
        blob.put_slice(SSH_ALGORITHM.as_bytes());
        blob.put_u32(inner.len() as u32);
        blob.put_slice(&inner);
        blob.to_vec()
    }
}

/// Serialize a composite private key body (seed || ed25519_seed)
pub fn serialize_private_body(key: &Composite44Key) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&key.seed);
    out.extend_from_slice(&key.ed25519_seed);
    out
}

/// M' construction per draft section 4.2.2
pub fn m_prime(msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + 64);
    v.extend_from_slice(PREFIX);
    v.extend_from_slice(LABEL);
    v.push(0);
    let hash = Sha512::digest(msg);
    v.extend_from_slice(&hash);
    v
}

/// Encode a composite signature blob (mldsa_sig(2420) || ed25519_sig(64))
pub fn sign(key: &Composite44Key, msg: &[u8]) -> Result<Vec<u8>, SshError> {
    let m = m_prime(msg);

    // ML-DSA-44 half (context = Label)
    let sk = SigningKey::<MlDsa44>::from_seed(&hybrid_array::Array::from(key.seed));
    let sig = sk
        .expanded_key()
        .sign_deterministic(&m, LABEL)
        .map_err(|e| SshError::CryptoError(format!("ML-DSA-44 signing failed: {}", e)))?;
    let enc = sig.encode();

    // Ed25519 half (SHA-512 over M' per draft)
    let sk = ed25519_dalek::SigningKey::from_bytes(&key.ed25519_seed);
    use ed25519_dalek::Signer;
    let ed_sig = sk.sign(&m);

    let mut blob = Vec::with_capacity(SIG_LEN);
    blob.extend_from_slice(enc.as_slice());
    blob.extend_from_slice(&ed_sig.to_bytes());
    Ok(blob)
}

/// Build the composite SSH signature string (string(algo) || string(sig_blob))
pub fn sign_wire(key: &Composite44Key, msg: &[u8]) -> Result<Vec<u8>, SshError> {
    let sig_blob = sign(key, msg)?;
    let mut wire = BytesMut::new();
    wire.put_u32(SSH_ALGORITHM.len() as u32);
    wire.put_slice(SSH_ALGORITHM.as_bytes());
    wire.put_u32(sig_blob.len() as u32);
    wire.put_slice(&sig_blob);
    Ok(wire.to_vec())
}

/// Check that `blob` is a well-formed ssh-mldsa44-ed25519 public key blob.
pub(crate) fn check_public_blob(blob: &[u8]) -> Result<(), SshError> {
    let (_, ed_pk) = parse_public_blob(blob)?;
    let ed_pk: [u8; 32] = ed_pk.try_into()
        .map_err(|_| SshError::CryptoError("Ed25519 public key must be 32 bytes".into()))?;
    ed25519_dalek::VerifyingKey::from_bytes(&ed_pk)
        .map_err(|e| SshError::CryptoError(format!("Ed25519 public key parse: {}", e)))?;
    Ok(())
}

/// Structural view of a parsed public key blob
fn parse_public_blob(blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>), SshError> {
    let mut cursor = BytesMut::from(blob);
    let algo = read_string(&mut cursor)
        .ok_or_else(|| SshError::ProtocolError("cannot read algo string at offset 0".into()))?;
    if String::from_utf8(algo).map_err(|_| SshError::ProtocolError("algo not utf8".into()))? != SSH_ALGORITHM {
        return Err(SshError::CryptoError("unexpected algo in public blob".into()));
    }
    if cursor.len() < 4 {
        return Err(SshError::ProtocolError("missing inner string length".into()));
    }
    let pk_len = cursor.get_u32() as usize;
    if pk_len != cursor.len() {
        return Err(SshError::ProtocolError(format!(
            "inner blob len {} != remaining {} bytes",
            pk_len, cursor.len()
        )));
    }
    if pk_len != PK_LEN {
        return Err(SshError::ProtocolError(format!(
            "inner content len {} != {}", pk_len, PK_LEN
        )));
    }
    let mldsa_pk = cursor[..MLDSA44_PUBLICKEY_LEN].to_vec();
    let ed_pk = cursor[MLDSA44_PUBLICKEY_LEN..].to_vec();
    Ok((mldsa_pk, ed_pk))
}

fn read_string(buf: &mut BytesMut) -> Option<Vec<u8>> {
    if buf.len() < 4 {
        return None;
    }
    let len = buf.get_u32() as usize;
    if buf.len() < len {
        return None;
    }
    Some(buf.split_to(len).to_vec())
}

/// Verify a composite signature against an SSH public key blob.
///
/// `public_key_blob`: string(algo) || string(mldsa_pk || ed25519_pk)
/// `sig_blob`:        mldsa_sig(2420) || ed25519_sig(64)
///
/// On failure, the error names which half failed.
pub fn verify(public_key_blob: &[u8], msg: &[u8], sig_blob: &[u8]) -> Result<(), SshError> {
    let (mldsa_pk, ed_pk) = parse_public_blob(public_key_blob)?;
    let m = m_prime(msg);

    if sig_blob.len() != SIG_LEN {
        return Err(SshError::ProtocolError(format!(
            "signature blob len {} != {}", sig_blob.len(), SIG_LEN
        )));
    }
    let (mldsa_sig, ed_sig) = sig_blob.split_at(MLDSA44_SIG_LEN);

    // 1. ML-DSA half
    let mut enc_vk = [0u8; MLDSA44_PUBLICKEY_LEN];
    enc_vk.copy_from_slice(&mldsa_pk);
    let vk = VerifyingKey::<MlDsa44>::decode(&hybrid_array::Array::from(enc_vk));
    let mut enc_sig = [0u8; MLDSA44_SIG_LEN];
    enc_sig.copy_from_slice(mldsa_sig);
    let sig_struct = ml_dsa::Signature::<MlDsa44>::decode(&hybrid_array::Array::from(enc_sig))
        .ok_or_else(|| SshError::CryptoError("ML-DSA signature decode failed".into()))?;
    if !vk.verify_with_context(&m, LABEL, &sig_struct) {
        return Err(SshError::CryptoError(
            "ML-DSA-44 verification failed (M' / Label mismatch)".into(),
        ));
    }

    // 2. Ed25519 half
    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(&ed_pk.try_into().map_err(|_| {
        SshError::CryptoError("Ed25519 public key must be 32 bytes".into())
    })?).map_err(|e| SshError::CryptoError(format!("Ed25519 public key parse: {}", e)))?;
    let ed_sig_arr: [u8; 64] = ed_sig.try_into().map_err(|_| {
        SshError::CryptoError("Ed25519 signature must be 64 bytes".into())
    })?;
    let ed_sig = ed25519_dalek::Signature::from_bytes(&ed_sig_arr);
    use ed25519_dalek::Verifier;
    ed_vk.verify(&m, &ed_sig)
        .map_err(|e| SshError::CryptoError(format!("Ed25519 verification failed: {}", e)))?;

    Ok(())
}

/// Verify with an EMPTY ML-DSA context instead of the label context.
/// This is the guard test harness: OpenSSH-made signatures must FAIL this.
pub fn verify_with_empty_ml_dsa_ctx(public_key_blob: &[u8], msg: &[u8], sig_blob: &[u8]) -> Result<(), SshError> {
    let (mldsa_pk, _ed_pk) = parse_public_blob(public_key_blob)?;
    let m = m_prime(msg);
    if sig_blob.len() != SIG_LEN {
        return Err(SshError::ProtocolError("signature blob too short".into()));
    }
    let (mldsa_sig, _ed_sig) = sig_blob.split_at(MLDSA44_SIG_LEN);
    let mut enc_vk = [0u8; MLDSA44_PUBLICKEY_LEN];
    enc_vk.copy_from_slice(&mldsa_pk);
    let vk = VerifyingKey::<MlDsa44>::decode(&hybrid_array::Array::from(enc_vk));
    let mut enc_sig = [0u8; MLDSA44_SIG_LEN];
    enc_sig.copy_from_slice(mldsa_sig);
    let sig_struct = ml_dsa::Signature::<MlDsa44>::decode(&hybrid_array::Array::from(enc_sig))
        .ok_or_else(|| SshError::CryptoError("ML-DSA signature decode failed".into()))?;
    if !vk.verify_with_context(&m, b"", &sig_struct) {
        return Err(SshError::CryptoError(
            "ML-DSA-44 verification failed with empty context (expected)".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_m_prime_layout() {
        let m = m_prime(b"test");
        // 32 + 30 + 1 + 64 = 127 bytes
        assert_eq!(m.len(), 32 + 30 + 1 + 64);
        assert_eq!(&m[..32], b"CompositeAlgorithmSignatures2025");
        assert_eq!(&m[32..62], b"COMPSIG-MLDSA44-Ed25519-SHA512");
        assert_eq!(m[62], 0);
        let hash = Sha512::digest(b"test");
        assert_eq!(&m[63..], &hash[..]);
    }

    #[test]
    fn test_key_blob_len() {
        let key = Composite44Key::new([0x42u8; 32], [0x01u8; 32]);
        let blob = key.ssh_public_key_blob();
        // string(algo="ssh-mldsa44-ed25519" (20)) || string(1344)
        assert_eq!(blob.len(), 4 + 19 + 4 + PK_LEN);
        let algo_len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
        assert_eq!(algo_len, 19);
        assert_eq!(&blob[4..23], b"ssh-mldsa44-ed25519");
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    const FIXTURE_SEED: [u8; 32] = [
        0x68, 0x92, 0xe5, 0xd6, 0x80, 0x2b, 0x31, 0xb0,
        0xf8, 0xe2, 0xf1, 0xff, 0x55, 0x41, 0x84, 0xaa,
        0x0f, 0x2c, 0x54, 0x68, 0x8d, 0xa7, 0x59, 0x6c,
        0x12, 0xc5, 0x55, 0x61, 0x7e, 0x7c, 0x8e, 0x54,
    ];
    const FIXTURE_ED25519_SEED: [u8; 32] = [
        0xca, 0xfe, 0xba, 0xbe, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98,
        0x76, 0x54, 0x32, 0x10, 0x78, 0x56, 0x34, 0x12,
        0x90, 0x87, 0x65, 0x43, 0x21, 0x03, 0x0f, 0x1e,
    ];

    #[test]
    fn test_roundtrip_and_flip_guards() {
        let key = Composite44Key::new(FIXTURE_SEED, FIXTURE_ED25519_SEED);
        let blob = key.ssh_public_key_blob();
        let msg = b"mldsa44 roundtrip";
        let sig = sign(&key, msg).unwrap();
        verify(&blob, msg, &sig).expect("roundtrip verify failed");

        let mut bad = sig.clone();
        bad[0] ^= 0x01;
        let err = verify(&blob, msg, &bad).unwrap_err();
        assert!(err.to_string().contains("ML-DSA"), "expected ML-DSA half fail: {}", err);

        let mut bad2 = sig.clone();
        bad2[MLDSA44_SIG_LEN + 4] ^= 0x01;
        let err2 = verify(&blob, msg, &bad2).unwrap_err();
        assert!(err2.to_string().contains("Ed25519"), "expected Ed25519 half fail: {}", err2);
    }

    #[test]
    fn test_empty_ctx_guard_fails() {
        let key = Composite44Key::new(FIXTURE_SEED, FIXTURE_ED25519_SEED);
        let blob = key.ssh_public_key_blob();
        let sig = sign(&key, b"guard").unwrap();
        let err = verify_with_empty_ml_dsa_ctx(&blob, b"guard", &sig);
        assert!(err.is_err(), "empty ML-DSA ctx must fail");
    }
}

#[cfg(test)]
mod openssh_tests {
    use super::*;
    use base64::Engine as _;

    fn find_ssh_keygen() -> Option<std::path::PathBuf> {
        if let Ok(p) = std::env::var("AYSSH_SSH_KEYGEN") {
            let p = std::path::PathBuf::from(p);
            if p.exists() { return Some(p); }
        }
        if let Ok(output) = std::process::Command::new("which").arg("ssh-keygen").output() {
            if output.status.success() {
                let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !path.is_empty() { return Some(std::path::PathBuf::from(path)); }
            }
        }
        None
    }

    /// OpenSSH ssh-keygen mldsa44-ed25519 loads; public blob matches the .pub;
    /// the loaded key signs and verifies against that public blob.
    #[test]
    fn test_openssh_keygen_mldsa44_loads() {
        let Some(keygen) = find_ssh_keygen() else {
            eprintln!("SKIPPED: ssh-keygen not found");
            return;
        };
        let tmpdir = tempfile::TempDir::new().unwrap();
        let key_path = tmpdir.path().join("mldsa44_key");
        let status = std::process::Command::new(&keygen)
            .args(["-t", "mldsa44-ed25519", "-f"])
            .arg(&key_path)
            .args(["-C", "test-key", "-N", "", "-q"])
            .status().map(|s| s.success()).unwrap_or(false);
        if !status {
            eprintln!("SKIPPED: ssh-keygen mldsa44-ed25519 unsupported");
            return;
        }
        let pub_content = std::fs::read_to_string(format!("{}.pub", key_path.display())).unwrap();
        let parts: Vec<&str> = pub_content.split_whitespace().collect();
        assert_eq!(parts[0], "ssh-mldsa44-ed25519");
        let expected_blob = base64::engine::general_purpose::STANDARD.decode(parts[1]).unwrap();

        let pem = std::fs::read_to_string(&key_path).unwrap();
        let key = crate::auth::key::PrivateKey::parse_pem(&pem).unwrap();
        assert_eq!(key.key_type(), crate::auth::key::KeyType::Composite44);
        let our_blob = key.ssh_public_key_blob().unwrap();
        assert_eq!(our_blob, expected_blob, "public blob must match ssh-keygen .pub output");

        if let crate::auth::key::PrivateKey::Composite44(k) = key {
            let msg = b"mldsa44 key self-consistency";
            let sig = crate::auth::composite44::sign(&k, msg).unwrap();
            verify(&expected_blob, msg, &sig).expect("own sig must verify against keygen pub blob");
        }
    }
}

#[cfg(test)]
mod openssh_fixture_tests {
    use super::*;

    // Fixture made by OpenSSH 10.6 `ssh-keygen -Y sign -n file` over the 6 bytes "hello\n" with a
    // fresh ssh-keygen mldsa44-ed25519 key: pub = key blob, msg = the SSHSIG signed data
    // ("SSHSIG" || ns || reserved || "sha512" || SHA-512(file)), sig = the signature blob
    // string(algo) || string(data). An outside positive control: ayssh did not make it.
    fn hex_file(path: &str) -> Vec<u8> {
        let s = std::fs::read_to_string(path).unwrap();
        let s = s.trim();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn sig_data(sig_blob: &[u8]) -> Vec<u8> {
        let mut cur = BytesMut::from(sig_blob);
        let alen = cur.get_u32() as usize;
        assert_eq!(&cur.split_to(alen)[..], b"ssh-mldsa44-ed25519");
        let dlen = cur.get_u32() as usize;
        cur.split_to(dlen).to_vec()
    }

    #[test]
    fn test_openssh_made_sshsig_verifies_and_guards_fail() {
        let pub_blob = hex_file("tests/data/mldsa44-sshsig-pub.hex");
        let msg = hex_file("tests/data/mldsa44-sshsig-msg.hex");
        let sig = sig_data(&hex_file("tests/data/mldsa44-sshsig-sig.hex"));
        verify(&pub_blob, &msg, &sig).expect("OpenSSH-made mldsa44-ed25519 signature must verify");
        assert!(verify_with_empty_ml_dsa_ctx(&pub_blob, &msg, &sig).is_err(), "empty ML-DSA ctx must fail");
        let mut other = msg.clone();
        *other.last_mut().unwrap() ^= 0x01;
        assert!(verify(&pub_blob, &other, &sig).is_err(), "changed message must fail");
    }
}
