//! Composite ML-DSA-87 / ECDSA P-384 signature scheme (ssh-mldsa87-p384)
//!
//! Implements draft-ietf-sshm-composite-sigs-01:
//! - M' = "CompositeAlgorithmSignatures2025" || Label || u8(len(ctx)) || ctx || SHA512(M)
//!   with ctx = "" in the SSH protocol (context material = Label used as ML-DSA ctx),
//! - mldsa_sig = ML-DSA-87.Sign(sk, M', ctx = Label)
//! - r, s = ECDSA-P384.Sign(sk, SHA-384 over M')
//! - serialized signature = mldsa_sig(4627) || mpint(r) || mpint(s)

use crate::error::SshError;
use bytes::{Buf, BufMut, BytesMut};
use ml_dsa::{Keypair, MlDsa87, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};

/// SSH wire algorithm name
pub const SSH_ALGORITHM: &str = "ssh-mldsa87-p384";
/// Algorithm label used both as M' label and as ML-DSA context
pub const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// ML-DSA-87 public key size (FIPS 204)
pub const MLDSA87_PUBLICKEY_LEN: usize = 2592;
/// ML-DSA-87 signature size
pub const MLDSA87_SIG_LEN: usize = 4627;
/// ECDSA P-384 uncompressed point size (0x04 || X(48) || Y(48))
pub const ECDSA_POINT_LEN: usize = 97;

/// Composite private key material: 32-byte ML-DSA seed + 48-byte ECDSA scalar
#[derive(Debug, Clone)]
pub struct CompositeKey {
    pub seed: [u8; 32],
    pub scalar: [u8; 48],
}

impl CompositeKey {
    pub fn new(seed: [u8; 32], scalar: [u8; 48]) -> Self {
        Self { seed, scalar }
    }

    /// ML-DSA-87 public key derived from the seed
    pub fn mldsa_public_key(&self) -> [u8; MLDSA87_PUBLICKEY_LEN] {
        let sk = SigningKey::<MlDsa87>::from_seed(&hybrid_array::Array::from(self.seed));
        let vk = sk.verifying_key();
        let enc = vk.encode();
        let mut out = [0u8; MLDSA87_PUBLICKEY_LEN];
        out.copy_from_slice(enc.as_slice());
        out
    }

    /// Uncompressed ECDSA P-384 public point derived from the scalar
    pub fn ecdsa_public_point(&self) -> [u8; ECDSA_POINT_LEN] {
        use p384::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p384::SecretKey::from_slice(&self.scalar)
            .expect("invalid P-384 scalar");
        let point = secret.public_key().to_encoded_point(false);
        let bytes = point.as_bytes();
        debug_assert_eq!(bytes.len(), ECDSA_POINT_LEN);
        let mut out = [0u8; ECDSA_POINT_LEN];
        out.copy_from_slice(bytes);
        out
    }

    /// SSH public-key blob (also used for the SSHFP/SHA-256 check):
    /// string(algo) || string(mldsa_pk || string(Q))
    pub fn ssh_public_key_blob(&self) -> Vec<u8> {
        let mldsa_pk = self.mldsa_public_key();
        let point = self.ecdsa_public_point();
        let mut inner = BytesMut::new();
        inner.put_slice(&mldsa_pk);
        inner.put_u32(point.len() as u32);
        inner.put_slice(&point);
        let mut blob = BytesMut::new();
        blob.put_u32(SSH_ALGORITHM.len() as u32);
        blob.put_slice(SSH_ALGORITHM.as_bytes());
        blob.put_u32(inner.len() as u32);
        blob.put_slice(&inner);
        blob.to_vec()
    }
}

/// Serialize a composite private key body (seed || mpint(d))
pub fn serialize_private_body(key: &CompositeKey) -> Vec<u8> {
    let mut out = BytesMut::new();
    out.put_slice(&key.seed);
    put_mpint(&mut out, &key.scalar);
    out.to_vec()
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

fn put_mpint(buf: &mut BytesMut, value: &[u8]) {
    if !value.is_empty() && (value[0] & 0x80) != 0 {
        buf.put_u32((value.len() + 1) as u32);
        buf.put_u8(0x00);
        buf.put_slice(value);
    } else {
        buf.put_u32(value.len() as u32);
        buf.put_slice(value);
    }
}

/// Encode a composite signature blob (mldsa_sig(4627) || mpint(r) || mpint(s))
pub fn sign(key: &CompositeKey, msg: &[u8]) -> Result<Vec<u8>, SshError> {
    let m = m_prime(msg);

    // ML-DSA half (context = Label, per ssh-mldsa-ecdsa.c)
    let sk = SigningKey::<MlDsa87>::from_seed(&hybrid_array::Array::from(key.seed));
    let sig = sk
        .expanded_key()
        .sign_deterministic(&m, LABEL)
        .map_err(|e| SshError::CryptoError(format!("ML-DSA-87 signing failed: {}", e)))?;
    let enc = sig.encode();

    // ECDSA half (SHA-384 over M')
    let secret = p384::SecretKey::from_slice(&key.scalar)
        .map_err(|e| SshError::CryptoError(format!("P-384 scalar error: {}", e)))?;
    let signing_key = p384::ecdsa::SigningKey::from(secret);
    use signature::Signer;
    let ecdsa_sig: p384::ecdsa::Signature = signing_key.sign(&m);
    let r_bytes = ecdsa_sig.r().to_bytes();
    let s_bytes = ecdsa_sig.s().to_bytes();

    let mut blob = BytesMut::new();
    blob.put_slice(enc.as_slice());
    put_mpint(&mut blob, &r_bytes);
    put_mpint(&mut blob, &s_bytes);
    Ok(blob.to_vec())
}

/// Build the composite SSH signature string (string(algo) || string(sig_blob))
pub fn sign_wire(key: &CompositeKey, msg: &[u8]) -> Result<Vec<u8>, SshError> {
    let sig_blob = sign(key, msg)?;
    let mut wire = BytesMut::new();
    wire.put_u32(SSH_ALGORITHM.len() as u32);
    wire.put_slice(SSH_ALGORITHM.as_bytes());
    wire.put_u32(sig_blob.len() as u32);
    wire.put_slice(&sig_blob);
    Ok(wire.to_vec())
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
    if pk_len < MLDSA87_PUBLICKEY_LEN + 4 {
        return Err(SshError::ProtocolError(format!(
            "inner content too short: {} bytes", pk_len
        )));
    }
    let mldsa_pk = cursor[..MLDSA87_PUBLICKEY_LEN].to_vec();
    let mut q_cursor = BytesMut::from(&cursor[MLDSA87_PUBLICKEY_LEN..]);
    let q = read_string(&mut q_cursor)
        .ok_or_else(|| SshError::ProtocolError("inner string (Q) parse failed".into()))?;
    if !q_cursor.is_empty() {
        return Err(SshError::ProtocolError(
            "trailing data inside inner content".into(),
        ));
    }
    if q.len() != ECDSA_POINT_LEN {
        return Err(SshError::ProtocolError(format!(
            "Q length {} != {}", q.len(), ECDSA_POINT_LEN
        )));
    }
    Ok((mldsa_pk, q))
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

fn read_mpint(buf: &mut BytesMut) -> Option<Vec<u8>> {
    if buf.len() < 4 {
        return None;
    }
    let len = buf.get_u32() as usize;
    if buf.len() < len {
        return None;
    }
    Some(buf.split_to(len).to_vec())
}

/// Normalize a big-endian scalar from an SSH mpint (strip sign padding)
fn normalize_scalar(bytes: &[u8]) -> Option<[u8; 48]> {
    let stripped: &[u8] = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    if stripped.len() > 48 {
        return None;
    }
    let mut out = [0u8; 48];
    out[48 - stripped.len()..].copy_from_slice(stripped);
    Some(out)
}

/// Verify a composite signature against an SSH public key blob.
///
/// `public_key_blob`: string(algo) || string(mldsa_pk || string(Q))
/// `sig_blob`:        mldsa_sig(4627) || mpint(r) || mpint(s)
///
/// On failure, the error names which half failed.
pub fn verify(public_key_blob: &[u8], msg: &[u8], sig_blob: &[u8]) -> Result<(), SshError> {
    let (mldsa_pk, ecdsa_point) = parse_public_blob(public_key_blob)?;
    let m = m_prime(msg);
    let (mldsa_sig, r_bytes, s_bytes) = parse_sig_blob(sig_blob)?;

    // 1. ML-DSA half
    let mut enc_vk = [0u8; MLDSA87_PUBLICKEY_LEN];
    enc_vk.copy_from_slice(&mldsa_pk);
    let vk = VerifyingKey::<MlDsa87>::decode(&hybrid_array::Array::from(enc_vk));
    let mut enc_sig = [0u8; MLDSA87_SIG_LEN];
    enc_sig.copy_from_slice(&mldsa_sig);
    let sig_struct = ml_dsa::Signature::<MlDsa87>::decode(&hybrid_array::Array::from(enc_sig))
        .ok_or_else(|| SshError::CryptoError("ML-DSA signature decode failed".into()))?;
    if !vk.verify_with_context(&m, LABEL, &sig_struct) {
        return Err(SshError::CryptoError(
            "ML-DSA-87 verification failed (M' / Label mismatch)".into(),
        ));
    }

    // 2. ECDSA half
    let r_arr = normalize_scalar(&r_bytes)
        .ok_or_else(|| SshError::ProtocolError("r scalar too large".into()))?;
    let s_arr = normalize_scalar(&s_bytes)
        .ok_or_else(|| SshError::ProtocolError("s scalar too large".into()))?;
    let ecdsa_sig = p384::ecdsa::Signature::from_scalars(r_arr, s_arr)
        .map_err(|e| SshError::CryptoError(format!("ECDSA signature parse: {}", e)))?;
    let vk_ecdsa = p384::ecdsa::VerifyingKey::from_sec1_bytes(&ecdsa_point)
        .map_err(|e| SshError::CryptoError(format!("ECDSA point parse: {}", e)))?;
    use signature::Verifier;
    vk_ecdsa
        .verify(&m, &ecdsa_sig)
        .map_err(|e| SshError::CryptoError(format!("ECDSA-P384 verification failed: {}", e)))?;

    Ok(())
}

/// Verify with an EMPTY ML-DSA context instead of the label context.
/// This is the guard test harness: OpenSSH-made signatures must FAIL this.
pub fn verify_with_empty_ml_dsa_ctx(public_key_blob: &[u8], msg: &[u8], sig_blob: &[u8]) -> Result<(), SshError> {
    let (mldsa_pk, _ecdsa_point) = parse_public_blob(public_key_blob)?;
    let m = m_prime(msg);
    let mut cursor = BytesMut::from(sig_blob);
    let mldsa_sig = cursor.split_to(MLDSA87_SIG_LEN).to_vec();
    let mut enc_vk = [0u8; MLDSA87_PUBLICKEY_LEN];
    enc_vk.copy_from_slice(&mldsa_pk);
    let vk = VerifyingKey::<MlDsa87>::decode(&hybrid_array::Array::from(enc_vk));
    let mut enc_sig = [0u8; MLDSA87_SIG_LEN];
    enc_sig.copy_from_slice(&mldsa_sig);
    let sig_struct = ml_dsa::Signature::<MlDsa87>::decode(&hybrid_array::Array::from(enc_sig))
        .ok_or_else(|| SshError::CryptoError("ML-DSA signature decode failed".into()))?;
    if !vk.verify_with_context(&m, b"", &sig_struct) {
        return Err(SshError::CryptoError(
            "ML-DSA-87 verification failed with empty context (expected)".into(),
        ));
    }
    Ok(())
}

fn parse_sig_blob(sig_blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), SshError> {
    if sig_blob.len() < MLDSA87_SIG_LEN + 8 {
        return Err(SshError::ProtocolError(format!(
            "signature blob too short: {} bytes", sig_blob.len()
        )));
    }
    let mut cursor = BytesMut::from(sig_blob);
    let mldsa_sig = cursor.split_to(MLDSA87_SIG_LEN).to_vec();
    let r_bytes = read_mpint(&mut cursor)
        .ok_or_else(|| SshError::ProtocolError("cannot read r mpint".into()))?;
    let s_bytes = read_mpint(&mut cursor)
        .ok_or_else(|| SshError::ProtocolError("cannot read s mpint".into()))?;
    if !cursor.is_empty() {
        return Err(SshError::ProtocolError(format!(
            "trailing data after r/s: {} bytes", cursor.len()
        )));
    }
    Ok((mldsa_sig, r_bytes, s_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const EXAMPLE_PUB_FILE: &str = "tests/data/example-p384.pub";
    const SSHFP_VALUE: &str = "db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd";
    // Appendix example seed (first 32 bytes of the 80-byte SHAKE256 output)
    const EXAMPLE_SEED: [u8; 32] = [
        0x68, 0x92, 0xe5, 0xd6, 0x80, 0x2b, 0x31, 0xb0,
        0xf8, 0xe2, 0xf1, 0xff, 0x55, 0x41, 0x84, 0xaa,
        0x0f, 0x2c, 0x54, 0x68, 0x8d, 0xa7, 0x59, 0x6c,
        0x12, 0xc5, 0x55, 0x61, 0x7e, 0x7c, 0x8e, 0x54,
    ];
    // Appendix example ECDSA private scalar (remaining 48 bytes)
    const EXAMPLE_SCALAR: [u8; 48] = [
        0x95, 0x37, 0x4a, 0x69, 0xaa, 0xd6, 0x21, 0xa5,
        0x35, 0x34, 0xd7, 0x11, 0xfc, 0x4c, 0x39, 0x4b,
        0xa4, 0x30, 0x35, 0x29, 0x98, 0x20, 0x91, 0xbf,
        0xd2, 0x1a, 0xc4, 0x6a, 0x48, 0x92, 0xa2, 0xe3,
        0x4d, 0xa5, 0xe4, 0x37, 0x8a, 0x0c, 0x38, 0x51,
        0xda, 0x64, 0x4e, 0x19, 0xbe, 0x64, 0xe6, 0xd2,
    ];

    fn example_blob() -> Vec<u8> {
        let content = std::fs::read_to_string(EXAMPLE_PUB_FILE).unwrap();
        let parts: Vec<&str> = content.split_whitespace().collect();
        assert_eq!(parts[0], "ssh-mldsa87-p384");
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(parts[1]).unwrap()
    }

    #[test]
    fn test_example_pub_sha256_matches_draft_sshfp() {
        let blob = example_blob();
        let hash = Sha256::digest(&blob);
        let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, SSHFP_VALUE, "SSHFP SHA-256 of example public key must match the draft");
    }

    #[test]
    fn test_example_key_derives_example_public_blob() {
        let key = CompositeKey::new(EXAMPLE_SEED, EXAMPLE_SCALAR);
        let our_blob = key.ssh_public_key_blob();
        let expected = example_blob();
        assert_eq!(our_blob, expected,
            "derived public key blob must be byte-identical to the draft appendix example");
    }

    #[test]
    fn test_m_prime_layout() {
        let m = m_prime(b"test");
        // 32 + 33 + 1 + 64 = 130 bytes
        assert_eq!(m.len(), 32 + 33 + 1 + 64);
        assert_eq!(&m[..32], b"CompositeAlgorithmSignatures2025");
        assert_eq!(&m[32..65], b"COMPSIG-MLDSA87-ECDSA-P384-SHA512");
        assert_eq!(m[65], 0);
        let hash = Sha512::digest(b"test");
        assert_eq!(&m[66..], &hash[..]);
    }
}

#[cfg(test)]
mod openssh_key_test {
    use super::*;
    use base64::Engine;

    fn find_ssh_keygen() -> Option<std::path::PathBuf> {
        if let Ok(p) = std::env::var("AYSSH_SSH_KEYGEN") {
            let p = std::path::PathBuf::from(p);
            if p.exists() {
                return Some(p);
            }
        }
        // Fallback to PATH
        if let Ok(output) = std::process::Command::new("which").arg("ssh-keygen").output() {
            if output.status.success() {
                let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !path.is_empty() {
                    return Some(std::path::PathBuf::from(path));
                }
            }
        }
        None
    }

    /// Step 3: a key made by OpenSSH ssh-keygen loads, and its public half
    /// equals the .pub file's blob.
    #[test]
    fn test_openssh_keygen_mldsa87_p384_loads() {
        let Some(keygen) = find_ssh_keygen() else {
            eprintln!("SKIPPED: ssh-keygen not found");
            return;
        };
        let tmpdir = tempfile::TempDir::new().unwrap();
        let key_path = tmpdir.path().join("mldsa87_key");
        let status = std::process::Command::new(keygen)
            .args(["-t", "mldsa87-p384", "-f"])
            .arg(&key_path)
            .args(["-N", "", "-q"])
            .status()
            .expect("ssh-keygen spawn failed");
        if !status.success() {
            eprintln!("SKIPPED: ssh-keygen mldsa87-p384 unsupported");
            return;
        }
        let pub_content = std::fs::read_to_string(format!("{}.pub", key_path.display())).unwrap();
        let parts: Vec<&str> = pub_content.split_whitespace().collect();
        assert_eq!(parts[0], "ssh-mldsa87-p384", "expected mldsa87-p384 public key");
        let expected_blob = base64::engine::general_purpose::STANDARD.decode(parts[1]).unwrap();

        let pem = std::fs::read_to_string(&key_path).unwrap();
        let key = crate::auth::key::PrivateKey::parse_pem(&pem).unwrap();
        assert_eq!(key.key_type(), crate::auth::key::KeyType::Composite);
        let our_blob = key.ssh_public_key_blob().unwrap();
        assert_eq!(our_blob, expected_blob,
            "public blob must match ssh-keygen .pub output");
    }
}

#[cfg(test)]
mod sign_verify_tests {
    use super::*;
    use base64::Engine;

    const EXAMPLE_PUB_FILE: &str = "tests/data/example-p384.pub";
    const EXAMPLE_SEED: [u8; 32] = [
        0x68, 0x92, 0xe5, 0xd6, 0x80, 0x2b, 0x31, 0xb0,
        0xf8, 0xe2, 0xf1, 0xff, 0x55, 0x41, 0x84, 0xaa,
        0x0f, 0x2c, 0x54, 0x68, 0x8d, 0xa7, 0x59, 0x6c,
        0x12, 0xc5, 0x55, 0x61, 0x7e, 0x7c, 0x8e, 0x54,
    ];
    const EXAMPLE_SCALAR: [u8; 48] = [
        0x95, 0x37, 0x4a, 0x69, 0xaa, 0xd6, 0x21, 0xa5,
        0x35, 0x34, 0xd7, 0x11, 0xfc, 0x4c, 0x39, 0x4b,
        0xa4, 0x30, 0x35, 0x29, 0x98, 0x20, 0x91, 0xbf,
        0xd2, 0x1a, 0xc4, 0x6a, 0x48, 0x92, 0xa2, 0xe3,
        0x4d, 0xa5, 0xe4, 0x37, 0x8a, 0x0c, 0x38, 0x51,
        0xda, 0x64, 0x4e, 0x19, 0xbe, 0x64, 0xe6, 0xd2,
    ];

    fn example_blob() -> Vec<u8> {
        let content = std::fs::read_to_string(EXAMPLE_PUB_FILE).unwrap();
        let parts: Vec<&str> = content.split_whitespace().collect();
        base64::engine::general_purpose::STANDARD.decode(parts[1]).unwrap()
    }

    fn fixture_pub_blob() -> Vec<u8> {
        let pub_content = std::fs::read_to_string("tests/data/guard-key.pub").unwrap();
        let parts: Vec<&str> = pub_content.split_whitespace().collect();
        base64::engine::general_purpose::STANDARD.decode(parts[1]).unwrap()
    }

    fn fixture_msg() -> Vec<u8> {
        let content = std::fs::read_to_string("tests/data/guard-msg.hex").unwrap();
        hex_decode(content.trim())
    }

    fn fixture_sig() -> Vec<u8> {
        let content = std::fs::read_to_string("tests/data/guard-sig.hex").unwrap();
        let sig_str = hex_decode(content.trim());
        // Parse string(algo) || string(data)
        let mut cursor = BytesMut::from(&sig_str[..]);
        let algo = {
            let len = cursor.get_u32() as usize;
            cursor.split_to(len).to_vec()
        };
        assert_eq!(String::from_utf8(algo).unwrap(), "ssh-mldsa87-p384");
        let len = cursor.get_u32() as usize;
        cursor.split_to(len).to_vec()
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Round trip: appendix example key signs, verify passes
    #[test]
    fn test_roundtrip_example_key() {
        let key = CompositeKey::new(EXAMPLE_SEED, EXAMPLE_SCALAR);
        let msg = b"roundtrip message";
        let sig_blob = sign(&key, msg).unwrap();
        let blob = example_blob();
        verify(&blob, msg, &sig_blob).expect("roundtrip verify failed");
    }

    #[test]
    fn test_flip_mldsa_byte_fails() {
        let key = CompositeKey::new(EXAMPLE_SEED, EXAMPLE_SCALAR);
        let msg = b"flip mldsa";
        let mut sig_blob = sign(&key, msg).unwrap();
        sig_blob[0] ^= 0x01;
        let blob = example_blob();
        let err = verify(&blob, msg, &sig_blob).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("ML-DSA"), "expected ML-DSA half to fail: {}", msg);
    }

    #[test]
    fn test_flip_r_or_s_byte_fails() {
        let key = CompositeKey::new(EXAMPLE_SEED, EXAMPLE_SCALAR);
        let msg = b"flip r/s";
        let mut sig_blob = sign(&key, msg).unwrap();
        let r_offset = MLDSA87_SIG_LEN;
        let r_len = u32::from_be_bytes([sig_blob[r_offset], sig_blob[r_offset+1], sig_blob[r_offset+2], sig_blob[r_offset+3]]) as usize;
        // flip a byte inside r's data
        sig_blob[r_offset + 4 + 1] ^= 0x01;
        let blob = example_blob();
        let err = verify(&blob, msg, &sig_blob).unwrap_err();
        assert!(err.to_string().contains("ECDSA"), "r flip must fail ECDSA: {}", err);

        // flip a byte inside s's data
        let mut sig_blob2 = sign(&key, msg).unwrap();
        let s_offset = r_offset + 4 + r_len;
        let _s_len = u32::from_be_bytes([sig_blob2[s_offset], sig_blob2[s_offset+1], sig_blob2[s_offset+2], sig_blob2[s_offset+3]]) as usize;
        sig_blob2[s_offset + 4 + 1] ^= 0x01;
        let err2 = verify(&blob, msg, &sig_blob2).unwrap_err();
        assert!(err2.to_string().contains("ECDSA"), "s flip must fail ECDSA: {}", err2);
    }

    /// Step 4 guard: an OpenSSH-made signature verifies with label ctx, and
    /// fails with empty ML-DSA context.
    #[test]
    fn test_openssh_made_signature_verifies_and_guard_fails() {
        let pub_blob = fixture_pub_blob();
        let msg = fixture_msg();
        let sig_blob = fixture_sig();
        verify(&pub_blob, &msg, &sig_blob).expect("OpenSSH-made signature must verify");
        let err = verify_with_empty_ml_dsa_ctx(&pub_blob, &msg, &sig_blob).unwrap_err();
        assert!(err.to_string().contains("ML-DSA"),
            "empty ML-DSA ctx must fail: {}", err);
    }
}
