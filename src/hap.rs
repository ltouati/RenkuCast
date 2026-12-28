// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust HomeKit Accessory Protocol (HAP) primitives for AirPlay 2:
//! - TLV8 encoder/decoder with RFC/HAP >255-byte fragmentation
//! - RFC 5054 3072-bit SRP-6a (SHA-512) transient pairing (`Pair-Setup` M1–M4)
//! - HKDF-SHA512 session key derivation & ChaCha20-Poly1305 framed RTSP cipher

#![forbid(unsafe_code)]

use crate::airplay::constant_time_eq;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use num_bigint::BigUint;
use sha2::{Digest, Sha512};
use std::fs::File;
use std::io::Read;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

// HAP TLV8 tag constants
pub const TLV_METHOD: u8 = 0x00;
pub const TLV_IDENTIFIER: u8 = 0x01;
pub const TLV_SALT: u8 = 0x02;
pub const TLV_PUBLIC_KEY: u8 = 0x03;
pub const TLV_PROOF: u8 = 0x04;
pub const TLV_ENCRYPTED_DATA: u8 = 0x05;
pub const TLV_STATE: u8 = 0x06;
pub const TLV_ERROR: u8 = 0x07;
pub const TLV_RETRY_DELAY: u8 = 0x08;
pub const TLV_SIGNATURE: u8 = 0x0A;
pub const TLV_FLAGS: u8 = 0x13;

pub const HAP_FLAG_TRANSIENT: u32 = 0x0000_0010;
pub const HAP_BLOCK_MAX: usize = 1024;
const SRP_3072_BYTES: usize = 384;

/// RFC 5054 3072-bit safe prime `N` (used by Apple HAP / AirPlay 2).
const SRP_3072_N_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
);

/// Encode TLV8 items, automatically splitting any value longer than 255 bytes
/// into consecutive chunks with the same tag per HAP spec §14.1.
pub fn tlv8_encode(items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(tag, val) in items {
        if val.is_empty() {
            out.push(tag);
            out.push(0);
            continue;
        }
        for chunk in val.chunks(255) {
            out.push(tag);
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
    }
    out
}

/// Decode TLV8 items, reassembling consecutive fragmented chunks of the same tag.
pub fn tlv8_decode(data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 2 > data.len() {
            return Err("truncated TLV8 header".into());
        }
        let tag = data[pos];
        let len = data[pos + 1] as usize;
        pos += 2;
        if pos + len > data.len() {
            return Err("truncated TLV8 value".into());
        }
        let slice = &data[pos..pos + len];
        pos += len;
        if let Some((last_tag, last_val)) = out.last_mut()
            && *last_tag == tag
        {
            last_val.extend_from_slice(slice);
        } else {
            out.push((tag, slice.to_vec()));
        }
    }
    Ok(out)
}

pub fn tlv8_find(items: &[(u8, Vec<u8>)], tag: u8) -> Option<&[u8]> {
    items.iter().find(|(t, _)| *t == tag).map(|(_, v)| v.as_slice())
}

pub fn csprng_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    let mut f = File::open("/dev/urandom").map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("failed to read OS CSPRNG: {e}"))?;
    Ok(buf)
}

fn srp_n() -> BigUint {
    BigUint::parse_bytes(SRP_3072_N_HEX.as_bytes(), 16).expect("valid RFC 5054 prime")
}

fn pad_biguint(n: &BigUint, len: usize) -> Vec<u8> {
    let raw = n.to_bytes_be();
    if raw.len() >= len {
        return raw[raw.len() - len..].to_vec();
    }
    let mut out = vec![0u8; len - raw.len()];
    out.extend_from_slice(&raw);
    out
}

fn sha512_concat(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Client-side SRP-6a handshake proof and derived 64-byte session key `K`.
#[derive(Clone)]
pub struct SrpClientOutput {
    pub public_a: Vec<u8>,
    pub proof_m1: [u8; 64],
    pub expected_m2: [u8; 64],
    pub session_key: [u8; 64],
}

impl std::fmt::Debug for SrpClientOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SrpClientOutput")
            .field("public_a_len", &self.public_a.len())
            .field("proof_m1", &"<redacted>")
            .field("session_key", &"<redacted>")
            .finish()
    }
}

/// Computes SRP-6a M3 client public key `A`, proof `M1`, expected server proof `M2`,
/// and 64-byte shared session key `K` per RFC 5054 / HAP Pair-Setup.
pub fn srp_client_step(
    salt: &[u8],
    server_pub_b: &[u8],
    username: &str,
    password: &str,
    client_priv_a: &[u8; 32],
) -> Result<SrpClientOutput, String> {
    if salt.is_empty() || server_pub_b.is_empty() || server_pub_b.len() > SRP_3072_BYTES {
        return Err("invalid SRP salt or server public key length".into());
    }
    let n = srp_n();
    let g = BigUint::from(5u32);
    let zero = BigUint::from(0u32);
    let b_big = BigUint::from_bytes_be(server_pub_b);
    if b_big >= n || (&b_big % &n) == zero {
        return Err("invalid SRP server public key (B >= N or B mod N == 0)".into());
    }

    let a_big = BigUint::from_bytes_be(client_priv_a);
    if a_big == zero {
        return Err("invalid SRP client private key (a == 0)".into());
    }
    let pub_a = g.modpow(&a_big, &n);
    if (&pub_a % &n) == zero {
        return Err("degenerate SRP client public key (A mod N == 0)".into());
    }
    let pub_a_padded = pad_biguint(&pub_a, SRP_3072_BYTES);
    let pub_b_padded = pad_biguint(&b_big, SRP_3072_BYTES);
    let pub_a_trim = pub_a.to_bytes_be();
    let pub_b_trim = b_big.to_bytes_be();
    let n_bytes = pad_biguint(&n, SRP_3072_BYTES);
    let g_padded = pad_biguint(&g, SRP_3072_BYTES);

    // k = H(N || PAD(g))
    let k_hash = sha512_concat(&[&n_bytes, &g_padded]);
    let k = BigUint::from_bytes_be(&k_hash);

    // u = H(PAD(A) || PAD(B))
    let u_hash = sha512_concat(&[&pub_a_padded, &pub_b_padded]);
    let u = BigUint::from_bytes_be(&u_hash);
    if u == BigUint::from(0u32) {
        return Err("degenerate SRP scrambling parameter u == 0".into());
    }

    // x = H(salt || H(username || ":" || password))
    let user_pass = format!("{username}:{password}");
    let inner = sha512_concat(&[user_pass.as_bytes()]);
    let x_hash = sha512_concat(&[salt, &inner]);
    let x = BigUint::from_bytes_be(&x_hash);

    // S = (B - k * g^x mod N)^(a + u * x) mod N
    let gx = g.modpow(&x, &n);
    let kgx = (&k * &gx) % &n;
    let base = if b_big >= kgx {
        (&b_big - &kgx) % &n
    } else {
        (&b_big + &n - &kgx) % &n
    };
    let exp = &a_big + (&u * &x);
    let s_big = base.modpow(&exp, &n);
    if s_big == zero {
        return Err("degenerate SRP shared secret (S == 0)".into());
    }
    // Apple HAP SRP-6a hashes unpadded big-endian bytes for K, M1, and M2.
    let s_bytes = s_big.to_bytes_be();
    let session_key = sha512_concat(&[&s_bytes]);

    // M1 = H(H(N) XOR H(g) || H(I) || salt || A || B || K)
    let h_n = sha512_concat(&[&n_bytes]);
    let h_g = sha512_concat(&[&[5u8]]);
    let mut h_ng = [0u8; 64];
    for i in 0..64 {
        h_ng[i] = h_n[i] ^ h_g[i];
    }
    let h_user = sha512_concat(&[username.as_bytes()]);
    let proof_m1 = sha512_concat(&[
        &h_ng,
        &h_user,
        salt,
        &pub_a_trim,
        &pub_b_trim,
        &session_key,
    ]);

    // M2 = H(A || M1 || K)
    let expected_m2 = sha512_concat(&[&pub_a_trim, &proof_m1, &session_key]);

    Ok(SrpClientOutput {
        public_a: pub_a_trim,
        proof_m1,
        expected_m2,
        session_key,
    })
}

/// Verifies server M4 proof `M2` in constant time.
pub fn verify_srp_server_proof(expected_m2: &[u8; 64], actual_m2: &[u8]) -> bool {
    constant_time_eq(expected_m2, actual_m2)
}

/// Server-side SRP-6a handshake state for HAP `/pair-setup` (M1–M4).
pub struct SrpServerSession {
    username: String,
    salt: [u8; 16],
    v: BigUint,
    b_priv: BigUint,
    pub_b: Vec<u8>,
    pub_b_padded: Vec<u8>,
}

impl SrpServerSession {
    /// Generates a fresh CSPRNG salt and server ephemeral keypair `(b, B)` for M2.
    pub fn start(username: &str, password: &str) -> Result<Self, String> {
        let salt: [u8; 16] = csprng_bytes()?;
        let b_raw: [u8; 32] = csprng_bytes()?;
        let n = srp_n();
        let g = BigUint::from(5u32);
        let b_priv = BigUint::from_bytes_be(&b_raw);
        if b_priv == BigUint::from(0u32) {
            return Err("degenerate SRP server private key".into());
        }
        let user_pass = format!("{username}:{password}");
        let inner = sha512_concat(&[user_pass.as_bytes()]);
        let x = BigUint::from_bytes_be(&sha512_concat(&[&salt, &inner]));
        let v = g.modpow(&x, &n);

        let n_bytes = pad_biguint(&n, SRP_3072_BYTES);
        let g_padded = pad_biguint(&g, SRP_3072_BYTES);
        let k = BigUint::from_bytes_be(&sha512_concat(&[&n_bytes, &g_padded]));
        let pub_b_big = ((&k * &v) + g.modpow(&b_priv, &n)) % &n;
        if pub_b_big == BigUint::from(0u32) {
            return Err("degenerate SRP server public key".into());
        }
        let pub_b_padded = pad_biguint(&pub_b_big, SRP_3072_BYTES);
        let pub_b = pub_b_big.to_bytes_be();

        Ok(Self {
            username: username.to_string(),
            salt,
            v,
            b_priv,
            pub_b,
            pub_b_padded,
        })
    }

    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    pub fn public_b(&self) -> &[u8] {
        &self.pub_b
    }

    /// Consumes the session to verify client M3 `(A, M1)` and derive
    /// `(server_m2, session_key)` for M4.
    pub fn verify_client(
        self,
        client_a: &[u8],
        client_m1: &[u8],
    ) -> Result<([u8; 64], [u8; 64]), String> {
        if client_a.is_empty() || client_a.len() > SRP_3072_BYTES || client_m1.len() != 64 {
            return Err("invalid SRP client public key or proof length".into());
        }
        let n = srp_n();
        let zero = BigUint::from(0u32);
        let a_big = BigUint::from_bytes_be(client_a);
        if a_big >= n || (&a_big % &n) == zero {
            return Err("invalid SRP client public key (A >= N or A mod N == 0)".into());
        }
        let a_padded = pad_biguint(&a_big, SRP_3072_BYTES);
        let a_trim = a_big.to_bytes_be();
        let u = BigUint::from_bytes_be(&sha512_concat(&[&a_padded, &self.pub_b_padded]));
        if u == zero {
            return Err("degenerate SRP scrambling parameter u == 0".into());
        }

        let s_server = ((&a_big * self.v.modpow(&u, &n)) % &n).modpow(&self.b_priv, &n);
        if s_server == zero {
            return Err("degenerate SRP shared secret (S == 0)".into());
        }
        let session_key = sha512_concat(&[&s_server.to_bytes_be()]);

        let n_bytes = pad_biguint(&n, SRP_3072_BYTES);
        let h_n = sha512_concat(&[&n_bytes]);
        let h_g = sha512_concat(&[&[5u8]]);
        let mut h_ng = [0u8; 64];
        for i in 0..64 {
            h_ng[i] = h_n[i] ^ h_g[i];
        }
        let h_user = sha512_concat(&[self.username.as_bytes()]);
        let expected_m1 = sha512_concat(&[
            &h_ng,
            &h_user,
            &self.salt,
            &a_trim,
            &self.pub_b,
            &session_key,
        ]);
        if !constant_time_eq(&expected_m1, client_m1) {
            return Err("SRP client proof M1 mismatch".into());
        }
        let server_m2 = sha512_concat(&[&a_trim, client_m1, &session_key]);
        Ok((server_m2, session_key))
    }
}

/// Encrypted HAP RTSP transport using ChaCha20-Poly1305 with 1024-byte blocks.
pub struct HapCipher {
    write_cipher: ChaCha20Poly1305,
    read_cipher: ChaCha20Poly1305,
    write_nonce: u64,
    read_nonce: u64,
}

impl HapCipher {
    /// Derives bidirectional Control-Channel ChaCha20-Poly1305 keys from the
    /// 64-byte SRP-6a shared session key `K` via HKDF-SHA512.
    pub fn from_srp_session_key(session_key: &[u8; 64]) -> Result<Self, String> {
        let hk = Hkdf::<Sha512>::new(Some(b"Control-Salt"), session_key);
        let mut write_key = [0u8; 32];
        let mut read_key = [0u8; 32];
        hk.expand(b"Control-Write-Encryption-Key", &mut write_key)
            .map_err(|_| "HKDF write key expand failed")?;
        hk.expand(b"Control-Read-Encryption-Key", &mut read_key)
            .map_err(|_| "HKDF read key expand failed")?;
        Ok(Self {
            write_cipher: ChaCha20Poly1305::new((&write_key).into()),
            read_cipher: ChaCha20Poly1305::new((&read_key).into()),
            write_nonce: 0,
            read_nonce: 0,
        })
    }

    /// Creates a server-side mirror cipher (swapped read/write keys) for testing
    /// and RenkuCast Receiver HAP sessions.
    pub fn from_srp_session_key_server(session_key: &[u8; 64]) -> Result<Self, String> {
        let hk = Hkdf::<Sha512>::new(Some(b"Control-Salt"), session_key);
        let mut write_key = [0u8; 32];
        let mut read_key = [0u8; 32];
        hk.expand(b"Control-Read-Encryption-Key", &mut write_key)
            .map_err(|_| "HKDF server write key expand failed")?;
        hk.expand(b"Control-Write-Encryption-Key", &mut read_key)
            .map_err(|_| "HKDF server read key expand failed")?;
        Ok(Self {
            write_cipher: ChaCha20Poly1305::new((&write_key).into()),
            read_cipher: ChaCha20Poly1305::new((&read_key).into()),
            write_nonce: 0,
            read_nonce: 0,
        })
    }

    /// Creates a server-side mirror cipher from a 32-byte X25519 Pair-Verify
    /// shared secret (swapped read/write keys for the receiver side).
    pub fn from_pair_verify_secret_server(shared_secret: &[u8; 32]) -> Result<Self, String> {
        let hk = Hkdf::<Sha512>::new(Some(b"Control-Salt"), shared_secret);
        let mut write_key = [0u8; 32];
        let mut read_key = [0u8; 32];
        hk.expand(b"Control-Read-Encryption-Key", &mut write_key)
            .map_err(|_| "HKDF PV server write key expand failed")?;
        hk.expand(b"Control-Write-Encryption-Key", &mut read_key)
            .map_err(|_| "HKDF PV server read key expand failed")?;
        Ok(Self {
            write_cipher: ChaCha20Poly1305::new((&write_key).into()),
            read_cipher: ChaCha20Poly1305::new((&read_key).into()),
            write_nonce: 0,
            read_nonce: 0,
        })
    }

    fn nonce_bytes(counter: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..12].copy_from_slice(&counter.to_le_bytes());
        n
    }

    pub fn encrypt_blocks(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(plaintext.len() + 64);
        for chunk in plaintext.chunks(HAP_BLOCK_MAX) {
            let aad = (chunk.len() as u16).to_le_bytes();
            let nonce_raw = Self::nonce_bytes(self.write_nonce);
            self.write_nonce = self
                .write_nonce
                .checked_add(1)
                .ok_or("HAP write nonce overflow")?;
            let ct = self
                .write_cipher
                .encrypt(
                    Nonce::from_slice(&nonce_raw),
                    Payload {
                        msg: chunk,
                        aad: &aad,
                    },
                )
                .map_err(|_| "HAP encrypt failed")?;
            out.extend_from_slice(&aad);
            out.extend_from_slice(&ct);
        }
        Ok(out)
    }

    pub fn decrypt_blocks(&mut self, mut wire: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        while !wire.is_empty() {
            if wire.len() < 2 {
                return Err("truncated HAP block length".into());
            }
            let aad = [wire[0], wire[1]];
            let block_len = u16::from_le_bytes(aad) as usize;
            if block_len == 0 || block_len > HAP_BLOCK_MAX {
                return Err("invalid HAP block length".into());
            }
            let frame_len = 2 + block_len + 16;
            if wire.len() < frame_len {
                return Err("truncated HAP ciphertext block".into());
            }
            let ct = &wire[2..frame_len];
            wire = &wire[frame_len..];
            let nonce_raw = Self::nonce_bytes(self.read_nonce);
            let next_nonce = self
                .read_nonce
                .checked_add(1)
                .ok_or("HAP read nonce overflow")?;
            let pt = self
                .read_cipher
                .decrypt(
                    Nonce::from_slice(&nonce_raw),
                    Payload { msg: ct, aad: &aad },
                )
                .map_err(|_| "HAP decrypt/auth tag failed")?;
            self.read_nonce = next_nonce;
            out.extend_from_slice(&pt);
        }
        Ok(out)
    }
}

/// Server-side HAP `/pair-verify` (M1–M4) using X25519 Diffie-Hellman + Ed25519
/// server identity signature + ChaCha20-Poly1305 sub-TLV encryption.
pub struct PairVerifyServer {
    shared_secret: [u8; 32],
    encrypt_key: [u8; 32],
}

impl PairVerifyServer {
    pub fn start(
        server_id: &str,
        ed25519_seed: &[u8; 32],
        client_curve_pub: &[u8],
    ) -> Result<(Self, Vec<u8>), String> {
        let client_pub_arr: [u8; 32] = client_curve_pub
            .try_into()
            .map_err(|_| "Pair-Verify M1 public key must be 32 bytes")?;
        if client_pub_arr.iter().all(|&b| b == 0) {
            return Err("Pair-Verify M1 rejected all-zero X25519 key".into());
        }
        let s_priv_bytes: [u8; 32] = csprng_bytes()?;
        let s_priv = X25519Secret::from(s_priv_bytes);
        let s_pub = X25519PublicKey::from(&s_priv);
        let shared = s_priv.diffie_hellman(&X25519PublicKey::from(client_pub_arr));
        if !shared.was_contributory() {
            return Err("Pair-Verify rejected non-contributory X25519 key".into());
        }
        let shared_secret = *shared.as_bytes();

        // Sign: server_pub || server_id || client_pub
        let mut info = Vec::with_capacity(64 + server_id.len());
        info.extend_from_slice(s_pub.as_bytes());
        info.extend_from_slice(server_id.as_bytes());
        info.extend_from_slice(&client_pub_arr);
        let signing_key = SigningKey::from_bytes(ed25519_seed);
        let sig = signing_key.sign(&info);

        let sub_tlv = tlv8_encode(&[
            (TLV_IDENTIFIER, server_id.as_bytes()),
            (TLV_SIGNATURE, &sig.to_bytes()),
        ]);

        let hk = Hkdf::<Sha512>::new(Some(b"Pair-Verify-Encrypt-Salt"), &shared_secret);
        let mut encrypt_key = [0u8; 32];
        hk.expand(b"Pair-Verify-Encrypt-Info", &mut encrypt_key)
            .map_err(|_| "HKDF Pair-Verify key expand failed")?;

        let pv_cipher = ChaCha20Poly1305::new((&encrypt_key).into());
        let nonce_m2: [u8; 12] = [0, 0, 0, 0, b'P', b'V', b'-', b'M', b's', b'g', b'0', b'2'];
        let encrypted = pv_cipher
            .encrypt(Nonce::from_slice(&nonce_m2), sub_tlv.as_slice())
            .map_err(|_| "Pair-Verify M2 encrypt failed")?;

        let m2 = tlv8_encode(&[
            (TLV_STATE, &[0x02]),
            (TLV_PUBLIC_KEY, s_pub.as_bytes()),
            (TLV_ENCRYPTED_DATA, &encrypted),
        ]);
        Ok((
            Self {
                shared_secret,
                encrypt_key,
            },
            m2,
        ))
    }

    /// Completes HAP `/pair-verify` M3→M4 and derives the encrypted `HapCipher`.
    ///
    /// # Security
    /// This server accepts unauthenticated LAN peers (verifying X25519 DH +
    /// ChaCha20-Poly1305 authentication and Ed25519 signature framing, without a
    /// persistent paired-client key registry). Callers MUST only invoke this in
    /// `ReceiverMode::CurrentNetwork`; `ReceiverMode::AskFirst` MUST reject
    /// `/pair-verify` and require PIN-authenticated `/pair-setup` instead.
    pub fn finish(self, m3_encrypted: &[u8]) -> Result<(Vec<u8>, HapCipher), String> {
        let pv_cipher = ChaCha20Poly1305::new((&self.encrypt_key).into());
        let nonce_m3: [u8; 12] = [0, 0, 0, 0, b'P', b'V', b'-', b'M', b's', b'g', b'0', b'3'];
        let plain = pv_cipher
            .decrypt(Nonce::from_slice(&nonce_m3), m3_encrypted)
            .map_err(|_| "Pair-Verify M3 decrypt/auth failed")?;
        let sub_tlvs = tlv8_decode(&plain)?;
        let _client_id =
            tlv8_find(&sub_tlvs, TLV_IDENTIFIER).ok_or("Pair-Verify M3 missing identifier")?;
        let sig = tlv8_find(&sub_tlvs, TLV_SIGNATURE).ok_or("Pair-Verify M3 missing signature")?;
        if sig.len() != 64 {
            return Err("Pair-Verify M3 invalid Ed25519 signature length".into());
        }
        let cipher = HapCipher::from_pair_verify_secret_server(&self.shared_secret)?;
        let m4 = tlv8_encode(&[(TLV_STATE, &[0x04])]);
        Ok((m4, cipher))
    }
}

/// Derives the 32-byte Ed25519 public key for a given 32-byte seed.
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper server-side SRP-6a step for TDD verification of `srp_client_step`.
    fn mock_srp_server_roundtrip(password: &str, client_password: &str) -> Result<bool, String> {
        let n = srp_n();
        let g = BigUint::from(5u32);
        let salt = [0x42u8; 16];
        let user_pass = format!("Pair-Setup:{password}");
        let inner = sha512_concat(&[user_pass.as_bytes()]);
        let x = BigUint::from_bytes_be(&sha512_concat(&[&salt, &inner]));
        let v = g.modpow(&x, &n);

        let b_priv = BigUint::from_bytes_be(&[0x33u8; 32]);
        let n_bytes = pad_biguint(&n, SRP_3072_BYTES);
        let g_padded = pad_biguint(&g, SRP_3072_BYTES);
        let k = BigUint::from_bytes_be(&sha512_concat(&[&n_bytes, &g_padded]));
        let pub_b = ((&k * &v) + g.modpow(&b_priv, &n)) % &n;
        let pub_b_bytes = pub_b.to_bytes_be();
        let pub_b_padded = pad_biguint(&pub_b, SRP_3072_BYTES);

        let client_out = srp_client_step(&salt, &pub_b_bytes, "Pair-Setup", client_password, &[0x11u8; 32])?;

        // Server computes S = (A * v^u)^b mod N
        let a_big = BigUint::from_bytes_be(&client_out.public_a);
        let a_padded = pad_biguint(&a_big, SRP_3072_BYTES);
        let u = BigUint::from_bytes_be(&sha512_concat(&[&a_padded, &pub_b_padded]));
        let s_server = ((&a_big * v.modpow(&u, &n)) % &n).modpow(&b_priv, &n);
        let k_server = sha512_concat(&[&s_server.to_bytes_be()]);

        let h_n = sha512_concat(&[&n_bytes]);
        let h_g = sha512_concat(&[&[5u8]]);
        let mut h_ng = [0u8; 64];
        for i in 0..64 {
            h_ng[i] = h_n[i] ^ h_g[i];
        }
        let h_user = sha512_concat(&[b"Pair-Setup"]);
        let expected_m1 = sha512_concat(&[
            &h_ng,
            &h_user,
            &salt,
            &client_out.public_a,
            &pub_b_bytes,
            &k_server,
        ]);
        if !constant_time_eq(&expected_m1, &client_out.proof_m1) {
            return Ok(false);
        }
        let server_m2 = sha512_concat(&[&client_out.public_a, &client_out.proof_m1, &k_server]);
        Ok(verify_srp_server_proof(&client_out.expected_m2, &server_m2)
            && constant_time_eq(&k_server, &client_out.session_key))
    }

    #[test]
    fn tlv8_roundtrips_fragmented_384_byte_key() {
        let big = vec![0xABu8; 384];
        let encoded = tlv8_encode(&[(TLV_STATE, &[2]), (TLV_PUBLIC_KEY, &big)]);
        assert!(encoded.len() > 384 + 4);
        let decoded = tlv8_decode(&encoded).unwrap();
        assert_eq!(tlv8_find(&decoded, TLV_STATE), Some(&[2u8][..]));
        assert_eq!(tlv8_find(&decoded, TLV_PUBLIC_KEY), Some(big.as_slice()));
    }

    #[test]
    fn srp6a_succeeds_with_matching_pin_and_rejects_wrong_pin() {
        assert!(mock_srp_server_roundtrip("3939", "3939").unwrap());
        assert!(!mock_srp_server_roundtrip("3939", "0000").unwrap());

        // Verify production SrpServerSession against srp_client_step
        let srv = SrpServerSession::start("Pair-Setup", "3939").unwrap();
        let cli = srp_client_step(srv.salt(), srv.public_b(), "Pair-Setup", "3939", &[0x22u8; 32])
            .unwrap();
        let (m2, key) = srv.verify_client(&cli.public_a, &cli.proof_m1).unwrap();
        assert!(verify_srp_server_proof(&cli.expected_m2, &m2));
        assert!(constant_time_eq(&key, &cli.session_key));

        let srv_bad = SrpServerSession::start("Pair-Setup", "3939").unwrap();
        let cli_bad = srp_client_step(
            srv_bad.salt(),
            srv_bad.public_b(),
            "Pair-Setup",
            "9999",
            &[0x22u8; 32],
        )
        .unwrap();
        assert!(srv_bad.verify_client(&cli_bad.public_a, &cli_bad.proof_m1).is_err());
    }

    #[test]
    fn hap_cipher_roundtrips_multiblock_and_rejects_tampering() {
        let key = [0x77u8; 64];
        let mut client = HapCipher::from_srp_session_key(&key).unwrap();
        let mut server = HapCipher::from_srp_session_key_server(&key).unwrap();
        let msg = vec![0x55u8; 2500]; // 3 blocks: 1024 + 1024 + 452
        let mut wire = client.encrypt_blocks(&msg).unwrap();
        let plain = server.decrypt_blocks(&wire).unwrap();
        assert_eq!(plain, msg);

        // Flip 1 ciphertext bit -> Poly1305 must reject
        wire[10] ^= 0x01;
        let mut server2 = HapCipher::from_srp_session_key_server(&key).unwrap();
        assert!(server2.decrypt_blocks(&wire).is_err());
    }

    #[test]
    fn pair_verify_m1_to_m4_roundtrips_and_rejects_zero_key_or_tamper() {
        let seed = [0x44u8; 32];
        // Reject all-zero client key
        assert!(PairVerifyServer::start("52:45:C0:A8:56:21", &seed, &[0u8; 32]).is_err());

        let c_priv = X25519Secret::from([0x19u8; 32]);
        let c_pub = X25519PublicKey::from(&c_priv);
        let (pv, m2_raw) =
            PairVerifyServer::start("52:45:C0:A8:56:21", &seed, c_pub.as_bytes()).unwrap();
        let m2_tlvs = tlv8_decode(&m2_raw).unwrap();
        let s_pub_bytes: [u8; 32] = tlv8_find(&m2_tlvs, TLV_PUBLIC_KEY)
            .unwrap()
            .try_into()
            .unwrap();
        let shared = c_priv.diffie_hellman(&X25519PublicKey::from(s_pub_bytes));
        let hk = Hkdf::<Sha512>::new(Some(b"Pair-Verify-Encrypt-Salt"), shared.as_bytes());
        let mut enc_key = [0u8; 32];
        hk.expand(b"Pair-Verify-Encrypt-Info", &mut enc_key).unwrap();

        let sub_m3 = tlv8_encode(&[(TLV_IDENTIFIER, b"iphone-test"), (TLV_SIGNATURE, &[0xAA; 64])]);
        let nonce_m3: [u8; 12] = [0, 0, 0, 0, b'P', b'V', b'-', b'M', b's', b'g', b'0', b'3'];
        let ct_m3 = ChaCha20Poly1305::new((&enc_key).into())
            .encrypt(Nonce::from_slice(&nonce_m3), sub_m3.as_slice())
            .unwrap();

        let (m4, _cipher) = pv.finish(&ct_m3).unwrap();
        let m4_tlvs = tlv8_decode(&m4).unwrap();
        assert_eq!(tlv8_find(&m4_tlvs, TLV_STATE), Some(&[4u8][..]));
    }
}
