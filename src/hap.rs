// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust HomeKit Accessory Protocol (HAP) primitives for AirPlay 2:
//! - TLV8 encoder/decoder with RFC/HAP >255-byte fragmentation
//! - RFC 5054 3072-bit SRP-6a (SHA-512) Pair-Setup (transient M1–M4 and full M1–M6)
//! - X25519 + Ed25519 Pair-Verify (M1–M4) client and server
//! - Private (`0600`) persistent AirPlay pairing credential store
//! - HKDF-SHA512 session key derivation & ChaCha20-Poly1305 framed RTSP cipher

#![forbid(unsafe_code)]

use crate::airplay::constant_time_eq;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use num_bigint::BigUint;
use renku_kit::os_util::{atomic_write_private, read_bounded_file_nofollow, user_home_dir};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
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
pub const TLV_NAME: u8 = 0x11;
pub const TLV_FLAGS: u8 = 0x13;

pub const HAP_FLAG_TRANSIENT: u32 = 0x0000_0010;
pub const HAP_BLOCK_MAX: usize = 1024;
const SRP_3072_BYTES: usize = 384;
const MAX_PAIRING_STORE_BYTES: usize = 128 * 1024;
const MAX_STORED_PAIRINGS: usize = 64;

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

    /// Creates a client-side cipher from a 32-byte X25519 Pair-Verify shared secret.
    pub fn from_pair_verify_secret(shared_secret: &[u8; 32]) -> Result<Self, String> {
        let hk = Hkdf::<Sha512>::new(Some(b"Control-Salt"), shared_secret);
        let mut write_key = [0u8; 32];
        let mut read_key = [0u8; 32];
        hk.expand(b"Control-Write-Encryption-Key", &mut write_key)
            .map_err(|_| "HKDF PV client write key expand failed")?;
        hk.expand(b"Control-Read-Encryption-Key", &mut read_key)
            .map_err(|_| "HKDF PV client read key expand failed")?;
        Ok(Self {
            write_cipher: ChaCha20Poly1305::new((&write_key).into()),
            read_cipher: ChaCha20Poly1305::new((&read_key).into()),
            write_nonce: 0,
            read_nonce: 0,
        })
    }

    /// Creates a client-side cipher for the AirPlay 2 encrypted `EventChannel`
    /// (`Events-Salt`, writing with `Events-Read-Encryption-Key` and reading
    /// with `Events-Write-Encryption-Key` per Apple AirPlay 2 spec).
    pub fn from_events_secret(shared_secret: &[u8; 32]) -> Result<Self, String> {
        let hk = Hkdf::<Sha512>::new(Some(b"Events-Salt"), shared_secret);
        let mut write_key = [0u8; 32];
        let mut read_key = [0u8; 32];
        hk.expand(b"Events-Read-Encryption-Key", &mut write_key)
            .map_err(|_| "HKDF Events client write key expand failed")?;
        hk.expand(b"Events-Write-Encryption-Key", &mut read_key)
            .map_err(|_| "HKDF Events client read key expand failed")?;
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

/// Long-term Ed25519 credentials produced by full HAP Pair-Setup (M1–M6) and
/// reused for zero-PIN reconnection via `POST /pair-verify` (M1–M4).
#[derive(Clone, PartialEq, Eq)]
pub struct HapCredentials {
    pub atv_id: Vec<u8>,
    pub atv_ltpk: [u8; 32],
    pub client_id: Vec<u8>,
    pub client_ltsk: [u8; 32],
}

impl std::fmt::Debug for HapCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HapCredentials")
            .field("atv_id_len", &self.atv_id.len())
            .field("client_id_len", &self.client_id.len())
            .field("client_ltsk", &"<redacted>")
            .finish()
    }
}

/// Encodes `{"name": name}` using Apple's OPACK binary format for HAP M5
/// (`TLV_NAME = 0x11`).
pub fn opack_encode_name(name: &str) -> Vec<u8> {
    let mut end = 0usize;
    for (idx, ch) in name.char_indices() {
        let next = idx + ch.len_utf8();
        if next > 255 {
            break;
        }
        end = next;
    }
    let bytes = &name.as_bytes()[..end];
    let mut out = Vec::with_capacity(8 + bytes.len());
    out.push(0xE1); // 1-entry dictionary
    out.push(0x44); // 4-byte UTF-8 key "name"
    out.extend_from_slice(b"name");
    if bytes.len() <= 0x20 {
        out.push(0x40 + bytes.len() as u8);
    } else {
        out.push(0x61);
        out.push(bytes.len() as u8);
    }
    out.extend_from_slice(bytes);
    out
}

fn hkdf_sha512_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; 32], String> {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .map_err(|_| "HKDF-SHA512 expand failed".to_string())?;
    Ok(out)
}

fn verify_ed25519_sig(pub_bytes: &[u8; 32], msg: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Ed25519 signature must be 64 bytes")?;
    let vk = VerifyingKey::from_bytes(pub_bytes)
        .map_err(|_| "invalid Ed25519 public key")?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(msg, &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

/// Client-side state between sending HAP Pair-Setup M5 and verifying M6.
pub struct PairSetupM5State {
    enc_key: [u8; 32],
    session_key: [u8; 64],
    client_id: Vec<u8>,
    client_ltsk: [u8; 32],
}

impl PairSetupM5State {
    /// Builds the HAP Pair-Setup M5 TLV payload (`State=0x05`, encrypted `PS-Msg05`)
    /// signing our long-term Ed25519 identity with the SRP session key `K`.
    pub fn build(
        session_key: &[u8; 64],
        client_id: &[u8],
        client_ltsk: &[u8; 32],
        client_name: &str,
    ) -> Result<(Self, Vec<u8>), String> {
        if client_id.is_empty() {
            return Err("Pair-Setup M5 client_id must not be empty".into());
        }
        let ios_device_x = hkdf_sha512_32(
            b"Pair-Setup-Controller-Sign-Salt",
            session_key,
            b"Pair-Setup-Controller-Sign-Info",
        )?;
        let enc_key = hkdf_sha512_32(
            b"Pair-Setup-Encrypt-Salt",
            session_key,
            b"Pair-Setup-Encrypt-Info",
        )?;
        let signing_key = SigningKey::from_bytes(client_ltsk);
        let client_ltpk = signing_key.verifying_key().to_bytes();

        let mut device_info = Vec::with_capacity(32 + client_id.len() + 32);
        device_info.extend_from_slice(&ios_device_x);
        device_info.extend_from_slice(client_id);
        device_info.extend_from_slice(&client_ltpk);
        let sig = signing_key.sign(&device_info).to_bytes();

        let opack_name = (!client_name.is_empty()).then(|| opack_encode_name(client_name));
        let mut sub_items: Vec<(u8, &[u8])> = vec![
            (TLV_IDENTIFIER, client_id),
            (TLV_PUBLIC_KEY, &client_ltpk),
            (TLV_SIGNATURE, &sig),
        ];
        if let Some(ref encoded_name) = opack_name {
            sub_items.push((TLV_NAME, encoded_name));
        }
        let sub_tlv = tlv8_encode(&sub_items);

        let nonce_m5: [u8; 12] = [0, 0, 0, 0, b'P', b'S', b'-', b'M', b's', b'g', b'0', b'5'];
        let encrypted = ChaCha20Poly1305::new((&enc_key).into())
            .encrypt(Nonce::from_slice(&nonce_m5), sub_tlv.as_slice())
            .map_err(|_| "Pair-Setup M5 encrypt failed")?;

        let m5 = tlv8_encode(&[(TLV_STATE, &[0x05]), (TLV_ENCRYPTED_DATA, &encrypted)]);
        Ok((
            Self {
                enc_key,
                session_key: *session_key,
                client_id: client_id.to_vec(),
                client_ltsk: *client_ltsk,
            },
            m5,
        ))
    }

    /// Decrypts and cryptographically verifies HAP Pair-Setup M6 (`PS-Msg06`),
    /// returning long-term [`HapCredentials`] for subsequent `/pair-verify`.
    pub fn verify_m6(self, m6_encrypted: &[u8]) -> Result<HapCredentials, String> {
        let nonce_m6: [u8; 12] = [0, 0, 0, 0, b'P', b'S', b'-', b'M', b's', b'g', b'0', b'6'];
        let plain = ChaCha20Poly1305::new((&self.enc_key).into())
            .decrypt(Nonce::from_slice(&nonce_m6), m6_encrypted)
            .map_err(|_| "Pair-Setup M6 decrypt/auth failed")?;
        let sub_tlvs = tlv8_decode(&plain)?;
        let atv_id = tlv8_find(&sub_tlvs, TLV_IDENTIFIER)
            .filter(|v| !v.is_empty())
            .ok_or("Pair-Setup M6 missing accessory identifier")?
            .to_vec();
        let atv_ltpk_slice =
            tlv8_find(&sub_tlvs, TLV_PUBLIC_KEY).ok_or("Pair-Setup M6 missing accessory public key")?;
        let atv_ltpk: [u8; 32] = atv_ltpk_slice
            .try_into()
            .map_err(|_| "Pair-Setup M6 accessory public key must be 32 bytes")?;
        let atv_sig =
            tlv8_find(&sub_tlvs, TLV_SIGNATURE).ok_or("Pair-Setup M6 missing accessory signature")?;

        let accessory_x = hkdf_sha512_32(
            b"Pair-Setup-Accessory-Sign-Salt",
            &self.session_key,
            b"Pair-Setup-Accessory-Sign-Info",
        )?;
        let mut accessory_info = Vec::with_capacity(32 + atv_id.len() + 32);
        accessory_info.extend_from_slice(&accessory_x);
        accessory_info.extend_from_slice(&atv_id);
        accessory_info.extend_from_slice(&atv_ltpk);
        verify_ed25519_sig(&atv_ltpk, &accessory_info, atv_sig)?;

        Ok(HapCredentials {
            atv_id,
            atv_ltpk,
            client_id: self.client_id,
            client_ltsk: self.client_ltsk,
        })
    }
}

/// Verified server-side HAP Pair-Setup M5→M6 output.
pub struct PairSetupM5Result {
    pub m6_tlv: Vec<u8>,
    pub client_id: Vec<u8>,
    pub client_ltpk: [u8; 32],
}

/// Server-side HAP Pair-Setup M5→M6 verification and accessory identity response.
pub fn handle_pair_setup_m5_server(
    session_key: &[u8; 64],
    server_id: &str,
    server_ed25519_seed: &[u8; 32],
    m5_encrypted: &[u8],
) -> Result<PairSetupM5Result, String> {
    let enc_key = hkdf_sha512_32(
        b"Pair-Setup-Encrypt-Salt",
        session_key,
        b"Pair-Setup-Encrypt-Info",
    )?;
    let nonce_m5: [u8; 12] = [0, 0, 0, 0, b'P', b'S', b'-', b'M', b's', b'g', b'0', b'5'];
    let plain = ChaCha20Poly1305::new((&enc_key).into())
        .decrypt(Nonce::from_slice(&nonce_m5), m5_encrypted)
        .map_err(|_| "Pair-Setup M5 decrypt/auth failed")?;
    let sub_tlvs = tlv8_decode(&plain)?;
    let client_id = tlv8_find(&sub_tlvs, TLV_IDENTIFIER)
        .filter(|v| !v.is_empty())
        .ok_or("Pair-Setup M5 missing controller identifier")?
        .to_vec();
    let client_ltpk: [u8; 32] = tlv8_find(&sub_tlvs, TLV_PUBLIC_KEY)
        .ok_or("Pair-Setup M5 missing controller public key")?
        .try_into()
        .map_err(|_| "Pair-Setup M5 controller public key must be 32 bytes")?;
    let client_sig =
        tlv8_find(&sub_tlvs, TLV_SIGNATURE).ok_or("Pair-Setup M5 missing controller signature")?;

    let ios_device_x = hkdf_sha512_32(
        b"Pair-Setup-Controller-Sign-Salt",
        session_key,
        b"Pair-Setup-Controller-Sign-Info",
    )?;
    let mut device_info = Vec::with_capacity(32 + client_id.len() + 32);
    device_info.extend_from_slice(&ios_device_x);
    device_info.extend_from_slice(&client_id);
    device_info.extend_from_slice(&client_ltpk);
    verify_ed25519_sig(&client_ltpk, &device_info, client_sig)?;

    let accessory_x = hkdf_sha512_32(
        b"Pair-Setup-Accessory-Sign-Salt",
        session_key,
        b"Pair-Setup-Accessory-Sign-Info",
    )?;
    let signing_key = SigningKey::from_bytes(server_ed25519_seed);
    let server_ltpk = signing_key.verifying_key().to_bytes();
    let mut accessory_info = Vec::with_capacity(32 + server_id.len() + 32);
    accessory_info.extend_from_slice(&accessory_x);
    accessory_info.extend_from_slice(server_id.as_bytes());
    accessory_info.extend_from_slice(&server_ltpk);
    let server_sig = signing_key.sign(&accessory_info).to_bytes();

    let sub_m6 = tlv8_encode(&[
        (TLV_IDENTIFIER, server_id.as_bytes()),
        (TLV_PUBLIC_KEY, &server_ltpk),
        (TLV_SIGNATURE, &server_sig),
    ]);
    let nonce_m6: [u8; 12] = [0, 0, 0, 0, b'P', b'S', b'-', b'M', b's', b'g', b'0', b'6'];
    let encrypted_m6 = ChaCha20Poly1305::new((&enc_key).into())
        .encrypt(Nonce::from_slice(&nonce_m6), sub_m6.as_slice())
        .map_err(|_| "Pair-Setup M6 encrypt failed")?;
    let m6_tlv = tlv8_encode(&[(TLV_STATE, &[0x06]), (TLV_ENCRYPTED_DATA, &encrypted_m6)]);
    Ok(PairSetupM5Result {
        m6_tlv,
        client_id,
        client_ltpk,
    })
}

/// Client-side HAP `/pair-verify` (M1–M4) using X25519 DH + Ed25519 mutual
/// identity authentication against persisted [`HapCredentials`].
pub struct PairVerifyClient {
    client_secret: X25519Secret,
    client_pub: [u8; 32],
}

impl PairVerifyClient {
    pub fn start_m1() -> Result<(Self, Vec<u8>), String> {
        let priv_bytes: [u8; 32] = csprng_bytes()?;
        let client_secret = X25519Secret::from(priv_bytes);
        let client_pub = *X25519PublicKey::from(&client_secret).as_bytes();
        let m1 = tlv8_encode(&[(TLV_STATE, &[0x01]), (TLV_PUBLIC_KEY, &client_pub)]);
        Ok((
            Self {
                client_secret,
                client_pub,
            },
            m1,
        ))
    }

    /// Processes server M2 (`server_pub`, `m2_encrypted`), verifies the server's
    /// Ed25519 signature against `creds.atv_ltpk`, and builds M3 (`PV-Msg03`).
    /// Returns `(shared_secret, m3_tlv)`.
    pub fn process_m2_build_m3(
        self,
        creds: &HapCredentials,
        server_pub: &[u8],
        m2_encrypted: &[u8],
    ) -> Result<([u8; 32], Vec<u8>), String> {
        let server_pub_arr: [u8; 32] = server_pub
            .try_into()
            .map_err(|_| "Pair-Verify M2 public key must be 32 bytes")?;
        if server_pub_arr.iter().all(|&b| b == 0) {
            return Err("Pair-Verify M2 rejected all-zero X25519 key".into());
        }
        let shared = self
            .client_secret
            .diffie_hellman(&X25519PublicKey::from(server_pub_arr));
        if !shared.was_contributory() {
            return Err("Pair-Verify M2 rejected non-contributory X25519 key".into());
        }
        let shared_secret = *shared.as_bytes();
        let pv_key = hkdf_sha512_32(
            b"Pair-Verify-Encrypt-Salt",
            &shared_secret,
            b"Pair-Verify-Encrypt-Info",
        )?;
        let pv_cipher = ChaCha20Poly1305::new((&pv_key).into());

        let nonce_m2: [u8; 12] = [0, 0, 0, 0, b'P', b'V', b'-', b'M', b's', b'g', b'0', b'2'];
        let plain_m2 = pv_cipher
            .decrypt(Nonce::from_slice(&nonce_m2), m2_encrypted)
            .map_err(|_| "Pair-Verify M2 decrypt/auth failed")?;
        let sub_m2 = tlv8_decode(&plain_m2)?;
        let atv_id =
            tlv8_find(&sub_m2, TLV_IDENTIFIER).ok_or("Pair-Verify M2 missing identifier")?;
        let atv_sig =
            tlv8_find(&sub_m2, TLV_SIGNATURE).ok_or("Pair-Verify M2 missing signature")?;
        if !constant_time_eq(atv_id, &creds.atv_id) {
            return Err("Pair-Verify M2 accessory identifier mismatch".into());
        }

        let mut server_info = Vec::with_capacity(64 + atv_id.len());
        server_info.extend_from_slice(&server_pub_arr);
        server_info.extend_from_slice(atv_id);
        server_info.extend_from_slice(&self.client_pub);
        verify_ed25519_sig(&creds.atv_ltpk, &server_info, atv_sig)?;

        let mut client_info = Vec::with_capacity(64 + creds.client_id.len());
        client_info.extend_from_slice(&self.client_pub);
        client_info.extend_from_slice(&creds.client_id);
        client_info.extend_from_slice(&server_pub_arr);
        let client_sig = SigningKey::from_bytes(&creds.client_ltsk)
            .sign(&client_info)
            .to_bytes();

        let sub_m3 = tlv8_encode(&[
            (TLV_IDENTIFIER, &creds.client_id),
            (TLV_SIGNATURE, &client_sig),
        ]);
        let nonce_m3: [u8; 12] = [0, 0, 0, 0, b'P', b'V', b'-', b'M', b's', b'g', b'0', b'3'];
        let enc_m3 = pv_cipher
            .encrypt(Nonce::from_slice(&nonce_m3), sub_m3.as_slice())
            .map_err(|_| "Pair-Verify M3 encrypt failed")?;
        let m3 = tlv8_encode(&[(TLV_STATE, &[0x03]), (TLV_ENCRYPTED_DATA, &enc_m3)]);
        Ok((shared_secret, m3))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd-length hex string".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "non-UTF-8 hex")?;
        let byte = u8::from_str_radix(s, 16).map_err(|_| "invalid hex digit")?;
        out.push(byte);
    }
    Ok(out)
}

#[derive(Serialize, Deserialize)]
struct StoredPairingEntry {
    device_key: String,
    atv_id_hex: String,
    atv_ltpk_hex: String,
    client_id_hex: String,
    client_ltsk_hex: String,
}

#[derive(Default, Serialize, Deserialize)]
struct StoredPairingFile {
    version: u32,
    entries: Vec<StoredPairingEntry>,
}

/// Private (`0600`) persistent store of AirPlay 2 HAP pairing credentials so
/// previously paired Apple TVs reconnect via `/pair-verify` without re-prompting
/// for a 4-digit on-screen PIN.
pub struct AirPlayPairingStore;

impl AirPlayPairingStore {
    pub fn default_path() -> PathBuf {
        #[cfg(target_os = "haiku")]
        {
            user_home_dir("/boot/home")
                .join("config/settings/RenkuCast/airplay_pairings.json")
        }
        #[cfg(not(target_os = "haiku"))]
        {
            user_home_dir("/tmp").join(".config/renku-cast/airplay_pairings.json")
        }
    }

    fn normalize_key(device_key: &str) -> String {
        device_key.trim().to_ascii_lowercase()
    }

    fn read_file(path: &Path) -> StoredPairingFile {
        let Ok(raw) = read_bounded_file_nofollow(path, MAX_PAIRING_STORE_BYTES) else {
            return StoredPairingFile {
                version: 1,
                entries: Vec::new(),
            };
        };
        serde_json::from_str(&raw).unwrap_or(StoredPairingFile {
            version: 1,
            entries: Vec::new(),
        })
    }

    pub fn load_from(path: &Path, device_key: &str) -> Option<HapCredentials> {
        let key = Self::normalize_key(device_key);
        if key.is_empty() {
            return None;
        }
        let file = Self::read_file(path);
        let entry = file.entries.into_iter().find(|e| e.device_key == key)?;
        let atv_id = hex_decode(&entry.atv_id_hex).ok()?;
        let atv_ltpk: [u8; 32] = hex_decode(&entry.atv_ltpk_hex).ok()?.try_into().ok()?;
        let client_id = hex_decode(&entry.client_id_hex).ok()?;
        let client_ltsk: [u8; 32] = hex_decode(&entry.client_ltsk_hex).ok()?.try_into().ok()?;
        Some(HapCredentials {
            atv_id,
            atv_ltpk,
            client_id,
            client_ltsk,
        })
    }

    pub fn save_to(path: &Path, device_key: &str, creds: &HapCredentials) -> Result<(), String> {
        let key = Self::normalize_key(device_key);
        if key.is_empty() {
            return Err("empty AirPlay device key".into());
        }
        let mut file = Self::read_file(path);
        file.version = 1;
        file.entries.retain(|e| e.device_key != key);
        file.entries.push(StoredPairingEntry {
            device_key: key,
            atv_id_hex: hex_encode(&creds.atv_id),
            atv_ltpk_hex: hex_encode(&creds.atv_ltpk),
            client_id_hex: hex_encode(&creds.client_id),
            client_ltsk_hex: hex_encode(&creds.client_ltsk),
        });
        if file.entries.len() > MAX_STORED_PAIRINGS {
            let drain_count = file.entries.len() - MAX_STORED_PAIRINGS;
            file.entries.drain(0..drain_count);
        }
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|e| format!("serialize AirPlay pairings failed: {e}"))?;
        atomic_write_private(path, &json)
    }

    pub fn remove_from(path: &Path, device_key: &str) -> Result<(), String> {
        let key = Self::normalize_key(device_key);
        if key.is_empty() || !path.exists() {
            return Ok(());
        }
        let mut file = Self::read_file(path);
        let prev_len = file.entries.len();
        file.entries.retain(|e| e.device_key != key);
        if file.entries.len() == prev_len {
            return Ok(());
        }
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|e| format!("serialize AirPlay pairings failed: {e}"))?;
        atomic_write_private(path, &json)
    }

    pub fn load(device_key: &str) -> Option<HapCredentials> {
        Self::load_from(&Self::default_path(), device_key)
    }

    pub fn save(device_key: &str, creds: &HapCredentials) -> Result<(), String> {
        Self::save_to(&Self::default_path(), device_key, creds)
    }

    pub fn remove(device_key: &str) -> Result<(), String> {
        Self::remove_from(&Self::default_path(), device_key)
    }
}

/// Server-side HAP `/pair-verify` (M1–M4) using X25519 Diffie-Hellman + Ed25519
/// server identity signature + ChaCha20-Poly1305 sub-TLV encryption.
pub struct PairVerifyServer {
    shared_secret: [u8; 32],
    encrypt_key: [u8; 32],
    server_pub: [u8; 32],
    client_pub: [u8; 32],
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
                server_pub: *s_pub.as_bytes(),
                client_pub: client_pub_arr,
            },
            m2,
        ))
    }

    /// Completes HAP `/pair-verify` M3→M4 with optional paired-client Ed25519
    /// verification. When `require_paired` is `true`, unknown clients are
    /// rejected; whenever `lookup_ltpk` returns a known public key, the M3
    /// Ed25519 signature over `client_pub || client_id || server_pub` is verified.
    pub fn finish_with_lookup<F>(
        self,
        m3_encrypted: &[u8],
        require_paired: bool,
        lookup_ltpk: F,
    ) -> Result<(Vec<u8>, HapCipher), String>
    where
        F: FnOnce(&[u8]) -> Option<[u8; 32]>,
    {
        let pv_cipher = ChaCha20Poly1305::new((&self.encrypt_key).into());
        let nonce_m3: [u8; 12] = [0, 0, 0, 0, b'P', b'V', b'-', b'M', b's', b'g', b'0', b'3'];
        let plain = pv_cipher
            .decrypt(Nonce::from_slice(&nonce_m3), m3_encrypted)
            .map_err(|_| "Pair-Verify M3 decrypt/auth failed")?;
        let sub_tlvs = tlv8_decode(&plain)?;
        let client_id =
            tlv8_find(&sub_tlvs, TLV_IDENTIFIER).ok_or("Pair-Verify M3 missing identifier")?;
        let sig = tlv8_find(&sub_tlvs, TLV_SIGNATURE).ok_or("Pair-Verify M3 missing signature")?;
        if sig.len() != 64 {
            return Err("Pair-Verify M3 invalid Ed25519 signature length".into());
        }
        if let Some(client_ltpk) = lookup_ltpk(client_id) {
            let mut client_info = Vec::with_capacity(64 + client_id.len());
            client_info.extend_from_slice(&self.client_pub);
            client_info.extend_from_slice(client_id);
            client_info.extend_from_slice(&self.server_pub);
            verify_ed25519_sig(&client_ltpk, &client_info, sig)?;
        } else if require_paired {
            return Err("Pair-Verify M3 rejected unpaired client".into());
        }
        let cipher = HapCipher::from_pair_verify_secret_server(&self.shared_secret)?;
        let m4 = tlv8_encode(&[(TLV_STATE, &[0x04])]);
        Ok((m4, cipher))
    }

    /// Completes HAP `/pair-verify` M3→M4 without requiring a previously paired
    /// key entry (for `ReceiverMode::CurrentNetwork` compatibility).
    pub fn finish(self, m3_encrypted: &[u8]) -> Result<(Vec<u8>, HapCipher), String> {
        self.finish_with_lookup(m3_encrypted, false, |_| None)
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

    #[test]
    fn opack_name_and_pair_setup_m5_m6_and_pair_verify_client_server_roundtrip() {
        assert_eq!(
            opack_encode_name("RenkuOS"),
            vec![0xE1, 0x44, b'n', b'a', b'm', b'e', 0x47, b'R', b'e', b'n', b'k', b'u', b'O', b'S']
        );

        let session_key = [0x99u8; 64];
        let server_seed = [0x55u8; 32];
        let client_ltsk = [0x22u8; 32];
        let client_id = b"11111111-2222-4333-8444-555555555555";
        let server_id = "56:E1:04:5E:A2:82";

        let (m5_state, m5_raw) =
            PairSetupM5State::build(&session_key, client_id, &client_ltsk, "RenkuOS").unwrap();
        let m5_tlvs = tlv8_decode(&m5_raw).unwrap();
        assert_eq!(tlv8_find(&m5_tlvs, TLV_STATE), Some(&[5u8][..]));
        let enc_m5 = tlv8_find(&m5_tlvs, TLV_ENCRYPTED_DATA).unwrap();

        let m5_res =
            handle_pair_setup_m5_server(&session_key, server_id, &server_seed, enc_m5).unwrap();
        let (m6_raw, peer_id, peer_ltpk) = (m5_res.m6_tlv, m5_res.client_id, m5_res.client_ltpk);
        assert_eq!(peer_id, client_id);
        assert_eq!(peer_ltpk, ed25519_public_key(&client_ltsk));

        let m6_tlvs = tlv8_decode(&m6_raw).unwrap();
        let enc_m6 = tlv8_find(&m6_tlvs, TLV_ENCRYPTED_DATA).unwrap();
        let creds = m5_state.verify_m6(enc_m6).unwrap();
        assert_eq!(creds.atv_id, server_id.as_bytes());
        assert_eq!(creds.atv_ltpk, ed25519_public_key(&server_seed));
        assert!(format!("{creds:?}").contains("<redacted>"));

        // Pair-Verify client <-> server with strict paired-key check
        let (pv_cli, m1_raw) = PairVerifyClient::start_m1().unwrap();
        let m1_tlvs = tlv8_decode(&m1_raw).unwrap();
        let (pv_srv, m2_raw) = PairVerifyServer::start(
            server_id,
            &server_seed,
            tlv8_find(&m1_tlvs, TLV_PUBLIC_KEY).unwrap(),
        )
        .unwrap();
        let m2_tlvs = tlv8_decode(&m2_raw).unwrap();
        let (shared, m3_raw) = pv_cli
            .process_m2_build_m3(
                &creds,
                tlv8_find(&m2_tlvs, TLV_PUBLIC_KEY).unwrap(),
                tlv8_find(&m2_tlvs, TLV_ENCRYPTED_DATA).unwrap(),
            )
            .unwrap();
        let m3_tlvs = tlv8_decode(&m3_raw).unwrap();
        let (m4_raw, mut srv_cipher) = pv_srv
            .finish_with_lookup(
                tlv8_find(&m3_tlvs, TLV_ENCRYPTED_DATA).unwrap(),
                true,
                |id| (id == peer_id.as_slice()).then_some(peer_ltpk),
            )
            .unwrap();
        assert_eq!(
            tlv8_find(&tlv8_decode(&m4_raw).unwrap(), TLV_STATE),
            Some(&[4u8][..])
        );

        let mut cli_cipher = HapCipher::from_pair_verify_secret(&shared).unwrap();
        let wire = cli_cipher.encrypt_blocks(b"OPTIONS * RTSP/1.0\r\n\r\n").unwrap();
        assert_eq!(
            srv_cipher.decrypt_blocks(&wire).unwrap(),
            b"OPTIONS * RTSP/1.0\r\n\r\n"
        );

        // Unpaired client must be rejected when require_paired=true
        let (pv_cli2, m1_raw2) = PairVerifyClient::start_m1().unwrap();
        let (pv_srv2, m2_raw2) = PairVerifyServer::start(
            server_id,
            &server_seed,
            tlv8_find(&tlv8_decode(&m1_raw2).unwrap(), TLV_PUBLIC_KEY).unwrap(),
        )
        .unwrap();
        let m2_tlvs2 = tlv8_decode(&m2_raw2).unwrap();
        let (_, m3_raw2) = pv_cli2
            .process_m2_build_m3(
                &creds,
                tlv8_find(&m2_tlvs2, TLV_PUBLIC_KEY).unwrap(),
                tlv8_find(&m2_tlvs2, TLV_ENCRYPTED_DATA).unwrap(),
            )
            .unwrap();
        assert!(
            pv_srv2
                .finish_with_lookup(
                    tlv8_find(&tlv8_decode(&m3_raw2).unwrap(), TLV_ENCRYPTED_DATA).unwrap(),
                    true,
                    |_| None,
                )
                .is_err()
        );
    }

    #[test]
    fn pairing_store_saves_loads_and_removes_privately() {
        let dir = std::env::temp_dir().join(format!("renku-cast-pair-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("airplay_pairings.json");
        let creds = HapCredentials {
            atv_id: b"56:E1:04:5E:A2:82".to_vec(),
            atv_ltpk: [0xAB; 32],
            client_id: b"client-uuid".to_vec(),
            client_ltsk: [0xCD; 32],
        };
        AirPlayPairingStore::save_to(&path, "56:E1:04:5E:A2:82", &creds).unwrap();
        assert_eq!(
            AirPlayPairingStore::load_from(&path, "56:e1:04:5e:a2:82"),
            Some(creds)
        );
        AirPlayPairingStore::remove_from(&path, "56:E1:04:5E:A2:82").unwrap();
        assert_eq!(
            AirPlayPairingStore::load_from(&path, "56:e1:04:5e:a2:82"),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
