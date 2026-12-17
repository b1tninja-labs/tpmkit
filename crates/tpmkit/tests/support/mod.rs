//! A test-only [`Crypto`] implementation: SHA-256, HMAC-SHA-256 and AES (128, 192, 256), hand-written, no dependency.
//!
//! It is correct only as far as `tests/crypto.rs` shows: SHA-256 and HMAC against RFC 4231 test cases 1, 2, 3, 4, 6 and 7
//! (HMAC-SHA-256), AES against the CFB128 vectors of NIST SP 800-38A F.3.13, F.3.15 and F.3.17 (the forward cipher is the
//! only AES operation used). The round constants and the initial hash state are computed from their definition in
//! FIPS 180-4 (fractional parts of the cube and square roots of the first primes) and the AES S-box from its definition in
//! FIPS 197 (multiplicative inverse in GF(2^8) then the affine map), not typed in. **Not constant time, not for production.**
//! `random` is a counter, deterministic on purpose.
#![allow(dead_code)]
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::similar_names
)]

use tpmkit::constants::Alg;
use tpmkit::crypto::{Crypto, CryptoError};

pub struct TestCrypto {
    counter: u8,
}

impl TestCrypto {
    pub fn new() -> Self {
        Self { counter: 0 }
    }
}

fn isqrt(n: u128) -> u128 {
    let (mut lo, mut hi) = (0u128, 1u128 << 40);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if mid * mid <= n {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

fn icbrt(n: u128) -> u128 {
    let (mut lo, mut hi) = (0u128, 1u128 << 40);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if mid * mid * mid <= n {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

fn primes(n: usize) -> Vec<u128> {
    let mut v = Vec::new();
    let mut c = 2u128;
    while v.len() < n {
        if v.iter().all(|p| c % p != 0) {
            v.push(c);
        }
        c += 1;
    }
    v
}

/// SHA-256 over the concatenation of `parts` (FIPS 180-4 section 6.2).
fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let k: Vec<u32> = primes(64).iter().map(|&p| icbrt(p << 96) as u32).collect();
    let mut h: [u32; 8] = core::array::from_fn(|i| isqrt(primes(8)[i] << 64) as u32);
    let mut msg: Vec<u8> = parts.concat();
    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// HMAC-SHA-256 (FIPS 198-1 section 4): the key is hashed if longer than 64 octets, then zero-padded to 64.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(&[key]));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner: Vec<&[u8]> = vec![&ipad];
    inner.extend_from_slice(parts);
    let ih = sha256(&inner);
    sha256(&[&opad, &ih])
}

fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    r
}

fn sbox() -> [u8; 256] {
    core::array::from_fn(|x| {
        let x = x as u8;
        let mut inv = 1u8; // x^254, which is the inverse for x != 0 and 0 for x == 0
        let mut base = x;
        let mut e = 254u32;
        while e > 0 {
            if e & 1 != 0 {
                inv = gmul(inv, base);
            }
            base = gmul(base, base);
            e >>= 1;
        }
        if x == 0 {
            inv = 0;
        }
        inv ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63
    })
}

/// AES forward cipher on one block (FIPS 197 section 5.1), key of 16, 24 or 32 octets.
fn aes_encrypt(key: &[u8], block: &mut [u8; 16]) -> Result<(), CryptoError> {
    let nk = match key.len() {
        16 => 4,
        24 => 6,
        32 => 8,
        _ => return Err(CryptoError::InvalidKeyLength),
    };
    let nr = nk + 6;
    let s = sbox();
    let sub = |w: [u8; 4]| w.map(|b| s[usize::from(b)]);
    let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| c.try_into().unwrap()).collect();
    let mut rcon = 1u8;
    for i in nk..4 * (nr + 1) {
        let mut t = w[i - 1];
        if i % nk == 0 {
            t = sub([t[1], t[2], t[3], t[0]]);
            t[0] ^= rcon;
            rcon = xtime(rcon);
        } else if nk > 6 && i % nk == 4 {
            t = sub(t);
        }
        let p = w[i - nk];
        w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
    }
    let add = |st: &mut [u8; 16], round: usize| {
        for c in 0..4 {
            for r in 0..4 {
                st[r + 4 * c] ^= w[4 * round + c][r];
            }
        }
    };
    add(block, 0);
    for round in 1..=nr {
        for b in block.iter_mut() {
            *b = s[usize::from(*b)];
        }
        let old = *block;
        for c in 0..4 {
            for r in 0..4 {
                block[r + 4 * c] = old[r + 4 * ((c + r) % 4)];
            }
        }
        if round != nr {
            for c in 0..4 {
                let a: [u8; 4] = block[4 * c..4 * c + 4].try_into().unwrap();
                block[4 * c] = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3];
                block[4 * c + 1] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3];
                block[4 * c + 2] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3);
                block[4 * c + 3] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2);
            }
        }
        add(block, round);
    }
    Ok(())
}

impl Crypto for TestCrypto {
    fn digest_size(&self, alg: Alg) -> Result<usize, CryptoError> {
        if alg == Alg::SHA256 {
            Ok(32)
        } else {
            Err(CryptoError::UnsupportedAlgorithm(alg))
        }
    }

    fn hash(&self, alg: Alg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        if self.digest_size(alg)? != out.len() {
            return Err(CryptoError::BufferSize);
        }
        out.copy_from_slice(&sha256(parts));
        Ok(())
    }

    fn hmac(
        &self,
        alg: Alg,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        if self.digest_size(alg)? != out.len() {
            return Err(CryptoError::BufferSize);
        }
        out.copy_from_slice(&hmac_sha256(key, parts));
        Ok(())
    }

    fn aes_encrypt_block(&self, key: &[u8], block: &mut [u8; 16]) -> Result<(), CryptoError> {
        aes_encrypt(key, block)
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        for b in out {
            self.counter = self.counter.wrapping_add(1);
            *b = self.counter;
        }
        Ok(())
    }
}
