//! Row "Session cryptography primitives": KDFa, KDFe, XOR obfuscation and CFB over a caller-supplied `Crypto` trait.
//!
//! Vector sources, per group:
//!
//! * **published**: RFC 4231 section 4 (HMAC-SHA-256, test cases 1, 2, 3, 4, 6, 7) and NIST SP 800-38A F.3.13 to F.3.17
//!   (CFB128 with AES-128, AES-192 and AES-256), all read through `primarysource` on 2026-12-17. They check the test backend
//!   in `tests/support` and the CFB mode core; they say nothing about the TPM's own use of either.
//! * **constructed**: the KDFa, KDFe, XOR and CFB-with-derived-key values were computed once with Python's `hmac` and
//!   `hashlib` from the formulas recorded in `docs/notes/read-crypto-primitives.md` (sections 2, 4.3, 5), a separate
//!   implementation from the one under test, then pinned here. `reference_kdfa` and `reference_kdfe` below are a second,
//!   independent transcription of the same formulas using the test backend's HMAC and hash. No TCG vector for these
//!   constructions was available; none of these results is a statement about a real TPM.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::similar_names
)]

mod support;

use support::TestCrypto;
use tpmkit::constants::Alg;
use tpmkit::crypto::{
    CFB_SEGMENT_FULL_BLOCK, Crypto, CryptoError, LABEL_ATH, LABEL_CFB, LABEL_SECRET, LABEL_XOR,
    SessionKdf, cfb_decrypt, cfb_encrypt, cfb128_decrypt, cfb128_encrypt, kdfa, kdfa_secret, kdfe,
    xor_obfuscate,
};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn tohex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut acc, x| {
        use std::fmt::Write;
        write!(acc, "{x:02x}").unwrap();
        acc
    })
}

fn hmac256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    TestCrypto::new()
        .hmac(Alg::SHA256, key, &[data], &mut out)
        .unwrap();
    out
}

// Inputs shared by the constructed vectors.
fn key20() -> Vec<u8> {
    (0x10..0x24).collect()
}
fn ctx_u() -> Vec<u8> {
    (1..=16).collect()
}
fn ctx_v() -> Vec<u8> {
    (0x20..0x30).collect()
}

fn kdfa256(key: &[u8], label: &[u8], u: &[u8], v: &[u8], bits: u32) -> Vec<u8> {
    let mut out = vec![0u8; (bits / 8) as usize];
    kdfa(
        &TestCrypto::new(),
        Alg::SHA256,
        key,
        label,
        u,
        v,
        bits,
        &mut out,
    )
    .unwrap();
    out
}

/// The KDFa formula transcribed a second time (notes section 2): the straight-line version, buffers concatenated.
fn reference_kdfa(key: &[u8], label: &[u8], u: &[u8], v: &[u8], bits: u32) -> Vec<u8> {
    let mut label = label.to_vec();
    if label.last() != Some(&0) {
        label.push(0);
    }
    let mut out = Vec::new();
    let mut i = 1u32;
    while out.len() * 8 < bits as usize {
        let mut m = Vec::new();
        m.extend_from_slice(&i.to_be_bytes());
        m.extend_from_slice(&label);
        m.extend_from_slice(u);
        m.extend_from_slice(v);
        m.extend_from_slice(&bits.to_be_bytes());
        out.extend(hmac256(key, &m));
        i += 1;
    }
    out.truncate((bits / 8) as usize);
    out
}

fn reference_kdfe(z: &[u8], label: &[u8], u: &[u8], v: &[u8], bits: u32) -> Vec<u8> {
    let mut label = label.to_vec();
    if label.last() != Some(&0) {
        label.push(0);
    }
    let mut out = Vec::new();
    let mut i = 1u32;
    while out.len() * 8 < bits as usize {
        let mut m = Vec::new();
        m.extend_from_slice(&i.to_be_bytes());
        m.extend_from_slice(z);
        m.extend_from_slice(&label);
        m.extend_from_slice(u);
        m.extend_from_slice(v);
        let mut d = [0u8; 32];
        TestCrypto::new().hash(Alg::SHA256, &[&m], &mut d).unwrap();
        out.extend(d);
        i += 1;
    }
    out.truncate((bits / 8) as usize);
    out
}

// ---- the test backend against published vectors ----

#[test]
fn backend_hmac_sha256_matches_rfc_4231() {
    // RFC 4231 section 4, HMAC-SHA-256 lines of test cases 1, 2, 3, 4, 6 and 7.
    let aa131 = vec![0xaau8; 131];
    let cases: Vec<(Vec<u8>, Vec<u8>, &str)> = vec![
        (vec![0x0b; 20], b"Hi There".to_vec(), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec(), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (vec![0xaa; 20], vec![0xdd; 50], "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
        ((1..=25).collect(), vec![0xcd; 50], "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
        (aa131.clone(), b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
        (
            aa131,
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        ),
    ];
    for (key, data, want) in cases {
        assert_eq!(tohex(&hmac256(&key, &data)), want);
    }
}

#[test]
fn backend_hmac_accepts_an_empty_key_and_parts_are_concatenated() {
    // FIPS 198-1 section 4: a short key is zero-padded to the block, so the empty key and 64 zero octets are the same key.
    assert_eq!(hmac256(&[], b"message"), hmac256(&[0u8; 64], b"message"));
    let c = TestCrypto::new();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    c.hmac(Alg::SHA256, b"k", &[b"ab", b"", b"cd"], &mut a)
        .unwrap();
    c.hmac(Alg::SHA256, b"k", &[b"abcd"], &mut b).unwrap();
    assert_eq!(a, b);
}

const SP38A_PT: &str = "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710";
const SP38A_IV: &str = "000102030405060708090a0b0c0d0e0f";

fn sp38a_cases() -> Vec<(&'static str, &'static str, &'static str)> {
    // (key, ciphertext of SP38A_PT), SP 800-38A F.3.13 (AES-128), F.3.15 (AES-192), F.3.17 (AES-256); the four segments joined.
    vec![
        (
            "2b7e151628aed2a6abf7158809cf4f3c",
            "F.3.13",
            "3b3fd92eb72dad20333449f8e83cfb4a c8a64537a0b3a93fcde3cdad9f1ce58b 26751f67a3cbb140b1808cf187a4f4df c04b05357c5d1c0eeac4c66f9ff7f2e6",
        ),
        (
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "F.3.15",
            "cdc80d6fddf18cab34c25909c99a4174 67ce7f7f81173621961a2b70171d3d7a 2e1e8a1dd59b88b1c8e60fed1efac4c9 c05f9f9ca9834fa042ae8fba584b09ff",
        ),
        (
            "603deb1015ca71be2b73aef0857d7781 1f352c073b6108d72d9810a30914dff4",
            "F.3.17",
            "dc7e84bfda79164b7ecd8486985d3860 39ffed143b28b1c832113c6331e5407b df10132415e54b92a13ed0a8267ae2f9 75a385741ab9cef82031623d55b1e471",
        ),
    ]
}

#[test]
fn cfb128_matches_sp800_38a_for_all_three_key_sizes() {
    let c = TestCrypto::new();
    let iv: [u8; 16] = hex(SP38A_IV).try_into().unwrap();
    for (key, clause, ct) in sp38a_cases() {
        let (key, ct) = (hex(key), hex(ct));
        let mut data = hex(SP38A_PT);
        cfb128_encrypt(&c, &key, &iv, &mut data).unwrap();
        assert_eq!(data, ct, "encrypt {clause}");
        cfb128_decrypt(&c, &key, &iv, &mut data).unwrap();
        assert_eq!(data, hex(SP38A_PT), "decrypt {clause}");
    }
}

#[test]
fn cfb128_partial_final_block_is_a_prefix_of_the_full_result() {
    // A stream mode: the first n octets of the output do not depend on how much follows (Part 1 21.1: no padding).
    let c = TestCrypto::new();
    let iv: [u8; 16] = hex(SP38A_IV).try_into().unwrap();
    let (key, _, ct) = &sp38a_cases()[0];
    let (key, ct) = (hex(key), hex(ct));
    for n in [0usize, 1, 15, 16, 17, 40, 63] {
        let mut data = hex(SP38A_PT)[..n].to_vec();
        cfb128_encrypt(&c, &key, &iv, &mut data).unwrap();
        assert_eq!(data, ct[..n], "encrypt {n}");
        cfb128_decrypt(&c, &key, &iv, &mut data).unwrap();
        assert_eq!(data, hex(SP38A_PT)[..n], "decrypt {n}");
    }
}

#[test]
fn aes_backend_rejects_a_bad_key_length() {
    let mut block = [0u8; 16];
    assert_eq!(
        TestCrypto::new().aes_encrypt_block(&[0u8; 15], &mut block),
        Err(CryptoError::InvalidKeyLength)
    );
}

// ---- KDFa ----

#[test]
fn kdfa_known_answers_constructed() {
    // Constructed: Python hmac over [i]32 || label+NUL || contextU || contextV || [bits]32 (notes section 2).
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let cases: [(&[u8], &[u8], u32, &str); 4] = [
        (
            &k,
            LABEL_ATH,
            256,
            "e132adcddc34e83a5c3beb0ad85e6a934c2c7a4d5b87e295ae5447931046a58c",
        ),
        (
            b"",
            LABEL_ATH,
            384,
            "e968cc9fa3a781c5460b6940824eca95abac09a865e71ea6846fdaf6eb4c78617085871afcafaf0f591641e51d739398",
        ),
        (
            &k,
            LABEL_XOR,
            800,
            "03a210495a86a46ed02864bd19020e8a3e1bd3e1d28f460deb07aeef0704ed53bda8fa9cf07ca78e17bace4c42b250c1fa0d668d5c5998f78afb29334275e950edb2de999047fef0946da622b8ad0df0f2dc94c523dc166594780ffd827feb87faa8395f",
        ),
        (
            &k,
            LABEL_CFB,
            256,
            "ac9aee4e116faa2bdd40c39b5974af462af9307c362026541380d3b11d003920",
        ),
    ];
    for (key, label, bits, want) in cases {
        assert_eq!(
            tohex(&kdfa256(key, label, &u, &v, bits)),
            want,
            "{bits} bits"
        );
        assert_eq!(
            kdfa256(key, label, &u, &v, bits),
            reference_kdfa(key, label, &u, &v, bits)
        );
    }
}

#[test]
fn kdfa_agrees_with_the_reference_formula_over_many_shapes() {
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    for bits in [0u32, 8, 248, 256, 264, 512, 520, 2048] {
        for (key, cu, cv) in [
            (&k[..], &u[..], &v[..]),
            (&[][..], &[][..], &[][..]),
            (&k[..3], &[][..], &v[..]),
        ] {
            assert_eq!(
                kdfa256(key, LABEL_ATH, cu, cv, bits),
                reference_kdfa(key, LABEL_ATH, cu, cv, bits)
            );
        }
    }
}

#[test]
fn kdfa_total_bits_enters_every_block_not_the_remainder() {
    // The first block of a 384-bit request is not the 256-bit result: [bits] differs.
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    assert_ne!(
        kdfa256(&k, LABEL_ATH, &u, &v, 384)[..32],
        kdfa256(&k, LABEL_ATH, &u, &v, 256)[..]
    );
}

#[test]
fn kdfa_label_nul_rule_of_errata_2_11() {
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let with_nul = kdfa256(&k, b"ATH\0", &u, &v, 256);
    // No NUL: one is appended, the bytes are the same.
    assert_eq!(kdfa256(&k, b"ATH", &u, &v, 256), with_nul);
    // A second NUL is a different label, not a double separator.
    assert_eq!(
        tohex(&kdfa256(&k, b"ATH\0\0", &u, &v, 256)),
        "e32a73ac54044a4684f9de649405ee638a18783f89739a599369f96a4e90ca28"
    );
    assert_ne!(kdfa256(&k, b"ATH\0\0", &u, &v, 256), with_nul);
}

#[test]
fn kdfa_context_order_matters() {
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    assert_eq!(
        tohex(&kdfa256(&k, LABEL_CFB, &v, &u, 256)),
        "f2b1f51b459ae4d59dc12681e88e4ce753a9f52fff0fffa8d59c6129792ab788"
    );
    assert_ne!(
        kdfa256(&k, LABEL_CFB, &v, &u, 256),
        kdfa256(&k, LABEL_CFB, &u, &v, 256)
    );
}

#[test]
fn kdfa_refuses_what_it_does_not_decide() {
    let c = TestCrypto::new();
    let mut out = [0u8; 32];
    // Odd bit counts are unresolved (reference code masks, errata 1.16 does not): typed error, no output.
    assert_eq!(
        kdfa(&c, Alg::SHA256, b"k", LABEL_ATH, b"", b"", 255, &mut out),
        Err(CryptoError::UnsupportedBitCount(255))
    );
    assert_eq!(out, [0u8; 32]);
    // Buffer length must match bits / 8.
    assert_eq!(
        kdfa(
            &c,
            Alg::SHA256,
            b"k",
            LABEL_ATH,
            b"",
            b"",
            256,
            &mut out[..31]
        ),
        Err(CryptoError::BufferSize)
    );
    // A hash the backend lacks.
    assert_eq!(
        kdfa(&c, Alg::SHA1, b"k", LABEL_ATH, b"", b"", 256, &mut out),
        Err(CryptoError::UnsupportedAlgorithm(Alg::SHA1))
    );
}

#[test]
fn kdfa_secret_matches_kdfa_and_redacts() {
    let c = TestCrypto::new();
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let s = kdfa_secret(&c, Alg::SHA256, &k, LABEL_ATH, &u, &v, 256).unwrap();
    assert_eq!(s.expose(), &kdfa256(&k, LABEL_ATH, &u, &v, 256)[..]);
    assert!(!format!("{s:?}").contains("e132"));
}

#[test]
fn kdfa_works_through_a_trait_object() {
    let c = TestCrypto::new();
    let d: &dyn Crypto = &c;
    let mut out = [0u8; 32];
    kdfa(
        d,
        Alg::SHA256,
        &key20(),
        LABEL_ATH,
        &ctx_u(),
        &ctx_v(),
        256,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        tohex(&out),
        "e132adcddc34e83a5c3beb0ad85e6a934c2c7a4d5b87e295ae5447931046a58c"
    );
}

// ---- KDFe ----

fn kdfe_inputs() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (
        (0x40..0x60).collect(),
        (0x60..0x80).collect(),
        (0x80..0xa0).collect(),
    )
}

#[test]
fn kdfe_known_answers_constructed() {
    // Constructed: Python hashlib.sha256([i]32 || Z || "SECRET"+NUL || PartyUInfo || PartyVInfo), no length field (notes 4.3).
    let (z, pu, pv) = kdfe_inputs();
    let cases = [
        (
            256u32,
            "b80a55198a6a1262cbec554f73d3757822a51f6d38e04a6e5415be0efb4be15d",
        ),
        (
            512,
            "b80a55198a6a1262cbec554f73d3757822a51f6d38e04a6e5415be0efb4be15d54ec83172095fe280da8168d3800b2ee335f2a353a8f333b21f6f20c696efc4e",
        ),
        (200, "b80a55198a6a1262cbec554f73d3757822a51f6d38e04a6e54"),
    ];
    for (bits, want) in cases {
        let mut out = vec![0u8; (bits / 8) as usize];
        kdfe(
            &TestCrypto::new(),
            Alg::SHA256,
            &z,
            LABEL_SECRET,
            &pu,
            &pv,
            bits,
            &mut out,
        )
        .unwrap();
        assert_eq!(tohex(&out), want, "{bits} bits");
        assert_eq!(out, reference_kdfe(&z, LABEL_SECRET, &pu, &pv, bits));
    }
}

#[test]
fn kdfe_party_order_label_rule_and_refusals() {
    let c = TestCrypto::new();
    let (z, pu, pv) = kdfe_inputs();
    let mut a = [0u8; 32];
    kdfe(&c, Alg::SHA256, &z, LABEL_SECRET, &pv, &pu, 256, &mut a).unwrap();
    assert_eq!(
        tohex(&a),
        "326c46587197ea17b1006af38a7275b979e4eb7cdea11b00b91dce0f674a232b"
    );
    let mut b = [0u8; 32];
    kdfe(&c, Alg::SHA256, &z, b"SECRET", &pu, &pv, 256, &mut b).unwrap();
    assert_eq!(
        tohex(&b),
        "b80a55198a6a1262cbec554f73d3757822a51f6d38e04a6e5415be0efb4be15d",
        "NUL appended when absent"
    );
    assert_eq!(
        kdfe(&c, Alg::SHA256, &z, LABEL_SECRET, &pu, &pv, 257, &mut b),
        Err(CryptoError::UnsupportedBitCount(257))
    );
    assert_eq!(
        kdfe(
            &c,
            Alg::SHA256,
            &z,
            LABEL_SECRET,
            &pu,
            &pv,
            256,
            &mut b[..8]
        ),
        Err(CryptoError::BufferSize)
    );
    assert_eq!(
        kdfe(&c, Alg::SHA384, &z, LABEL_SECRET, &pu, &pv, 256, &mut b),
        Err(CryptoError::UnsupportedAlgorithm(Alg::SHA384))
    );
}

// ---- XOR obfuscation ----

fn session<'a>(value: &'a [u8], u: &'a [u8], v: &'a [u8]) -> SessionKdf<'a> {
    SessionKdf {
        hash: Alg::SHA256,
        session_value: value,
        nonce_newer: u,
        nonce_older: v,
    }
}

#[test]
fn xor_known_answers_constructed() {
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let c = TestCrypto::new();
    // Zero data exposes the mask: KDFa(sha256, key, "XOR", u, v, 360), Python-computed.
    let mut data = vec![0u8; 45];
    xor_obfuscate(&c, &session(&k, &u, &v), &mut data).unwrap();
    assert_eq!(
        tohex(&data),
        "19eef569a0da629e8ea23dfcbabb273d0cfc5faa4f48102f58f37752b36822fbbffbbf61e70c10c4cc7676214f"
    );
    assert_eq!(data, reference_kdfa(&k, LABEL_XOR, &u, &v, 360));
    // The mask is not a prefix of the longer request: [bits] is data.len() * 8.
    assert_ne!(data[..], reference_kdfa(&k, LABEL_XOR, &u, &v, 800)[..45]);
}

#[test]
fn xor_is_its_own_inverse_and_covers_multiple_blocks() {
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let c = TestCrypto::new();
    for n in [0usize, 1, 31, 32, 33, 64, 100, 257] {
        let plain: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
        let mut data = plain.clone();
        xor_obfuscate(&c, &session(&k, &u, &v), &mut data).unwrap();
        let mask = reference_kdfa(&k, LABEL_XOR, &u, &v, (n * 8) as u32);
        let want: Vec<u8> = plain.iter().zip(&mask).map(|(p, m)| p ^ m).collect();
        assert_eq!(data, want, "{n} octets");
        xor_obfuscate(&c, &session(&k, &u, &v), &mut data).unwrap();
        assert_eq!(data, plain);
    }
}

// ---- CFB with a derived key ----

#[test]
fn cfb_uses_the_first_key_octets_then_the_iv_of_one_kdfa_call_constructed() {
    // (key || IV) = KDFa(..., "CFB", u, v, keyBits + 128); Python-computed for AES-128, AES-192 and AES-256, then the
    // already-verified CFB128 core is applied with that key and IV.
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let c = TestCrypto::new();
    let cases = [
        (
            128u16,
            "ac9aee4e116faa2bdd40c39b5974af462af9307c362026541380d3b11d003920",
        ),
        (
            192,
            "01d29147abff7f5ee9fdabbc079d53925cde8c227acb12eae72d4717c45816e6b983998f60f6131b",
        ),
        (
            256,
            "341e838456066b0b2c70557fb128d27c2a4cd7ee1582c42fead5103c7247595f1a1c7f45d83c38dec75ae2d9f08088bd",
        ),
    ];
    let plain: Vec<u8> = (0..40u8)
        .map(|i| i.wrapping_mul(5).wrapping_add(1))
        .collect();
    for (bits, derived) in cases {
        let derived = hex(derived);
        let key_len = usize::from(bits) / 8;
        let (key, iv) = (
            &derived[..key_len],
            <[u8; 16]>::try_from(&derived[key_len..]).unwrap(),
        );
        let mut want = plain.clone();
        cfb128_encrypt(&c, key, &iv, &mut want).unwrap();
        assert_ne!(want, plain);

        let mut got = plain.clone();
        cfb_encrypt(
            &c,
            &session(&k, &u, &v),
            bits,
            CFB_SEGMENT_FULL_BLOCK,
            &mut got,
        )
        .unwrap();
        assert_eq!(got, want, "AES-{bits}");
        cfb_decrypt(
            &c,
            &session(&k, &u, &v),
            bits,
            CFB_SEGMENT_FULL_BLOCK,
            &mut got,
        )
        .unwrap();
        assert_eq!(got, plain, "AES-{bits} round trip");
    }
}

#[test]
fn cfb_nonce_order_selects_the_direction() {
    // Swapping nonceNewer and nonceOlder is a different key and IV, so a response is not decryptable with command order.
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let c = TestCrypto::new();
    let plain = vec![0x5au8; 33];
    let (mut a, mut b) = (plain.clone(), plain.clone());
    cfb_encrypt(
        &c,
        &session(&k, &u, &v),
        128,
        CFB_SEGMENT_FULL_BLOCK,
        &mut a,
    )
    .unwrap();
    cfb_encrypt(
        &c,
        &session(&k, &v, &u),
        128,
        CFB_SEGMENT_FULL_BLOCK,
        &mut b,
    )
    .unwrap();
    assert_ne!(a, b);
    cfb_decrypt(
        &c,
        &session(&k, &v, &u),
        128,
        CFB_SEGMENT_FULL_BLOCK,
        &mut a,
    )
    .unwrap();
    assert_ne!(a, plain);
}

#[test]
fn cfb_refuses_what_it_does_not_decide() {
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let c = TestCrypto::new();
    let mut d = [0u8; 16];
    for seg in [1u16, 8, 64, 127, 256] {
        assert_eq!(
            cfb_encrypt(&c, &session(&k, &u, &v), 128, seg, &mut d),
            Err(CryptoError::UnsupportedCfbSegment(seg))
        );
        assert_eq!(
            cfb_decrypt(&c, &session(&k, &u, &v), 128, seg, &mut d),
            Err(CryptoError::UnsupportedCfbSegment(seg))
        );
    }
    for bits in [0u16, 7, 8, 40, 100, 127, 129, 264, 512] {
        assert_eq!(
            cfb_encrypt(
                &c,
                &session(&k, &u, &v),
                bits,
                CFB_SEGMENT_FULL_BLOCK,
                &mut d
            ),
            Err(CryptoError::UnsupportedKeyBits(bits))
        );
    }
    assert_eq!(d, [0u8; 16], "no output on refusal");
}

// ---- secrets and errors ----

#[test]
fn session_input_and_errors_do_not_show_secret_bytes() {
    let secret = [0xDEu8, 0xAD, 0xBE, 0xEF];
    let s = session(&secret, b"n1", b"n2");
    let text = format!("{s:?}");
    assert!(text.contains("redacted"), "{text}");
    for leak in ["222", "173", "190", "239", "dead", "0xde", "[de"] {
        assert!(!text.to_lowercase().contains(leak), "{text} leaks {leak}");
    }
    for e in [
        CryptoError::UnsupportedAlgorithm(Alg::SHA1),
        CryptoError::InvalidKeyLength,
        CryptoError::BufferSize,
        CryptoError::UnsupportedBitCount(3),
        CryptoError::UnsupportedKeyBits(3),
        CryptoError::UnsupportedCfbSegment(3),
        CryptoError::RequestTooLarge,
        CryptoError::RandomFailed,
        CryptoError::Backend,
    ] {
        assert!(format!("{e} {e:?}").len() > 8);
    }
}

#[test]
fn random_fills_and_is_the_backends_to_supply() {
    let mut c = TestCrypto::new();
    let mut n = [0u8; 16];
    c.random(&mut n).unwrap();
    assert_ne!(n, [0u8; 16]);
}

#[test]
fn labels_carry_their_terminating_nul() {
    assert_eq!(LABEL_ATH, [0x41, 0x54, 0x48, 0x00]);
    assert_eq!(LABEL_XOR, [0x58, 0x4F, 0x52, 0x00]);
    assert_eq!(LABEL_CFB, [0x43, 0x46, 0x42, 0x00]);
    assert_eq!(LABEL_SECRET.len(), 7);
    assert_eq!(LABEL_SECRET.last(), Some(&0));
}

#[test]
fn cfb_key_size_is_validated_whatever_the_data_length() {
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let c = TestCrypto::new();
    for bits in [8u16, 40, 120, 136, 160, 255] {
        for len in [0usize, 1, 16] {
            let mut d = vec![0u8; len];
            assert_eq!(
                cfb_encrypt(
                    &c,
                    &session(&k, &u, &v),
                    bits,
                    CFB_SEGMENT_FULL_BLOCK,
                    &mut d
                ),
                Err(CryptoError::UnsupportedKeyBits(bits)),
                "{bits} bits, {len} octets"
            );
            assert_eq!(
                cfb_decrypt(
                    &c,
                    &session(&k, &u, &v),
                    bits,
                    CFB_SEGMENT_FULL_BLOCK,
                    &mut d
                ),
                Err(CryptoError::UnsupportedKeyBits(bits))
            );
        }
    }
    for bits in [128u16, 192, 256] {
        assert_eq!(
            cfb_encrypt(
                &c,
                &session(&k, &u, &v),
                bits,
                CFB_SEGMENT_FULL_BLOCK,
                &mut []
            ),
            Ok(())
        );
    }
}

/// A backend whose HMAC fails from the `fail_at`-th call on (1-based), to exercise a failure in the middle of a KDF.
struct FailingHmac {
    inner: TestCrypto,
    calls: std::cell::Cell<usize>,
    fail_at: usize,
}

impl Crypto for FailingHmac {
    fn digest_size(&self, alg: Alg) -> Result<usize, CryptoError> {
        self.inner.digest_size(alg)
    }
    fn hash(&self, alg: Alg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        self.inner.hash(alg, parts, out)
    }
    fn hmac(
        &self,
        alg: Alg,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.calls.set(self.calls.get() + 1);
        if self.calls.get() >= self.fail_at {
            return Err(CryptoError::Backend);
        }
        self.inner.hmac(alg, key, parts, out)
    }
    fn aes_encrypt_block(&self, key: &[u8], block: &mut [u8; 16]) -> Result<(), CryptoError> {
        self.inner.aes_encrypt_block(key, block)
    }
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.inner.random(out)
    }
}

fn failing(fail_at: usize) -> FailingHmac {
    FailingHmac {
        inner: TestCrypto::new(),
        calls: std::cell::Cell::new(0),
        fail_at,
    }
}

#[test]
fn failure_in_the_middle_of_kdfa_leaves_no_key_material_in_the_output() {
    let k = key20();
    // 64 octets = two SHA-256 blocks; the second HMAC fails after the first block was already written.
    let mut out = [0xEEu8; 64];
    assert_eq!(
        kdfa(
            &failing(2),
            Alg::SHA256,
            &k,
            LABEL_ATH,
            &[],
            &[],
            512,
            &mut out
        ),
        Err(CryptoError::Backend)
    );
    assert_eq!(out, [0u8; 64]);
    assert!(kdfa_secret(&failing(2), Alg::SHA256, &k, LABEL_ATH, &[], &[], 512).is_err());
}

#[test]
fn failure_in_the_middle_of_xor_obfuscation_leaves_the_data_untouched() {
    let (k, u, v) = (key20(), ctx_u(), ctx_v());
    let plain: Vec<u8> = (0..64u8).collect();
    let mut data = plain.clone();
    assert_eq!(
        xor_obfuscate(&failing(2), &session(&k, &u, &v), &mut data),
        Err(CryptoError::Backend)
    );
    assert_eq!(data, plain, "no half-obfuscated data on error");
    // And the same call still round-trips on a working backend.
    let c = TestCrypto::new();
    xor_obfuscate(&c, &session(&k, &u, &v), &mut data).unwrap();
    assert_ne!(data, plain);
    xor_obfuscate(&c, &session(&k, &u, &v), &mut data).unwrap();
    assert_eq!(data, plain);
}
