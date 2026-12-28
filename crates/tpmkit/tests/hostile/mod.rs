//! The hostile-input harness of `tests/hostile_*.rs`: a fixed-seed generator and the mutations of one valid input.
//! Everything is deterministic; a failure prints the input that caused it. The valid inputs are **constructed**.
#![allow(dead_code)]

use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The seed of every generator here.
pub const SEED: u64 = 0x7470_6D6B_6974_0001;

/// `xorshift64*`.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    pub fn octets(&mut self, max_len: usize) -> Vec<u8> {
        let n = self.below(max_len + 1);
        // Mostly uniform, sometimes mostly small values, so that sizes and counts are often plausible.
        let small = self.below(2) == 0;
        (0..n)
            .map(|_| {
                let x = self.next().to_le_bytes();
                if small && x[1] < 0xC0 { x[0] % 5 } else { x[0] }
            })
            .collect()
    }
}

pub fn hex_of(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// `parse` on `input`; a panic fails the test with the input that caused it.
pub fn call(name: &str, parse: &dyn Fn(&[u8]) -> bool, input: &[u8]) -> bool {
    catch_unwind(AssertUnwindSafe(|| parse(input)))
        .unwrap_or_else(|_| panic!("{name}: panic on {}", hex_of(input)))
}

/// Values that claim more than there is, as a `u16` and as a `u32`.
const OVERSIZE: [&[u8]; 8] = [
    &[0xFF, 0xFF],
    &[0x80, 0x00],
    &[0x7F, 0xFF],
    &[0x01, 0x00],
    &[0xFF, 0xFF, 0xFF, 0xFF],
    &[0x80, 0x00, 0x00, 0x00],
    &[0x7F, 0xFF, 0xFF, 0xFF],
    &[0x00, 0x01, 0x00, 0x00],
];

/// No panic on any single-octet change, any oversized value at any offset, random octets and random damage.
pub fn damage(name: &str, valid: &[u8], parse: &dyn Fn(&[u8]) -> bool) {
    let mut m = valid.to_vec();
    for at in 0..valid.len() {
        for x in 1..=255u8 {
            m[at] = valid[at] ^ x;
            call(name, parse, &m);
        }
        m[at] = valid[at];
    }
    for big in OVERSIZE {
        for at in 0..valid.len() {
            let mut m = valid.to_vec();
            let end = (at + big.len()).min(m.len());
            m[at..end].copy_from_slice(&big[..end - at]);
            call(name, parse, &m);
            // Cut right after the claim.
            m.truncate(end);
            call(name, parse, &m);
        }
    }
    let mut rng = Rng::new(SEED ^ valid.len() as u64);
    for _ in 0..1500 {
        call(name, parse, &rng.octets(400));
    }
    for _ in 0..3000 {
        let mut m = valid.to_vec();
        for _ in 0..=rng.below(8) {
            match rng.below(4) {
                0 => m.truncate(rng.below(m.len() + 1)),
                1 => m.extend(rng.octets(12)),
                _ if m.is_empty() => {}
                _ => {
                    let at = rng.below(m.len());
                    m[at] = rng.next().to_le_bytes()[0];
                }
            }
        }
        call(name, parse, &m);
    }
}

/// `valid` is accepted, every shorter prefix and every extension is refused, and [`damage`] does no harm.
pub fn exact(name: &str, valid: &[u8], parse: &dyn Fn(&[u8]) -> bool) {
    assert!(
        call(name, parse, valid),
        "{name}: valid input refused {}",
        hex_of(valid)
    );
    for n in 0..valid.len() {
        assert!(
            !call(name, parse, &valid[..n]),
            "{name}: accepted {n} of {} octets of {}",
            valid.len(),
            hex_of(valid)
        );
    }
    for extra in 1..=4 {
        for fill in [0x00, 0x01, 0xFF] {
            let mut m = valid.to_vec();
            m.resize(m.len() + extra, fill);
            assert!(
                !call(name, parse, &m),
                "{name}: accepted {extra} trailing octets {fill:#04x}"
            );
        }
    }
    damage(name, valid, parse);
}
