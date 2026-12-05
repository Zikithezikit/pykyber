#![allow(clippy::needless_range_loop, dead_code)]

pub const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;
const SHA3_256_RATE: usize = 136;
const SHA3_512_RATE: usize = 72;
const NROUNDS: usize = 24;

use zeroize::Zeroize;

#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct KeccakState {
    pub s: [u64; 25],
    pub pos: usize,
}

impl Default for KeccakState {
    fn default() -> Self {
        Self::new()
    }
}

impl KeccakState {
    pub fn new() -> Self {
        KeccakState {
            s: [0u64; 25],
            pos: 0usize,
        }
    }

    pub fn reset(&mut self) {
        self.s = [0u64; 25];
        self.pos = 0;
    }
}

/// Load 8 bytes from little-endian byte array into a 64-bit unsigned integer.
pub fn load_u64(bytes: &[u8]) -> u64 {
    let mut result = 0u64;
    for i in 0..8 {
        result |= (bytes[i] as u64) << (8 * i);
    }
    result
}

/// Store a 64-bit unsigned integer into little-endian byte array.
pub fn store_u64(bytes: &mut [u8], mut value: u64) {
    for byte in bytes.iter_mut().take(8) {
        *byte = value as u8;
        value >>= 8;
    }
}

const KECCAKF_ROUNDCONSTANTS: [u64; NROUNDS] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Lanes in a row or a column of the state (FIPS 202 section 3.1).
const SIDE: usize = 5;
/// Lanes in the state. Lane (x, y) is `state[x + SIDE * y]`, the order of
/// FIPS 202 section 3.1.2 (`A[x, y, z] = S[w(5y + x) + z]`).
const LANES: usize = SIDE * SIDE;

/// Lane index of (x, y).
const fn lane(x: usize, y: usize) -> usize {
    x + SIDE * y
}

/// The rotation offset of each lane in rho, computed as in FIPS 202
/// Algorithm 2, steps 2-3 (the values of its Table 2, reduced mod 64).
const RHO_OFFSETS: [u32; LANES] = rho_offsets();

const fn rho_offsets() -> [u32; LANES] {
    let mut offsets = [0u32; LANES];
    let (mut x, mut y) = (1, 0);
    let mut t = 0;
    // Steps 3a and 3b for t = 0..23; lane (0, 0) keeps offset 0 (step 1).
    while t < LANES - 1 {
        offsets[lane(x, y)] = ((t + 1) * (t + 2) / 2 % u64::BITS as usize) as u32;
        (x, y) = (y, (2 * x + 3 * y) % SIDE);
        t += 1;
    }
    offsets
}

/// theta, FIPS 202 Algorithm 1: XOR each lane with the parities of two columns.
fn theta(a: &mut [u64; LANES]) {
    let mut c = [0u64; SIDE];
    for (x, parity) in c.iter_mut().enumerate() {
        *parity = (0..SIDE).fold(0, |acc, y| acc ^ a[lane(x, y)]);
    }
    for x in 0..SIDE {
        // Step 2: the (z - 1) mod w of the second column is a rotation left by one.
        let d = c[(x + SIDE - 1) % SIDE] ^ c[(x + 1) % SIDE].rotate_left(1);
        for y in 0..SIDE {
            a[lane(x, y)] ^= d;
        }
    }
}

/// rho then pi, FIPS 202 Algorithms 2 and 3: lane (x, y) of the result is
/// lane ((x + 3y) mod 5, x) of the input, rotated by that lane's offset.
fn rho_pi(a: &[u64; LANES]) -> [u64; LANES] {
    let mut b = [0u64; LANES];
    for y in 0..SIDE {
        for x in 0..SIDE {
            let from = lane((x + 3 * y) % SIDE, x);
            b[lane(x, y)] = a[from].rotate_left(RHO_OFFSETS[from]);
        }
    }
    b
}

/// chi, FIPS 202 Algorithm 4: each lane XOR (NOT its right neighbour AND the
/// one after), along the row.
fn chi(a: &mut [u64; LANES], b: &[u64; LANES]) {
    for y in 0..SIDE {
        for x in 0..SIDE {
            a[lane(x, y)] =
                b[lane(x, y)] ^ (!b[lane((x + 1) % SIDE, y)] & b[lane((x + 2) % SIDE, y)]);
        }
    }
}

/// Keccak-f[1600] = Keccak-p[1600, 24], FIPS 202 Algorithm 7: the 24 rounds
/// `Rnd(A, ir) = iota(chi(pi(rho(theta(A)))), ir)` of section 3.3.
pub fn keccakf1600_statepermute(state: &mut [u64; LANES]) {
    for round_constant in KECCAKF_ROUNDCONSTANTS {
        theta(state);
        let b = rho_pi(state);
        chi(state, &b);
        // iota, FIPS 202 Algorithm 6: only lane (0, 0) changes.
        state[lane(0, 0)] ^= round_constant;
    }
}

fn keccak_squeezeblocks(h: &mut [u8], mut nblocks: usize, s: &mut [u64; LANES], r: usize) {
    let mut idx = 0usize;
    while nblocks > 0 {
        keccakf1600_statepermute(s);
        for i in 0..r / 8 {
            store_u64(&mut h[idx + 8 * i..], s[i])
        }
        idx += r;
        nblocks -= 1;
    }
}

pub fn shake128_squeezeblocks(out: &mut [u8], nblocks: usize, state: &mut KeccakState) {
    keccak_squeezeblocks(out, nblocks, &mut state.s, SHAKE128_RATE);
}

pub fn shake256(out: &mut [u8], mut outlen: usize, input: &[u8], inlen: usize) {
    let mut state = KeccakState::new();
    let mut idx = 0;
    shake256_absorb_once(&mut state, input, inlen);
    let nblocks = outlen / SHAKE256_RATE;
    shake256_squeezeblocks(&mut out[idx..], nblocks, &mut state);
    outlen -= nblocks * SHAKE256_RATE;
    idx += nblocks * SHAKE256_RATE;
    shake256_squeeze(&mut out[idx..], outlen, &mut state);
}

pub fn sha3_256(h: &mut [u8], input: &[u8], inlen: usize) {
    let mut s = [0u64; 25];
    keccak_absorb_once(&mut s, SHA3_256_RATE, input, inlen, 0x06);
    keccakf1600_statepermute(&mut s);
    for i in 0..4 {
        store_u64(&mut h[8 * i..], s[i]);
    }
    s.zeroize();
}

pub fn sha3_512(h: &mut [u8], input: &[u8], inlen: usize) {
    let mut s = [0u64; 25];
    keccak_absorb_once(&mut s, SHA3_512_RATE, input, inlen, 0x06);
    keccakf1600_statepermute(&mut s);
    for i in 0..8 {
        store_u64(&mut h[8 * i..], s[i]);
    }
    s.zeroize();
}

fn keccak_finalize(s: &mut [u64; LANES], pos: usize, r: usize, p: u8) {
    s[pos / 8] ^= (p as u64) << (8 * (pos % 8));
    s[r / 8 - 1] ^= 1u64 << 63;
}

pub fn keccak_absorb_once(s: &mut [u64; LANES], r: usize, input: &[u8], mut inlen: usize, p: u8) {
    s.fill(0);

    let mut idx = 0usize;
    while inlen >= r {
        for i in 0..(r / 8) {
            s[i] ^= load_u64(&input[idx + 8 * i..]);
        }
        idx += r;
        inlen -= r;
        keccakf1600_statepermute(s);
    }

    for i in 0..inlen {
        s[i / 8] ^= (input[idx + i] as u64) << (8 * (i % 8));
    }
    s[inlen / 8] ^= (p as u64) << (8 * (inlen % 8));
    s[(r - 1) / 8] ^= 1u64 << 63;
}

fn keccak_squeeze(
    out: &mut [u8],
    mut outlen: usize,
    s: &mut [u64; LANES],
    mut pos: usize,
    r: usize,
) -> usize {
    let mut idx = 0;
    while outlen > 0 {
        if pos == r {
            keccakf1600_statepermute(s);
            pos = 0
        }
        let mut i = pos;
        while i < r && outlen > 0 {
            // `is_multiple_of` needs Rust 1.89; no MSRV is declared, so keep `%`.
            #[allow(clippy::manual_is_multiple_of)]
            let aligned = i % 8 == 0;
            if outlen >= 8 && aligned && i + 8 <= r {
                store_u64(&mut out[idx..], s[i / 8]);
                idx += 8;
                outlen -= 8;
                i += 8;
            } else {
                out[idx] = (s[i / 8] >> (8 * (i % 8))) as u8;
                idx += 1;
                outlen -= 1;
                i += 1;
            }
        }
        pos = i;
    }
    pos
}

pub fn shake128_absorb_once(state: &mut KeccakState, input: &[u8], inlen: usize) {
    keccak_absorb_once(&mut state.s, SHAKE128_RATE, input, inlen, 0x1F);
    state.pos = SHAKE128_RATE;
}

fn shake256_init(state: &mut KeccakState) {
    state.reset();
}

fn shake256_finalize(state: &mut KeccakState) {
    keccak_finalize(&mut state.s, state.pos, SHAKE256_RATE, 0x1F);
    state.pos = SHAKE256_RATE;
}

fn shake256_squeeze(out: &mut [u8], outlen: usize, state: &mut KeccakState) {
    state.pos = keccak_squeeze(out, outlen, &mut state.s, state.pos, SHAKE256_RATE);
}

fn shake256_absorb_once(state: &mut KeccakState, input: &[u8], inlen: usize) {
    keccak_absorb_once(&mut state.s, SHAKE256_RATE, input, inlen, 0x1F);
    state.pos = SHAKE256_RATE;
}

fn shake256_squeezeblocks(out: &mut [u8], nblocks: usize, state: &mut KeccakState) {
    keccak_squeezeblocks(out, nblocks, &mut state.s, SHAKE256_RATE);
}

fn shake128(out: &mut [u8], mut outlen: usize, input: &[u8], inlen: usize) {
    let mut state = KeccakState::new();
    let mut idx = 0;
    shake128_absorb_once(&mut state, input, inlen);
    let nblocks = outlen / SHAKE128_RATE;
    shake128_squeezeblocks(&mut out[idx..], nblocks, &mut state);
    outlen -= nblocks * SHAKE128_RATE;
    idx += nblocks * SHAKE128_RATE;
    shake128_squeeze(&mut out[idx..], outlen, &mut state);
}

fn shake128_squeeze(out: &mut [u8], outlen: usize, state: &mut KeccakState) {
    state.pos = keccak_squeeze(out, outlen, &mut state.s, state.pos, SHAKE128_RATE);
}
