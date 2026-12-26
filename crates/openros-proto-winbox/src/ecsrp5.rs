//! Curve25519 Weierstrass EC-SRP5 validator & HKDF stream key derivation for WinBox 4.
//!
//! Matches the exact curve parameters, password validator derivation (`make_validator`),
//! and HMAC-SHA1 HKDF stream key derivation (`gen_stream_keys`) from OpenROS `openros-winbox`.

use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha1::Sha1;
use sha2::{Digest, Sha256};

type HmacSha1 = Hmac<Sha1>;

const P_HEX: &str = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED";
const A_HEX: &str = "2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA984914A144";
const MONT_A: u64 = 486_662;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Point {
    pub x: BigUint,
    pub y: BigUint,
}

fn prime_p() -> BigUint {
    BigUint::parse_bytes(P_HEX.as_bytes(), 16).unwrap()
}

fn curve_a() -> BigUint {
    BigUint::parse_bytes(A_HEX.as_bytes(), 16).unwrap()
}

fn mod_inv(a: &BigUint, p: &BigUint) -> BigUint {
    let two = BigUint::from(2u32);
    a.modpow(&(p - &two), p)
}

fn conv_to_m(p: &BigUint) -> BigUint {
    let inv3 = mod_inv(&BigUint::from(3u32), p);
    (BigUint::from(MONT_A) * inv3) % p
}

fn sqrt_mod_p(a_in: &BigUint, p: &BigUint) -> Option<(BigUint, BigUint)> {
    let zero = BigUint::from(0u32);
    let one = BigUint::from(1u32);
    let two = BigUint::from(2u32);
    let a = a_in % p;
    if a == zero {
        return Some((zero.clone(), zero));
    }
    let exp = (p - &one) >> 1;
    if a.modpow(&exp, p) != one {
        return None;
    }

    // Tonelli-Shanks for p ≡ 1 (mod 4)
    let mut q = p - &one;
    let mut s = 0u32;
    while (&q & &one) == zero {
        s += 1;
        q >>= 1;
    }
    let mut z = two.clone();
    while z.modpow(&exp, p) == one {
        z += &one;
    }
    let mut c = z.modpow(&q, p);
    let mut x = a.modpow(&((&q + &one) >> 1), p);
    let mut t = a.modpow(&q, p);
    let mut m = s;

    while t != one {
        let mut i = 1u32;
        let mut e = (&t * &t) % p;
        while e != one {
            e = (&e * &e) % p;
            i += 1;
        }
        let shift = 1u32 << (m - i - 1);
        let b = c.modpow(&BigUint::from(shift), p);
        x = (&x * &b) % p;
        let b2 = (&b * &b) % p;
        t = (&t * &b2) % p;
        c = b2;
        m = i;
    }
    let neg = p - &x;
    Some((x, neg))
}

/// Lift a Montgomery x-coordinate with parity bit into Weierstrass curve coordinates.
pub fn lift_x(x_mont: &BigUint, parity: u8) -> Option<Point> {
    let p = prime_p();
    let x = x_mont % &p;
    let x2 = (&x * &x) % &p;
    let x3 = (&x2 * &x) % &p;
    let y2 = (x3 + BigUint::from(MONT_A) * x2 + &x) % &p;
    let xw = (&x + conv_to_m(&p)) % &p;
    let (y0, y1) = sqrt_mod_p(&y2, &p)?;
    let chosen_y = if (y0.bit(0) as u8) == (parity & 1) {
        y0
    } else {
        y1
    };
    Some(Point { x: xw, y: chosen_y })
}

pub fn ec_add(p1: Option<&Point>, p2: Option<&Point>) -> Option<Point> {
    let (Some(a), Some(b)) = (p1, p2) else {
        return p1.cloned().or_else(|| p2.cloned());
    };
    let p = prime_p();
    if a.x == b.x && (&a.y + &b.y) % &p == BigUint::from(0u32) {
        return None;
    }
    let lam = if a == b {
        let num = (BigUint::from(3u32) * &a.x * &a.x + curve_a()) % &p;
        let den = (BigUint::from(2u32) * &a.y) % &p;
        (num * mod_inv(&den, &p)) % &p
    } else {
        let num = (&b.y + &p - &a.y) % &p;
        let den = (&b.x + &p - &a.x) % &p;
        (num * mod_inv(&den, &p)) % &p
    };
    let x3 = ((&lam * &lam) % &p + &p + &p - &a.x - &b.x) % &p;
    let y3 = ((&lam * ((&a.x + &p - &x3) % &p)) % &p + &p - &a.y) % &p;
    Some(Point { x: x3, y: y3 })
}

pub fn ec_mul(k: &BigUint, pt: &Point) -> Option<Point> {
    let mut res: Option<Point> = None;
    let mut addend = Some(pt.clone());
    for bit in 0..k.bits() {
        if k.bit(bit) {
            res = ec_add(res.as_ref(), addend.as_ref());
        }
        addend = ec_add(addend.as_ref(), addend.as_ref());
    }
    res
}

pub fn generator_g() -> Point {
    lift_x(&BigUint::from(9u32), 0).expect("Curve25519 generator x=9 is valid")
}

pub fn to_montgomery(pt: &Point) -> ([u8; 32], u8) {
    let p = prime_p();
    let conv_from_m = &p - conv_to_m(&p);
    let x = (&pt.x + conv_from_m) % &p;
    let raw = x.to_bytes_be();
    let mut out = [0u8; 32];
    let offset = 32usize.saturating_sub(raw.len());
    out[offset..].copy_from_slice(&raw);
    (out, pt.y.bit(0) as u8)
}

/// Derive the 33-byte WinBox EC-SRP5 password validator (`x_gamma = x_mont[32] || parity[1]`).
pub fn make_validator(username: &str, password: &str, salt: &[u8]) -> [u8; 33] {
    let inner = Sha256::digest(format!("{username}:{password}").as_bytes());
    let mut outer = Sha256::new();
    outer.update(salt);
    outer.update(inner);
    let priv_bytes = outer.finalize();
    let k = BigUint::from_bytes_be(&priv_bytes);
    let pt = ec_mul(&k, &generator_g()).expect("non-zero validator scalar");
    let (x, parity) = to_montgomery(&pt);
    let mut out = [0u8; 33];
    out[..32].copy_from_slice(&x);
    out[32] = parity;
    out
}

fn hkdf_sha1(msg: &[u8]) -> [u8; 36] {
    let mut m1 = HmacSha1::new_from_slice(&[0u8; 64]).unwrap();
    m1.update(msg);
    let h1 = m1.finalize().into_bytes();

    let mut out = [0u8; 36];
    let mut prev: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    for i in [1u8, 2u8] {
        let mut m2 = HmacSha1::new_from_slice(&h1).unwrap();
        m2.update(&prev);
        m2.update(&[i]);
        let h2 = m2.finalize().into_bytes();
        let take = (36 - pos).min(h2.len());
        out[pos..pos + take].copy_from_slice(&h2[..take]);
        pos += take;
        prev = h2.to_vec();
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamKeys {
    pub tx_aes: [u8; 16],
    pub rx_aes: [u8; 16],
    pub tx_hmac: [u8; 20],
    pub rx_hmac: [u8; 20],
}

/// Derive WinBox AES-128-CBC and HMAC-SHA1 keys from shared secret `z`.
pub fn gen_stream_keys(server: bool, z: &[u8]) -> StreamKeys {
    const MAGIC2: &[u8] =
        b"On the client side, this is the send key; on the server side, it is the receive key.";
    const MAGIC3: &[u8] =
        b"On the client side, this is the receive key; on the server side, it is the send key.";

    let (tx_magic, rx_magic) = if server {
        (MAGIC3, MAGIC2)
    } else {
        (MAGIC2, MAGIC3)
    };

    let derive = |magic: &[u8]| {
        let mut h = Sha1::new();
        h.update(z);
        h.update([0x00u8; 40]);
        h.update(magic);
        h.update([0xF2u8; 40]);
        let digest = h.finalize();
        hkdf_sha1(&digest[..16])
    };

    let send = derive(tx_magic);
    let recv = derive(rx_magic);
    StreamKeys {
        tx_aes: send[..16].try_into().unwrap(),
        rx_aes: recv[..16].try_into().unwrap(),
        tx_hmac: send[16..36].try_into().unwrap(),
        rx_hmac: recv[16..36].try_into().unwrap(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_is_deterministic_and_keys_are_symmetric_between_client_and_server() {
        let salt = [0x11u8; 16];
        let v1 = make_validator("admin", "secret-pass-123", &salt);
        let v2 = make_validator("admin", "secret-pass-123", &salt);
        let v3 = make_validator("admin", "different-pass", &salt);
        assert_eq!(v1, v2);
        assert_ne!(v1, v3);
        assert!(v1[32] <= 1);

        let z = [0x42u8; 32];
        let srv = gen_stream_keys(true, &z);
        let cli = gen_stream_keys(false, &z);
        assert_eq!(srv.tx_aes, cli.rx_aes);
        assert_eq!(srv.rx_aes, cli.tx_aes);
        assert_eq!(srv.tx_hmac, cli.rx_hmac);
        assert_eq!(srv.rx_hmac, cli.tx_hmac);
    }
}
