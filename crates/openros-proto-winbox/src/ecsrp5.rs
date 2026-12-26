//! Curve25519 Weierstrass EC-SRP5 handshake, validator & HKDF stream key derivation for WinBox 3/4.
//!
//! Matches the exact curve parameters, `redp1`, `make_validator`, ECPEPKGP-SRP-B server handshake,
//! and HMAC-SHA1 HKDF stream key derivation from OpenROS `openros-winbox`.

use std::fs::File;
use std::io::Read;

use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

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

pub fn ec_neg(pt: &Point) -> Point {
    let p = prime_p();
    Point {
        x: pt.x.clone(),
        y: (&p - (&pt.y % &p)) % &p,
    }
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

/// Hash-to-curve `redp1` used by MikroTik EC-SRP5 (ECPEPKGP-SRP-B).
pub fn redp1(x_in: &[u8], parity: u8) -> Point {
    let mut x = BigUint::from_bytes_be(&Sha256::digest(x_in));
    let one = BigUint::from(1u32);
    loop {
        let mut buf = [0u8; 32];
        let raw = x.to_bytes_be();
        let off = 32usize.saturating_sub(raw.len());
        buf[off..].copy_from_slice(&raw[raw.len().saturating_sub(32)..]);
        let x2 = Sha256::digest(buf);
        if let Some(pt) = lift_x(&BigUint::from_bytes_be(&x2), parity) {
            return pt;
        }
        x += &one;
    }
}

pub fn password_validator_priv(username: &str, password: &str, salt: &[u8]) -> [u8; 32] {
    let inner = Sha256::digest(format!("{username}:{password}").as_bytes());
    let mut outer = Sha256::new();
    outer.update(salt);
    outer.update(inner);
    outer.finalize().into()
}

/// Derive the 33-byte WinBox EC-SRP5 password validator (`x_gamma = x_mont[32] || parity[1]`).
pub fn make_validator(username: &str, password: &str, salt: &[u8]) -> [u8; 33] {
    let priv_bytes = password_validator_priv(username, password, salt);
    let k = BigUint::from_bytes_be(&priv_bytes);
    let pt = ec_mul(&k, &generator_g()).expect("non-zero validator scalar");
    let (x, parity) = to_montgomery(&pt);
    let mut out = [0u8; 33];
    out[..32].copy_from_slice(&x);
    out[32] = parity;
    out
}

/// Fill `out` with cryptographic random bytes from `/dev/urandom` (with time/hash fallback).
pub fn fill_random(out: &mut [u8]) {
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(out).is_ok()
    {
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut seed = Sha256::digest(nanos.to_le_bytes()).to_vec();
    for chunk in out.chunks_mut(32) {
        let take = chunk.len().min(seed.len());
        chunk[..take].copy_from_slice(&seed[..take]);
        seed = Sha256::digest(&seed).to_vec();
    }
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

/// Derive WinBox AES-128-CBC and HMAC-SHA1 keys from shared secret `sha256(z)`.
pub fn gen_stream_keys(server: bool, secret: &[u8]) -> StreamKeys {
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
        h.update(secret);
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

/// Server-side EC-SRP5 handshake state machine.
pub struct SrpServer {
    pub username: String,
    x_w_a: [u8; 32],
    x_w_a_parity: u8,
    x_w_b: [u8; 32],
    x_gamma: [u8; 32],
    server_priv: [u8; 32],
}

impl SrpServer {
    /// Process stage 0 handshake body (`username\0 + x_w_a[32] + parity[1]`).
    /// Returns the stage 0 reply body (`x_w_b[32] + parity[1] + salt[16]`).
    pub fn stage0<F>(body: &[u8], lookup: F) -> Result<(Self, Vec<u8>), String>
    where
        F: FnOnce(&str) -> Option<([u8; 16], [u8; 33])>,
    {
        let nul = body
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| "missing username NUL terminator".to_string())?;
        let username = String::from_utf8_lossy(&body[..nul]).into_owned();
        let x_a = &body[nul + 1..];
        if x_a.len() != 33 {
            return Err(format!("invalid client public key length {}", x_a.len()));
        }
        let (salt, xg) = lookup(&username).ok_or_else(|| "authentication failed".to_string())?;

        let mut x_w_a = [0u8; 32];
        x_w_a.copy_from_slice(&x_a[..32]);
        let x_w_a_parity = x_a[32];

        let mut x_gamma = [0u8; 32];
        x_gamma.copy_from_slice(&xg[..32]);

        let mut server_priv = [0u8; 32];
        fill_random(&mut server_priv);

        let b_int = BigUint::from_bytes_be(&server_priv);
        let pub_pt = ec_mul(&b_int, &generator_g()).ok_or("invalid server scalar")?;
        let gamma_pt = redp1(&x_gamma, 0);
        let pt = ec_add(Some(&gamma_pt), Some(&pub_pt)).ok_or("point at infinity")?;
        let (x_w_b, x_w_b_parity) = to_montgomery(&pt);

        let mut reply = Vec::with_capacity(33 + 16);
        reply.extend_from_slice(&x_w_b);
        reply.push(x_w_b_parity);
        reply.extend_from_slice(&salt);

        Ok((
            Self {
                username,
                x_w_a,
                x_w_a_parity,
                x_w_b,
                x_gamma,
                server_priv,
            },
            reply,
        ))
    }

    /// Process stage 1 client confirmation (`32 bytes`).
    /// Returns `(server_cc[32], StreamKeys)`.
    pub fn stage1(&self, client_cc: &[u8]) -> Result<([u8; 32], StreamKeys), String> {
        if client_cc.len() != 32 {
            return Err("invalid client confirmation length".into());
        }
        let mut j_hasher = Sha256::new();
        j_hasher.update(self.x_w_a);
        j_hasher.update(self.x_w_b);
        let j: [u8; 32] = j_hasher.finalize().into();

        let b_int = BigUint::from_bytes_be(&self.server_priv);
        let j_int = BigUint::from_bytes_be(&j);
        let xg_int = BigUint::from_bytes_be(&self.x_gamma);
        let w_a = lift_x(&BigUint::from_bytes_be(&self.x_w_a), self.x_w_a_parity)
            .ok_or("invalid client curve point")?;

        let mut matched_z: Option<[u8; 32]> = None;
        for parity in [1u8, 0u8] {
            let Some(gamma) = lift_x(&xg_int, parity) else {
                continue;
            };
            let Some(j_gamma) = ec_mul(&j_int, &gamma) else {
                continue;
            };
            let Some(sum_pt) = ec_add(Some(&j_gamma), Some(&w_a)) else {
                continue;
            };
            let Some(z_pt) = ec_mul(&b_int, &sum_pt) else {
                continue;
            };
            let (cand, _) = to_montgomery(&z_pt);
            let mut h = Sha256::new();
            h.update(j);
            h.update(cand);
            let expect: [u8; 32] = h.finalize().into();
            if bool::from(expect.ct_eq(client_cc)) {
                matched_z = Some(cand);
                break;
            }
        }

        let z = matched_z.ok_or_else(|| "wrong username or password".to_string())?;
        let secret: [u8; 32] = Sha256::digest(z).into();
        let keys = gen_stream_keys(true, &secret);

        let mut scc = Sha256::new();
        scc.update(j);
        scc.update(client_cc);
        scc.update(z);
        let server_cc: [u8; 32] = scc.finalize().into();
        Ok((server_cc, keys))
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

    #[test]
    fn full_ec_srp5_client_server_handshake_succeeds_and_rejects_wrong_password() {
        let salt = [0x33u8; 16];
        let xg = make_validator("admin", "", &salt);

        // Client stage 0: a * G
        let a_bytes = [0x22u8; 32];
        let a_int = BigUint::from_bytes_be(&a_bytes);
        let w_a_pt = ec_mul(&a_int, &generator_g()).unwrap();
        let (x_w_a, x_w_a_par) = to_montgomery(&w_a_pt);

        let mut s0_body = b"admin\0".to_vec();
        s0_body.extend_from_slice(&x_w_a);
        s0_body.push(x_w_a_par);

        let (server, s0_reply) =
            SrpServer::stage0(&s0_body, |u| (u == "admin").then_some((salt, xg))).unwrap();
        assert_eq!(s0_reply.len(), 49);

        let x_w_b = &s0_reply[..32];
        let x_w_b_par = s0_reply[32];
        let recv_salt = &s0_reply[33..49];
        assert_eq!(recv_salt, &salt);

        // Client stage 1: compute Z = (a + J * i) * (W_b - redp1(x_gamma, 0))
        let i_priv = password_validator_priv("admin", "", recv_salt);
        let i_int = BigUint::from_bytes_be(&i_priv);
        let gamma_pt = ec_mul(&i_int, &generator_g()).unwrap();
        let (xg_cli, _) = to_montgomery(&gamma_pt);

        let w_b_pt = lift_x(&BigUint::from_bytes_be(x_w_b), x_w_b_par).unwrap();
        let mask_pt = redp1(&xg_cli, 0);
        let pub_b = ec_add(Some(&w_b_pt), Some(&ec_neg(&mask_pt))).unwrap();

        let mut j_h = Sha256::new();
        j_h.update(x_w_a);
        j_h.update(x_w_b);
        let j: [u8; 32] = j_h.finalize().into();
        let exp = &a_int + BigUint::from_bytes_be(&j) * &i_int;
        let z_pt = ec_mul(&exp, &pub_b).unwrap();
        let (z_cli, _) = to_montgomery(&z_pt);

        let mut cc_h = Sha256::new();
        cc_h.update(j);
        cc_h.update(z_cli);
        let client_cc: [u8; 32] = cc_h.finalize().into();

        let (server_cc, srv_keys) = server.stage1(&client_cc).unwrap();
        let cli_secret: [u8; 32] = Sha256::digest(z_cli).into();
        let cli_keys = gen_stream_keys(false, &cli_secret);

        let mut expect_scc = Sha256::new();
        expect_scc.update(j);
        expect_scc.update(client_cc);
        expect_scc.update(z_cli);
        assert_eq!(server_cc.as_slice(), expect_scc.finalize().as_slice());
        assert_eq!(srv_keys.tx_aes, cli_keys.rx_aes);
        assert_eq!(srv_keys.rx_aes, cli_keys.tx_aes);

        // Wrong confirmation must fail
        let mut bad_cc = client_cc;
        bad_cc[0] ^= 0xFF;
        assert!(server.stage1(&bad_cc).is_err());
    }
}
