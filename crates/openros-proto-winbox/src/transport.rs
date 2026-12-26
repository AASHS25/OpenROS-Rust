//! AES-128-CBC + HMAC-SHA1 encrypted WinBox M2 transport framing.

use aes::Aes128;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha1 = Hmac<Sha1>;

/// Encrypt a plaintext M2 payload using AES-128-CBC (PKCS7) and append a 20-byte HMAC-SHA1 tag.
pub fn encrypt_frame(
    aes_key: &[u8; 16],
    hmac_key: &[u8; 20],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut buf = vec![0u8; plaintext.len() + 16];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let ct_len = Aes128CbcEnc::new(aes_key.into(), iv.into())
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .expect("buffer sized for PKCS7")
        .len();
    buf.truncate(ct_len);

    let mut mac = HmacSha1::new_from_slice(hmac_key).unwrap();
    mac.update(iv);
    mac.update(&buf);
    let tag = mac.finalize().into_bytes();

    let mut out = Vec::with_capacity(16 + buf.len() + 20);
    out.extend_from_slice(iv);
    out.extend_from_slice(&buf);
    out.extend_from_slice(&tag);
    out
}

/// Verify HMAC-SHA1 in constant time and decrypt an AES-128-CBC frame.
pub fn decrypt_frame(
    aes_key: &[u8; 16],
    hmac_key: &[u8; 20],
    frame: &[u8],
) -> Result<Vec<u8>, String> {
    if frame.len() < 16 + 16 + 20 {
        return Err("encrypted WinBox frame too short".into());
    }
    let iv = &frame[..16];
    let ct = &frame[16..frame.len() - 20];
    let tag = &frame[frame.len() - 20..];

    let mut mac = HmacSha1::new_from_slice(hmac_key).unwrap();
    mac.update(iv);
    mac.update(ct);
    let expected = mac.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(tag)) {
        return Err("WinBox HMAC verification failed".into());
    }

    let mut buf = ct.to_vec();
    let pt = Aes128CbcDec::new(aes_key.into(), iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| "WinBox AES-128-CBC padding error".to_string())?;
    Ok(pt.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecsrp5::gen_stream_keys;

    #[test]
    fn aes_cbc_hmac_roundtrip_and_tamper_detection() {
        let keys = gen_stream_keys(true, &[0x99u8; 32]);
        let iv = [0x12u8; 16];
        let pt = b"M2\x01\x00\xff\x00";
        let mut enc = encrypt_frame(&keys.tx_aes, &keys.tx_hmac, &iv, pt);
        let dec = decrypt_frame(&keys.tx_aes, &keys.tx_hmac, &enc).unwrap();
        assert_eq!(dec, pt);

        // Tamper one ciphertext byte -> HMAC must fail
        enc[20] ^= 0x01;
        assert!(decrypt_frame(&keys.tx_aes, &keys.tx_hmac, &enc).is_err());
    }
}
