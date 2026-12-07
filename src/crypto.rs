use std::io::{Read, Write};

use aead::{
    KeyInit,
    stream::{DecryptorBE32, EncryptorBE32},
};
use anyhow::{Context, Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

pub const CHUNK: usize = 1024 * 1024;
const MAGIC: &[u8; 8] = b"LVLT\x01\0\0\0";
const TAG: usize = 16;

fn cipher(password: &[u8], salt: &[u8]) -> Result<XChaCha20Poly1305> {
    let params =
        Params::new(64 * 1024, 3, 4, Some(32)).map_err(|e| anyhow!("Argon2 parameters: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut *key)
        .map_err(|e| anyhow!("key derivation: {e}"))?;
    Ok(XChaCha20Poly1305::new((&*key).into()))
}

pub struct Encoder<W> {
    output: W,
    stream: EncryptorBE32<XChaCha20Poly1305>,
}

impl<W: Write> Encoder<W> {
    pub fn new(mut output: W, password: &[u8]) -> Result<Self> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 19];
        getrandom::getrandom(&mut salt).map_err(|e| anyhow!("OS randomness: {e}"))?;
        getrandom::getrandom(&mut nonce).map_err(|e| anyhow!("OS randomness: {e}"))?;
        let stream = EncryptorBE32::from_aead(cipher(password, &salt)?, (&nonce).into());
        output.write_all(MAGIC)?;
        output.write_all(&salt)?;
        output.write_all(&nonce)?;
        Ok(Self { output, stream })
    }

    pub fn frame(&mut self, data: &[u8]) -> Result<()> {
        ensure!(
            !data.is_empty() && data.len() <= CHUNK,
            "invalid frame size"
        );
        let encrypted = self
            .stream
            .encrypt_next(data)
            .map_err(|_| anyhow!("encryption failed or stream limit reached"))?;
        self.output
            .write_all(&(encrypted.len() as u32).to_be_bytes())?;
        self.output.write_all(&encrypted)?;
        Ok(())
    }

    pub fn finish(mut self) -> Result<()> {
        let encrypted = self
            .stream
            .encrypt_last(&[][..])
            .map_err(|_| anyhow!("could not finish encrypted stream"))?;
        self.output.write_all(&(TAG as u32).to_be_bytes())?;
        self.output.write_all(&encrypted)?;
        Ok(())
    }
}

pub struct Decoder<R> {
    input: R,
    stream: Option<DecryptorBE32<XChaCha20Poly1305>>,
}

impl<R: Read> Decoder<R> {
    pub fn new(mut input: R, password: &[u8]) -> Result<Self> {
        let mut magic = [0u8; 8];
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 19];
        input.read_exact(&mut magic)?;
        ensure!(&magic == MAGIC, "unrecognized vault format");
        input.read_exact(&mut salt)?;
        input.read_exact(&mut nonce)?;
        let stream = DecryptorBE32::from_aead(cipher(password, &salt)?, (&nonce).into());
        Ok(Self {
            input,
            stream: Some(stream),
        })
    }

    #[cfg(fuzzing)]
    pub fn fuzz_new(input: R) -> Self {
        let key = [0u8; 32];
        let nonce = [0u8; 19];
        let stream = DecryptorBE32::from_aead(
            XChaCha20Poly1305::new((&key).into()),
            (&nonce).into(),
        );
        Self {
            input,
            stream: Some(stream),
        }
    }

    pub fn frame(&mut self, max_plain: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let mut size = [0u8; 4];
        self.input
            .read_exact(&mut size)
            .context("missing encrypted frame")?;
        let size = u32::from_be_bytes(size) as usize;
        ensure!(
            (TAG..=max_plain + TAG).contains(&size),
            "invalid encrypted frame size"
        );
        let mut encrypted = vec![0u8; size];
        self.input
            .read_exact(&mut encrypted)
            .context("truncated encrypted frame")?;
        let auth_error = |_| anyhow!("authentication failed: wrong password or damaged vault");
        if size == TAG {
            self.stream
                .take()
                .context("stream already ended")?
                .decrypt_last(encrypted.as_slice())
                .map_err(auth_error)?;
            ensure!(
                self.input.read(&mut [0u8; 1])? == 0,
                "data after final frame"
            );
            return Ok(None);
        }
        let plain = self
            .stream
            .as_mut()
            .context("stream already ended")?
            .decrypt_next(encrypted.as_slice())
            .map_err(auth_error)?;
        Ok(Some(Zeroizing::new(plain)))
    }
}
