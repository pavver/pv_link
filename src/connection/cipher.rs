use crate::crypto::{NoiseReceiver, NoiseSender};
use crate::error::TransportError;

/// Encrypting half of an established channel.
pub(crate) enum TxCipher {
    Noise(NoiseSender),
    #[cfg(feature = "insecure-plain")]
    Plain,
}

impl TxCipher {
    pub(crate) fn seal(&mut self, chunk: &[u8]) -> Result<Vec<u8>, TransportError> {
        match self {
            Self::Noise(noise) => Ok(noise.encrypt(chunk)?),
            #[cfg(feature = "insecure-plain")]
            Self::Plain => Ok(chunk.to_vec()),
        }
    }
}

/// Decrypting half of an established channel.
pub(crate) enum RxCipher {
    Noise(NoiseReceiver),
    #[cfg(feature = "insecure-plain")]
    Plain,
}

impl RxCipher {
    pub(crate) fn open(&mut self, data: &[u8]) -> Result<Vec<u8>, TransportError> {
        match self {
            Self::Noise(noise) => Ok(noise.decrypt(data)?),
            #[cfg(feature = "insecure-plain")]
            Self::Plain => Ok(data.to_vec()),
        }
    }
}
