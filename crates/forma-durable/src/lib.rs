//! Types shared by Forma's durable journey stores.

use forma::{JourneyError, SyntheticIdentity};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read};

/// Provider state that can be written down and read back after a restart.
pub trait DurableCheckpoint: Sized {
    fn encode(&self) -> Vec<u8>;
    /// Return `None` for bytes this version does not understand.
    fn decode(bytes: &[u8]) -> Option<Self>;
}

/// The pending-poll count used by [`forma::MockEid`].
impl DurableCheckpoint for u8 {
    fn encode(&self) -> Vec<u8> {
        vec![*self]
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [value] => Some(*value),
            _ => None,
        }
    }
}

fn unavailable<E>(_: E) -> JourneyError {
    JourneyError::StateUnavailable
}

macro_rules! secret {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Eq, PartialEq)]
        pub struct $name([u8; 32]);

        impl $name {
            /// The value to keep server side. Treat it as a credential.
            pub fn to_secret(&self) -> String {
                self.0.iter().map(|byte| format!("{byte:02x}")).collect()
            }

            pub fn from_secret(value: &str) -> Option<Self> {
                if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let mut bytes = [0; 32];
                for (index, byte) in bytes.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
                }
                Some(Self(bytes))
            }

            /// A fresh value from the operating system.
            pub fn random() -> Result<Self, JourneyError> {
                let mut bytes = [0; 32];
                File::open("/dev/urandom")
                    .and_then(|mut file| file.read_exact(&mut bytes))
                    .map_err(unavailable)?;
                Ok(Self(bytes))
            }

            /// What a store keeps instead of the secret.
            pub fn digest(&self) -> Vec<u8> {
                Sha256::digest(self.0).to_vec()
            }
        }
    };
}

secret!(
    /// Ties a journey to the caller that started it, for example a server-side
    /// session. It is not a cookie or a network credential.
    DurableBinding
);
secret!(
    /// Continuation for one waiting journey. Each use replaces it.
    DurableTicket
);

impl DurableBinding {
    /// Same as `random`.
    pub fn generate() -> Result<Self, JourneyError> {
        Self::random()
    }
}

pub enum DurableProgress {
    Waiting(DurableTicket),
    Completed(SyntheticIdentity),
}
