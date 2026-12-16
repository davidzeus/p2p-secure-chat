use bip39::{Language, Mnemonic};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use libcrux_ml_kem::mlkem768::{self, MlKem768KeyPair, MlKem768PrivateKey, MlKem768PublicKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const QR_MAX_AGE_SECS: u64 = 60;
pub const ENTROPY_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("Entropía inválida: se requieren 16 bytes")]
    InvalidEntropyLength,
    #[error("Frase semilla BIP-39 en español inválida: {0}")]
    InvalidMnemonic(String),
    #[error("QR inválido o malformado: {0}")]
    InvalidQrPayload(String),
    #[error("QR expirado (antigüedad mayor a 60 segundos)")]
    QrExpired,
    #[error("Firma Ed25519 del QR inválida")]
    InvalidSignature,
    #[error("Clave pública inválida: {0}")]
    InvalidPublicKey(String),
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterIdentity {
    entropy: [u8; ENTROPY_LEN],
    ed25519_seed: [u8; 32],
    x25519_secret: [u8; 32],
    mlkem_dk: [u8; 2400],
    #[zeroize(skip)]
    mlkem_ek: [u8; 1184],
    #[zeroize(skip)]
    ed25519_pub: [u8; 32],
    #[zeroize(skip)]
    x25519_pub: [u8; 32],
    #[zeroize(skip)]
    peer_id: String,
    sqlcipher_key: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EphemeralQrPayload {
    pub ed25519_pub_hex: String,
    pub x25519_pub_hex: String,
    pub mlkem768_pub_hex: String,
    pub home_relays: Vec<String>,
    pub timestamp_sec: u64,
    pub nonce_hex: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug)]
pub struct VerifiedContactBundle {
    pub peer_id: String,
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub mlkem768_pub: [u8; 1184],
    pub home_relays: Vec<String>,
    pub safety_code_6: String,
}

impl MasterIdentity {
    /// Genera una nueva identidad con 16 bytes de OsRng y retorna (identidad, frase 12 palabras en español).
    /// La frase debe mostrarse UNA ÚNICA VEZ al usuario y luego limpiarse de memoria.
    pub fn generate_new() -> Result<(Self, Zeroizing<String>), IdentityError> {
        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        OsRng.fill_bytes(&mut *entropy);

        let mnemonic = Mnemonic::from_entropy_in(Language::Spanish, &*entropy)
            .map_err(|e| IdentityError::InvalidMnemonic(e.to_string()))?;
        let phrase = Zeroizing::new(mnemonic.words().collect::<Vec<_>>().join(" "));

        let identity = Self::from_entropy(&*entropy)?;
        Ok((identity, phrase))
    }

    /// Recupera la identidad desde una frase semilla BIP-39 de 12 palabras en español.
    pub fn from_mnemonic_phrase(phrase: &str) -> Result<Self, IdentityError> {
        let mnemonic = Mnemonic::parse_in_normalized(Language::Spanish, phrase.trim())
            .map_err(|e| IdentityError::InvalidMnemonic(e.to_string()))?;
        let entropy_vec = Zeroizing::new(mnemonic.to_entropy());
        if entropy_vec.len() != ENTROPY_LEN {
            return Err(IdentityError::InvalidEntropyLength);
        }
        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        entropy.copy_from_slice(&entropy_vec);
        Self::from_entropy(&*entropy)
    }

    /// Deriva determinísticamente todas las claves con BLAKE3 desde los 16 bytes de entropía.
    pub fn from_entropy(entropy: &[u8]) -> Result<Self, IdentityError> {
        if entropy.len() != ENTROPY_LEN {
            return Err(IdentityError::InvalidEntropyLength);
        }
        let mut ent = [0u8; ENTROPY_LEN];
        ent.copy_from_slice(entropy);

        // 1. Ed25519
        let ed25519_seed = blake3::derive_key("p2p-secure-chat/ed25519/v1", &ent);
        let signing_key = SigningKey::from_bytes(&ed25519_seed);
        let ed25519_pub = signing_key.verifying_key().to_bytes();

        // 2. X25519
        let x25519_secret = blake3::derive_key("p2p-secure-chat/x25519/v1", &ent);
        let x_static = X25519StaticSecret::from(x25519_secret);
        let x25519_pub = X25519PublicKey::from(&x_static).to_bytes();

        // 3. ML-KEM-768 (FIPS 203 vía libcrux-ml-kem)
        let mut mlkem_rng = Zeroizing::new([0u8; 64]);
        let mut xof = blake3::Hasher::new_derive_key("p2p-secure-chat/mlkem768/v1");
        xof.update(&ent);
        xof.finalize_xof().fill(&mut *mlkem_rng);

        let kp: MlKem768KeyPair = mlkem768::generate_key_pair(*mlkem_rng);
        let mut mlkem_dk = [0u8; 2400];
        mlkem_dk.copy_from_slice(kp.private_key().as_slice());
        let mut mlkem_ek = [0u8; 1184];
        mlkem_ek.copy_from_slice(kp.public_key().as_slice());

        // 4. peer_id público = blake3(ed25519_pub || x25519_pub) en hex
        let peer_id = compute_peer_id(&ed25519_pub, &x25519_pub);

        // 5. Clave SQLCipher de 32 bytes
        let sqlcipher_key = blake3::derive_key("p2p-secure-chat/sqlcipher/v1", &ent);

        Ok(Self {
            entropy: ent,
            ed25519_seed,
            x25519_secret,
            mlkem_dk,
            mlkem_ek,
            ed25519_pub,
            x25519_pub,
            peer_id,
            sqlcipher_key,
        })
    }

    pub fn entropy_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.entropy.to_vec())
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    pub fn ed25519_pub(&self) -> &[u8; 32] {
        &self.ed25519_pub
    }

    pub fn x25519_pub(&self) -> &[u8; 32] {
        &self.x25519_pub
    }

    pub fn x25519_secret(&self) -> &[u8; 32] {
        &self.x25519_secret
    }

    pub fn mlkem_ek(&self) -> &[u8; 1184] {
        &self.mlkem_ek
    }

    pub fn mlkem_private_key(&self) -> MlKem768PrivateKey {
        MlKem768PrivateKey::from(self.mlkem_dk)
    }

    pub fn sqlcipher_key_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.sqlcipher_key))
    }

    pub fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        let signing_key = SigningKey::from_bytes(&self.ed25519_seed);
        signing_key.sign(message).to_bytes()
    }

    /// Genera un QR efímero firmado con Ed25519 válido por 60 segundos.
    pub fn generate_ephemeral_qr(&self, home_relays: Vec<String>) -> Result<String, IdentityError> {
        let timestamp_sec = current_unix_secs();
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);

        let ed25519_pub_hex = hex::encode(self.ed25519_pub);
        let x25519_pub_hex = hex::encode(self.x25519_pub);
        let mlkem768_pub_hex = hex::encode(self.mlkem_ek);
        let nonce_hex = hex::encode(nonce);

        let canonical = canonical_qr_signing_bytes(
            &ed25519_pub_hex,
            &x25519_pub_hex,
            &mlkem768_pub_hex,
            &home_relays,
            timestamp_sec,
            &nonce_hex,
        );
        let sig = self.sign_bytes(&canonical);

        let payload = EphemeralQrPayload {
            ed25519_pub_hex,
            x25519_pub_hex,
            mlkem768_pub_hex,
            home_relays,
            timestamp_sec,
            nonce_hex,
            signature_hex: hex::encode(sig),
        };

        serde_json::to_string(&payload).map_err(|e| IdentityError::InvalidQrPayload(e.to_string()))
    }

    /// Verifica un QR efímero escaneado: rechaza >60s o firma Ed25519 inválida.
    /// Retorna los datos del contacto verificado y el código corto de 6 dígitos simétrico.
    pub fn verify_ephemeral_qr(&self, qr_json: &str) -> Result<VerifiedContactBundle, IdentityError> {
        let payload: EphemeralQrPayload = serde_json::from_str(qr_json)
            .map_err(|e| IdentityError::InvalidQrPayload(e.to_string()))?;

        let now = current_unix_secs();
        let diff = now.abs_diff(payload.timestamp_sec);
        if diff > QR_MAX_AGE_SECS {
            return Err(IdentityError::QrExpired);
        }

        let ed_pub_bytes = decode_fixed_hex::<32>(&payload.ed25519_pub_hex)?;
        let x_pub_bytes = decode_fixed_hex::<32>(&payload.x25519_pub_hex)?;
        let mlkem_pub_bytes = decode_fixed_hex::<1184>(&payload.mlkem768_pub_hex)?;
        let sig_bytes = decode_fixed_hex::<64>(&payload.signature_hex)?;

        // Validar clave ML-KEM-768 según FIPS 203
        let mlkem_pk = MlKem768PublicKey::from(mlkem_pub_bytes);
        if !mlkem768::validate_public_key(&mlkem_pk) {
            return Err(IdentityError::InvalidPublicKey("ML-KEM-768 inválida".into()));
        }

        let verifying_key = VerifyingKey::from_bytes(&ed_pub_bytes)
            .map_err(|e| IdentityError::InvalidPublicKey(e.to_string()))?;
        let signature = Signature::from_bytes(&sig_bytes);

        let canonical = canonical_qr_signing_bytes(
            &payload.ed25519_pub_hex,
            &payload.x25519_pub_hex,
            &payload.mlkem768_pub_hex,
            &payload.home_relays,
            payload.timestamp_sec,
            &payload.nonce_hex,
        );

        verifying_key
            .verify_strict(&canonical, &signature)
            .map_err(|_| IdentityError::InvalidSignature)?;

        let peer_id = compute_peer_id(&ed_pub_bytes, &x_pub_bytes);
        let safety_code_6 = compute_safety_code_6(&self.ed25519_pub, &ed_pub_bytes);

        Ok(VerifiedContactBundle {
            peer_id,
            ed25519_pub: ed_pub_bytes,
            x25519_pub: x_pub_bytes,
            mlkem768_pub: mlkem_pub_bytes,
            home_relays: payload.home_relays,
            safety_code_6,
        })
    }
}

pub fn compute_peer_id(ed25519_pub: &[u8; 32], x25519_pub: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ed25519_pub);
    hasher.update(x25519_pub);
    hex::encode(hasher.finalize().as_bytes())
}

/// Código corto de verificación de 6 dígitos simétrico: BLAKE3(min(pub_A, pub_B) || max(pub_A, pub_B)).
pub fn compute_safety_code_6(pub_a: &[u8; 32], pub_b: &[u8; 32]) -> String {
    let (first, second) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"p2p-secure-chat/safety-code/v1");
    hasher.update(first);
    hasher.update(second);
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();
    let num = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) % 1_000_000;
    format!("{:06}", num)
}

pub fn verify_ed25519_signature(
    ed25519_pub: &[u8; 32],
    message: &[u8],
    signature_bytes: &[u8; 64],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(ed25519_pub) else {
        return false;
    };
    let sig = Signature::from_bytes(signature_bytes);
    vk.verify_strict(message, &sig).is_ok()
}

fn canonical_qr_signing_bytes(
    ed_hex: &str,
    x_hex: &str,
    mlkem_hex: &str,
    relays: &[String],
    ts: u64,
    nonce_hex: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(b"QR_EXCHANGE_V1|");
    out.extend_from_slice(ed_hex.as_bytes());
    out.push(b'|');
    out.extend_from_slice(x_hex.as_bytes());
    out.push(b'|');
    out.extend_from_slice(mlkem_hex.as_bytes());
    out.push(b'|');
    for r in relays {
        out.extend_from_slice(r.as_bytes());
        out.push(b',');
    }
    out.push(b'|');
    out.extend_from_slice(&ts.to_be_bytes());
    out.push(b'|');
    out.extend_from_slice(nonce_hex.as_bytes());
    out
}

fn decode_fixed_hex<const N: usize>(s: &str) -> Result<[u8; N], IdentityError> {
    let bytes = hex::decode(s).map_err(|e| IdentityError::InvalidQrPayload(e.to_string()))?;
    if bytes.len() != N {
        return Err(IdentityError::InvalidQrPayload(format!(
            "Longitud hex esperada {}, obtenida {}",
            N,
            bytes.len()
        )));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
