use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PADDING_BLOCK_SIZE: usize = 128;
pub const MAX_SKIP: usize = 64;

#[derive(Debug, Error)]
pub enum RatchetError {
    #[error("Error de cifrado ChaCha20-Poly1305")]
    AeadFailure,
    #[error("Demasiados mensajes saltados (> MAX_SKIP={MAX_SKIP})")]
    TooManySkippedMessages,
    #[error("Padding inválido en el mensaje descifrado")]
    InvalidPadding,
    #[error("Mensaje demasiado grande")]
    MessageTooLarge,
    #[error("Estado de ratchet no inicializado para envío")]
    NotInitializedForSend,
    #[error("Error de serialización: {0}")]
    Serialization(String),
    #[error("Sealed Sender inválido")]
    InvalidSealedSender,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RatchetHeader {
    pub dh_pub: [u8; 32],
    pub pn: u32,
    pub n: u32,
    /// Presente únicamente en el primer mensaje de sesión híbrida (encapsulación ML-KEM-768)
    pub mlkem_ct: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RatchetEnvelope {
    pub header: RatchetHeader,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

/// Sobre Sealed Sender: oculta el `sender_peer_id` y `sender_ed25519_pub` usando una clave efímera X25519.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedSenderPacket {
    pub ephemeral_pub: [u8; 32],
    pub nonce: [u8; 12],
    pub encrypted_payload: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SealedInnerPayload {
    pub sender_peer_id: String,
    pub sender_ed25519_pub: [u8; 32],
    #[zeroize(skip)]
    pub ratchet_envelope: RatchetEnvelope,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SkippedKeyEntry {
    dh_pub: [u8; 32],
    n: u32,
    message_key: [u8; 32],
}

/// Full Double Ratchet Híbrido Poscuántico (X25519 + ML-KEM-768) con clave única por mensaje.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FullDoubleRatchet {
    root_key: [u8; 32],
    dh_s_priv: [u8; 32],
    dh_s_pub: [u8; 32],
    dh_r_pub: Option<[u8; 32]>,
    ck_s: Option<[u8; 32]>,
    ck_r: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    pending_mlkem_ct: Option<Vec<u8>>,
    skipped_keys: Vec<SkippedKeyEntry>,
}

impl FullDoubleRatchet {
    /// Inicializa sesión como iniciador (Alice) combinando X25519 + ML-KEM-768.
    pub fn init_initiator(
        our_x25519_priv: &[u8; 32],
        peer_x25519_pub: &[u8; 32],
        peer_mlkem_pub: &[u8; 1184],
    ) -> Result<Self, RatchetError> {
        let mut mlkem_rand = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *mlkem_rand);
        let ek = MlKem768PublicKey::from(*peer_mlkem_pub);
        let (ct, mlkem_ss) = mlkem768::encapsulate(&ek, *mlkem_rand);

        let x_our = X25519StaticSecret::from(*our_x25519_priv);
        let x_peer = X25519PublicKey::from(*peer_x25519_pub);
        let x_ss = x_our.diffie_hellman(&x_peer);

        let initial_rk = combine_hybrid_secret(x_ss.as_bytes(), &mlkem_ss);

        // Par DH efímero inicial para el primer paso del ratchet
        let (dh_s_priv, dh_s_pub) = generate_x25519_pair();
        let dh_out = dh_compute(&dh_s_priv, peer_x25519_pub);
        let (root_key, ck_s) = kdf_rk(&initial_rk, &dh_out);

        Ok(Self {
            root_key,
            dh_s_priv,
            dh_s_pub,
            dh_r_pub: Some(*peer_x25519_pub),
            ck_s: Some(ck_s),
            ck_r: None,
            ns: 0,
            nr: 0,
            pn: 0,
            pending_mlkem_ct: Some(ct.as_slice().to_vec()),
            skipped_keys: Vec::with_capacity(MAX_SKIP),
        })
    }

    /// Inicializa sesión simétrica (ambos pares escanean QR): cualquiera puede enviar primero.
    /// `shared_hybrid_salt` es `BLAKE3(min(mlkem_A, mlkem_B) || max(mlkem_A, mlkem_B))`.
    pub fn init_symmetric(
        our_x25519_priv: &[u8; 32],
        peer_x25519_pub: &[u8; 32],
        shared_hybrid_salt: &[u8; 32],
    ) -> Result<Self, RatchetError> {
        let x_our = X25519StaticSecret::from(*our_x25519_priv);
        let x_peer = X25519PublicKey::from(*peer_x25519_pub);
        let x_ss = x_our.diffie_hellman(&x_peer);

        let initial_rk = combine_hybrid_secret(x_ss.as_bytes(), shared_hybrid_salt);
        let dh_s_pub = X25519PublicKey::from(&x_our).to_bytes();

        Ok(Self {
            root_key: initial_rk,
            dh_s_priv: *our_x25519_priv,
            dh_s_pub,
            dh_r_pub: Some(*peer_x25519_pub),
            ck_s: None,
            ck_r: None,
            ns: 0,
            nr: 0,
            pn: 0,
            pending_mlkem_ct: None,
            skipped_keys: Vec::with_capacity(MAX_SKIP),
        })
    }

    /// Inicializa sesión como receptor (Bob) al recibir el primer mensaje con `mlkem_ct`.
    pub fn init_responder(
        our_x25519_priv: &[u8; 32],
        our_mlkem_dk: &MlKem768PrivateKey,
        peer_x25519_identity_pub: &[u8; 32],
        mlkem_ct_bytes: &[u8],
    ) -> Result<Self, RatchetError> {
        if mlkem_ct_bytes.len() != 1088 {
            return Err(RatchetError::AeadFailure);
        }
        let mut ct_arr = [0u8; 1088];
        ct_arr.copy_from_slice(mlkem_ct_bytes);
        let ct = MlKem768Ciphertext::from(ct_arr);
        let mlkem_ss = mlkem768::decapsulate(our_mlkem_dk, &ct);

        let x_our = X25519StaticSecret::from(*our_x25519_priv);
        let x_peer = X25519PublicKey::from(*peer_x25519_identity_pub);
        let x_ss = x_our.diffie_hellman(&x_peer);

        let initial_rk = combine_hybrid_secret(x_ss.as_bytes(), &mlkem_ss);
        let dh_s_pub = X25519PublicKey::from(&x_our).to_bytes();

        Ok(Self {
            root_key: initial_rk,
            dh_s_priv: *our_x25519_priv,
            dh_s_pub,
            dh_r_pub: None,
            ck_s: None,
            ck_r: None,
            ns: 0,
            nr: 0,
            pn: 0,
            pending_mlkem_ct: None,
            skipped_keys: Vec::with_capacity(MAX_SKIP),
        })
    }

    /// Cifra un mensaje con padding constante y clave única que se zeroiza al instante.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetEnvelope, RatchetError> {
        if self.ck_s.is_none() {
            let remote_pub = self.dh_r_pub.ok_or(RatchetError::NotInitializedForSend)?;
            let (new_priv, new_pub) = generate_x25519_pair();
            self.dh_s_priv = new_priv;
            self.dh_s_pub = new_pub;
            let dh_send = dh_compute(&self.dh_s_priv, &remote_pub);
            let (new_rk, ck_s) = kdf_rk(&self.root_key, &dh_send);
            self.root_key = new_rk;
            self.ck_s = Some(ck_s);
        }
        let ck_s = self.ck_s.ok_or(RatchetError::NotInitializedForSend)?;
        let (next_ck_s, mut mk) = kdf_ck(&ck_s);
        self.ck_s = Some(next_ck_s);

        let header = RatchetHeader {
            dh_pub: self.dh_s_pub,
            pn: self.pn,
            n: self.ns,
            mlkem_ct: self.pending_mlkem_ct.take(),
        };
        self.ns += 1;

        let padded = pad_to_512(plaintext)?;
        let aad = bincode_header_aad(&header);
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&mk));
        let res = cipher.encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &padded,
                aad: &aad,
            },
        );
        mk.zeroize();

        let ciphertext = res.map_err(|_| RatchetError::AeadFailure)?;
        Ok(RatchetEnvelope {
            header,
            nonce,
            ciphertext,
        })
    }

    /// Descifra un mensaje, manejando rotación DH (Post-Compromise Security) y mensajes fuera de orden.
    pub fn decrypt(&mut self, envelope: &RatchetEnvelope) -> Result<Zeroizing<Vec<u8>>, RatchetError> {
        // 1. Verificar si la clave está en skipped_keys
        if let Some(pos) = self
            .skipped_keys
            .iter()
            .position(|k| k.dh_pub == envelope.header.dh_pub && k.n == envelope.header.n)
        {
            let mut entry = self.skipped_keys.remove(pos);
            let res = decrypt_with_key(&entry.message_key, envelope);
            entry.zeroize();
            return res;
        }

        // 2. Si cambió la clave DH del remitente, ejecutar DH Ratchet step
        if self.dh_r_pub != Some(envelope.header.dh_pub) {
            self.skip_message_keys(envelope.header.pn)?;
            self.dh_ratchet(&envelope.header.dh_pub)?;
        }

        // 3. Saltar claves perdidas dentro de la cadena actual
        self.skip_message_keys(envelope.header.n)?;

        let ck_r = self.ck_r.ok_or(RatchetError::AeadFailure)?;
        let (next_ck_r, mut mk) = kdf_ck(&ck_r);
        self.ck_r = Some(next_ck_r);
        self.nr += 1;

        let res = decrypt_with_key(&mk, envelope);
        mk.zeroize();
        res
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), RatchetError> {
        if self.nr + (MAX_SKIP as u32) < until {
            return Err(RatchetError::TooManySkippedMessages);
        }
        if let Some(mut ck_r) = self.ck_r {
            while self.nr < until {
                let (next_ck_r, mk) = kdf_ck(&ck_r);
                ck_r = next_ck_r;
                if self.skipped_keys.len() >= MAX_SKIP {
                    let mut old = self.skipped_keys.remove(0);
                    old.zeroize();
                }
                if let Some(dh_r) = self.dh_r_pub {
                    self.skipped_keys.push(SkippedKeyEntry {
                        dh_pub: dh_r,
                        n: self.nr,
                        message_key: mk,
                    });
                }
                self.nr += 1;
            }
            self.ck_r = Some(ck_r);
        }
        Ok(())
    }

    fn dh_ratchet(&mut self, remote_dh_pub: &[u8; 32]) -> Result<(), RatchetError> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dh_r_pub = Some(*remote_dh_pub);

        let dh_recv = dh_compute(&self.dh_s_priv, remote_dh_pub);
        let (rk1, ck_r) = kdf_rk(&self.root_key, &dh_recv);
        self.root_key = rk1;
        self.ck_r = Some(ck_r);

        let (new_priv, new_pub) = generate_x25519_pair();
        self.dh_s_priv = new_priv;
        self.dh_s_pub = new_pub;

        let dh_send = dh_compute(&self.dh_s_priv, remote_dh_pub);
        let (rk2, ck_s) = kdf_rk(&self.root_key, &dh_send);
        self.root_key = rk2;
        self.ck_s = Some(ck_s);
        Ok(())
    }

    pub fn to_json_zeroizing(&self) -> Result<Zeroizing<String>, RatchetError> {
        serde_json::to_string(self)
            .map(Zeroizing::new)
            .map_err(|e| RatchetError::Serialization(e.to_string()))
    }

    pub fn from_json(json: &str) -> Result<Self, RatchetError> {
        serde_json::from_str(json).map_err(|e| RatchetError::Serialization(e.to_string()))
    }
}

/// Cifra un sobre en modo Sealed Sender para que ningún relé conozca al remitente.
pub fn seal_sender_packet(
    recipient_x25519_pub: &[u8; 32],
    inner: &SealedInnerPayload,
) -> Result<SealedSenderPacket, RatchetError> {
    let (mut eph_priv, eph_pub) = generate_x25519_pair();
    let mut shared = dh_compute(&eph_priv, recipient_x25519_pub);
    eph_priv.zeroize();

    let mut key = blake3::derive_key("p2p-secure-chat/sealed-sender/v1", &shared);
    shared.zeroize();

    let serialized = Zeroizing::new(
        bincode::serialize(inner).map_err(|e| RatchetError::Serialization(e.to_string()))?,
    );
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let res = cipher.encrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: &serialized,
            aad: &eph_pub,
        },
    );
    key.zeroize();

    let encrypted_payload = res.map_err(|_| RatchetError::AeadFailure)?;
    Ok(SealedSenderPacket {
        ephemeral_pub: eph_pub,
        nonce,
        encrypted_payload,
    })
}

/// Descifra un sobre Sealed Sender usando la clave privada X25519 del destinatario.
pub fn unseal_sender_packet(
    our_x25519_priv: &[u8; 32],
    packet: &SealedSenderPacket,
) -> Result<SealedInnerPayload, RatchetError> {
    let mut shared = dh_compute(our_x25519_priv, &packet.ephemeral_pub);
    let mut key = blake3::derive_key("p2p-secure-chat/sealed-sender/v1", &shared);
    shared.zeroize();

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let res = cipher.decrypt(
        Nonce::from_slice(&packet.nonce),
        Payload {
            msg: &packet.encrypted_payload,
            aad: &packet.ephemeral_pub,
        },
    );
    key.zeroize();

    let plaintext = Zeroizing::new(res.map_err(|_| RatchetError::InvalidSealedSender)?);
    bincode::deserialize(&plaintext).map_err(|_| RatchetError::InvalidSealedSender)
}

fn decrypt_with_key(
    mk: &[u8; 32],
    envelope: &RatchetEnvelope,
) -> Result<Zeroizing<Vec<u8>>, RatchetError> {
    let aad = bincode_header_aad(&envelope.header);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(mk));
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| RatchetError::AeadFailure)?,
    );
    unpad_from_512(&padded)
}

/// Padding constante a múltiplos de 512 bytes: [u32 len LE][plaintext][random padding].
pub fn pad_to_512(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, RatchetError> {
    if plaintext.len() > 64 * 1024 {
        return Err(RatchetError::MessageTooLarge);
    }
    let raw_len = 4 + plaintext.len();
    let padded_len = ((raw_len + PADDING_BLOCK_SIZE - 1) / PADDING_BLOCK_SIZE) * PADDING_BLOCK_SIZE;
    let mut buf = Zeroizing::new(vec![0u8; padded_len]);
    let len_bytes = (plaintext.len() as u32).to_le_bytes();
    buf[..4].copy_from_slice(&len_bytes);
    buf[4..4 + plaintext.len()].copy_from_slice(plaintext);
    if padded_len > raw_len {
        OsRng.fill_bytes(&mut buf[raw_len..]);
    }
    Ok(buf)
}

pub fn unpad_from_512(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, RatchetError> {
    if padded.len() < 4 || padded.len() % PADDING_BLOCK_SIZE != 0 {
        return Err(RatchetError::InvalidPadding);
    }
    let msg_len = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4 + msg_len > padded.len() {
        return Err(RatchetError::InvalidPadding);
    }
    Ok(Zeroizing::new(padded[4..4 + msg_len].to_vec()))
}

fn combine_hybrid_secret(x25519_ss: &[u8; 32], mlkem_ss: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("p2p-secure-chat/hybrid-root/v1");
    hasher.update(x25519_ss);
    hasher.update(mlkem_ss);
    let mut out = [0u8; 32];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut hasher = blake3::Hasher::new_derive_key("p2p-secure-chat/kdf-rk/v1");
    hasher.update(rk);
    hasher.update(dh_out);
    let mut out = Zeroizing::new([0u8; 64]);
    hasher.finalize_xof().fill(&mut *out);
    let mut new_rk = [0u8; 32];
    let mut ck = [0u8; 32];
    new_rk.copy_from_slice(&out[..32]);
    ck.copy_from_slice(&out[32..]);
    (new_rk, ck)
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut hasher = blake3::Hasher::new_derive_key("p2p-secure-chat/kdf-ck/v1");
    hasher.update(ck);
    let mut out = Zeroizing::new([0u8; 64]);
    hasher.finalize_xof().fill(&mut *out);
    let mut next_ck = [0u8; 32];
    let mut mk = [0u8; 32];
    next_ck.copy_from_slice(&out[..32]);
    mk.copy_from_slice(&out[32..]);
    (next_ck, mk)
}

fn generate_x25519_pair() -> ([u8; 32], [u8; 32]) {
    let mut priv_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut priv_bytes);
    let secret = X25519StaticSecret::from(priv_bytes);
    let pub_key = X25519PublicKey::from(&secret).to_bytes();
    (priv_bytes, pub_key)
}

fn dh_compute(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> [u8; 32] {
    let secret = X25519StaticSecret::from(*priv_bytes);
    let peer = X25519PublicKey::from(*pub_bytes);
    *secret.diffie_hellman(&peer).as_bytes()
}

fn bincode_header_aad(header: &RatchetHeader) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(&header.dh_pub);
    aad.extend_from_slice(&header.pn.to_be_bytes());
    aad.extend_from_slice(&header.n.to_be_bytes());
    aad
}
