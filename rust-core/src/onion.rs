use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const ONION_PACKET_SIZE: usize = 1024;
const HEADER_LEN: usize = 32 + 12 + 2; // 46 bytes (ephem_pub || nonce || u16 ct_len BE)
const MAX_CIPHERTEXT_LEN: usize = ONION_PACKET_SIZE - HEADER_LEN; // 978 bytes

#[derive(Debug, Error)]
pub enum OnionError {
    #[error("No hay nodos relé disponibles para construir la ruta cebolla")]
    NoRelaysAvailable,
    #[error("El payload excede la capacidad del paquete cebolla de 1024 bytes")]
    PayloadTooLarge,
    #[error("Error de cifrado en capa cebolla")]
    CryptoFailure,
    #[error("Error de formato en nodo relé")]
    InvalidNode,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnionRelayNode {
    pub url: String,
    pub x25519_pub: [u8; 32],
}

/// Sobres compatibles con `p2p-chat-relay/src/protocol.rs`
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayEnvelope {
    OnionHop {
        packet_b64: String,
    },
    CipherMessage {
        target_peer_id: String,
        #[serde(default)]
        sender_peer_id: Option<String>,
        msg_id: String,
        ciphertext_b64: String,
        nonce_b64: String,
        #[serde(default)]
        ephemeral_pub_hex: Option<String>,
        #[serde(default)]
        ttl_secs: Option<i64>,
    },
    BurnAck {
        target_peer_id: String,
        #[serde(default)]
        from_peer_id: Option<String>,
        msg_id: String,
    },
}

/// Directivas compatibles con `p2p-chat-relay/src/protocol.rs`
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "directive", rename_all = "snake_case")]
enum OnionDirective {
    DeliverToPeer {
        target_peer_id: String,
        message: Box<RelayEnvelope>,
    },
    ForwardToRelay {
        next_ws_url: String,
        next_packet_b64: String,
    },
}

#[derive(Clone, Debug)]
pub struct BuiltOnionPacket {
    pub entry_relay_url: String,
    pub hop_count: u8,
    pub packet_bytes: [u8; ONION_PACKET_SIZE],
}

/// Construye un paquete `OnionPacket` de exactamente 1024 bytes compatible con `p2p-chat-relay`.
pub fn build_onion_packet(
    available_relays: &[OnionRelayNode],
    recipient_home_relays: &[OnionRelayNode],
    recipient_peer_id: &str,
    msg_id: &str,
    sealed_bytes: &[u8],
    nonce_12: &[u8; 12],
    eph_pub_hex: &str,
    ttl_secs: Option<i64>,
) -> Result<BuiltOnionPacket, OnionError> {
    if recipient_home_relays.is_empty() && available_relays.is_empty() {
        return Err(OnionError::NoRelaysAvailable);
    }

    let exit_node = recipient_home_relays
        .first()
        .or_else(|| available_relays.first())
        .ok_or(OnionError::NoRelaysAvailable)?
        .clone();

    let intermediates: Vec<OnionRelayNode> = available_relays
        .iter()
        .filter(|n| n.url != exit_node.url)
        .take(2)
        .cloned()
        .collect();

    let mut route: Vec<OnionRelayNode> = intermediates;
    route.push(exit_node);

    let hop_count = route.len() as u8;
    let entry_relay_url = route[0].url.clone();

    // Capa más interna (DeliverToPeer)
    let inner_envelope = RelayEnvelope::CipherMessage {
        target_peer_id: recipient_peer_id.to_string(),
        sender_peer_id: None, // Sealed Sender: el relé no conoce al remitente
        msg_id: msg_id.to_string(),
        ciphertext_b64: B64.encode(sealed_bytes),
        nonce_b64: B64.encode(nonce_12),
        ephemeral_pub_hex: Some(eph_pub_hex.to_string()),
        ttl_secs,
    };

    let deliver_directive = OnionDirective::DeliverToPeer {
        target_peer_id: recipient_peer_id.to_string(),
        message: Box::new(inner_envelope),
    };
    let deliver_json =
        serde_json::to_vec(&deliver_directive).map_err(|_| OnionError::InvalidNode)?;

    let mut current_prefix = encrypt_onion_prefix(&route[route.len() - 1].x25519_pub, &deliver_json)?;

    // Capas intermedias (ForwardToRelay) en orden inverso
    for idx in (0..route.len() - 1).rev() {
        let forward_directive = OnionDirective::ForwardToRelay {
            next_ws_url: route[idx + 1].url.clone(),
            next_packet_b64: B64.encode(&current_prefix),
        };
        let forward_json =
            serde_json::to_vec(&forward_directive).map_err(|_| OnionError::InvalidNode)?;
        current_prefix = encrypt_onion_prefix(&route[idx].x25519_pub, &forward_json)?;
    }

    if current_prefix.len() > ONION_PACKET_SIZE {
        return Err(OnionError::PayloadTooLarge);
    }

    let mut packet_bytes = [0u8; ONION_PACKET_SIZE];
    OsRng.fill_bytes(&mut packet_bytes);
    packet_bytes[..current_prefix.len()].copy_from_slice(&current_prefix);

    Ok(BuiltOnionPacket {
        entry_relay_url,
        hop_count,
        packet_bytes,
    })
}

/// Cifra un salto Onion según el formato exacto de `p2p-chat-relay/src/onion_hop.rs`:
/// `[32B ephem_pub][12B nonce][2B ct_len BE][ct]` sin AAD y con contexto `"p2p-chat-relay:onion-layer:v1"`.
fn encrypt_onion_prefix(node_x25519_pub: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, OnionError> {
    if plaintext.len() + 16 > MAX_CIPHERTEXT_LEN {
        return Err(OnionError::PayloadTooLarge);
    }

    let mut eph_priv_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut eph_priv_bytes);
    let eph_secret = X25519StaticSecret::from(eph_priv_bytes);
    let eph_pub = X25519PublicKey::from(&eph_secret).to_bytes();
    let node_pub = X25519PublicKey::from(*node_x25519_pub);

    let mut shared = *eph_secret.diffie_hellman(&node_pub).as_bytes();
    eph_priv_bytes.zeroize();

    let key = Zeroizing::new(blake3::derive_key(
        "p2p-chat-relay:onion-layer:v1",
        &shared,
    ));
    shared.zeroize();

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key));
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| OnionError::CryptoFailure)?;

    if ct.len() > MAX_CIPHERTEXT_LEN {
        return Err(OnionError::PayloadTooLarge);
    }

    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}
