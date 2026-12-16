use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const ONION_PACKET_SIZE: usize = 1024;
const LAYER_HEADER_SIZE: usize = 32 + 12 + 16; // eph_pub (32) + nonce (12) + AEAD tag (16)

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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HopAction {
    Forward { next_url: String },
    Deliver { recipient_peer_id: String },
}

#[derive(Clone, Debug)]
pub struct BuiltOnionPacket {
    pub entry_relay_url: String,
    pub hop_count: u8,
    pub packet_bytes: Vec<u8>, // Siempre exactamente 1024 bytes
}

/// Construye un paquete OnionHop de exactamente 1024 bytes con degradación dinámica:
/// - >= 3 nodos activos -> 3 saltos
/// - 2 nodos activos -> 2 saltos
/// - 1 nodo activo (ej. nodo inicial en casa) -> 1 salto directo al home_relay vivo del destinatario
pub fn build_onion_packet(
    available_relays: &[OnionRelayNode],
    recipient_home_relays: &[OnionRelayNode],
    recipient_peer_id: &str,
    sealed_payload: &[u8],
) -> Result<BuiltOnionPacket, OnionError> {
    if recipient_home_relays.is_empty() && available_relays.is_empty() {
        return Err(OnionError::NoRelaysAvailable);
    }

    // Nodo de salida: primer home_relay vivo del destinatario (o un nodo disponible si no hay lista)
    let exit_node = recipient_home_relays
        .first()
        .or_else(|| available_relays.first())
        .ok_or(OnionError::NoRelaysAvailable)?
        .clone();

    // Seleccionar nodos intermedios distintos del nodo de salida
    let intermediates: Vec<OnionRelayNode> = available_relays
        .iter()
        .filter(|n| n.url != exit_node.url)
        .take(2)
        .cloned()
        .collect();

    // Ruta ordenada desde entrada -> ... -> salida
    let mut route: Vec<OnionRelayNode> = intermediates;
    route.push(exit_node);

    let hop_count = route.len() as u8;
    let entry_relay_url = route[0].url.clone();

    // Empaquetar payload interno: [u16 len LE][sealed_payload][random padding]
    // Reservamos espacio suficiente para hasta 3 capas AEAD + metadatos de salto
    let max_inner = ONION_PACKET_SIZE - (route.len() * (LAYER_HEADER_SIZE + 48));
    if sealed_payload.len() + 2 > max_inner {
        return Err(OnionError::PayloadTooLarge);
    }

    // Construimos de adentro hacia afuera
    let mut current_blob = encode_final_hop(recipient_peer_id, sealed_payload, ONION_PACKET_SIZE - LAYER_HEADER_SIZE)?;

    // Cifrar capa de salida y luego capas anteriores en orden inverso
    for idx in (0..route.len()).rev() {
        let node = &route[idx];
        let action = if idx == route.len() - 1 {
            HopAction::Deliver {
                recipient_peer_id: recipient_peer_id.to_string(),
            }
        } else {
            HopAction::Forward {
                next_url: route[idx + 1].url.clone(),
            }
        };

        let layer_plain = encode_layer_plaintext(&action, &current_blob, ONION_PACKET_SIZE - LAYER_HEADER_SIZE)?;
        current_blob = encrypt_onion_layer(&node.x25519_pub, &layer_plain)?;
    }

    // Asegurar tamaño exacto de 1024 bytes
    if current_blob.len() < ONION_PACKET_SIZE {
        let diff = ONION_PACKET_SIZE - current_blob.len();
        let mut pad = vec![0u8; diff];
        OsRng.fill_bytes(&mut pad);
        current_blob.extend_from_slice(&pad);
    } else if current_blob.len() > ONION_PACKET_SIZE {
        current_blob.truncate(ONION_PACKET_SIZE);
    }

    Ok(BuiltOnionPacket {
        entry_relay_url,
        hop_count,
        packet_bytes: current_blob,
    })
}

fn encode_final_hop(
    recipient_peer_id: &str,
    payload: &[u8],
    target_size: usize,
) -> Result<Vec<u8>, OnionError> {
    let peer_bytes = recipient_peer_id.as_bytes();
    let needed = 2 + peer_bytes.len() + 2 + payload.len();
    if needed > target_size {
        return Err(OnionError::PayloadTooLarge);
    }
    let mut out = vec![0u8; target_size];
    OsRng.fill_bytes(&mut out);
    let mut cursor = 0;
    out[cursor..cursor + 2].copy_from_slice(&(peer_bytes.len() as u16).to_le_bytes());
    cursor += 2;
    out[cursor..cursor + peer_bytes.len()].copy_from_slice(peer_bytes);
    cursor += peer_bytes.len();
    out[cursor..cursor + 2].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    cursor += 2;
    out[cursor..cursor + payload.len()].copy_from_slice(payload);
    Ok(out)
}

fn encode_layer_plaintext(
    action: &HopAction,
    inner_blob: &[u8],
    target_size: usize,
) -> Result<Vec<u8>, OnionError> {
    let action_bytes = bincode::serialize(action).map_err(|_| OnionError::InvalidNode)?;
    let header_len = 2 + action_bytes.len();
    if header_len >= target_size {
        return Err(OnionError::PayloadTooLarge);
    }
    let available_for_inner = target_size - header_len;
    let copy_len = inner_blob.len().min(available_for_inner);

    let mut out = vec![0u8; target_size];
    OsRng.fill_bytes(&mut out);
    out[0..2].copy_from_slice(&(action_bytes.len() as u16).to_le_bytes());
    out[2..2 + action_bytes.len()].copy_from_slice(&action_bytes);
    out[header_len..header_len + copy_len].copy_from_slice(&inner_blob[..copy_len]);
    Ok(out)
}

fn encrypt_onion_layer(node_x25519_pub: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, OnionError> {
    let mut eph_priv_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut eph_priv_bytes);
    let eph_secret = X25519StaticSecret::from(eph_priv_bytes);
    let eph_pub = X25519PublicKey::from(&eph_secret).to_bytes();
    let node_pub = X25519PublicKey::from(*node_x25519_pub);

    let mut shared = *eph_secret.diffie_hellman(&node_pub).as_bytes();
    eph_priv_bytes.zeroize();

    let key = Zeroizing::new(blake3::derive_key("p2p-secure-chat/onion-layer/v1", &shared));
    shared.zeroize();

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &eph_pub,
            },
        )
        .map_err(|_| OnionError::CryptoFailure)?;

    let mut packet = Vec::with_capacity(32 + 12 + ct.len());
    packet.extend_from_slice(&eph_pub);
    packet.extend_from_slice(&nonce);
    packet.extend_from_slice(&ct);
    Ok(packet)
}
