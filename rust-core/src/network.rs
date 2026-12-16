use crate::identity::MasterIdentity;
use crate::onion::{build_onion_packet, OnionRelayNode};
use futures_util::{SinkExt, StreamExt};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use zeroize::Zeroizing;

pub const P2P_HANDSHAKE_TIMEOUT_MS: u64 = 2500;
const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("Todos los relés fallaron: {0}")]
    AllRelaysFailed(String),
    #[error("Error de STUN: {0}")]
    StunFailed(String),
    #[error("Error de Noise_IK: {0}")]
    NoiseFailure(String),
    #[error("Timeout de P2P directo (2.5s), degradando a Onion")]
    P2pTimeout,
    #[error("Error de WebSocket: {0}")]
    WebSocket(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayAuthEnvelope {
    pub peer_id: String,
    pub ed25519_pub_hex: String,
    pub timestamp_sec: u64,
    pub nonce_hex: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum WireControlMessage {
    Auth(RelayAuthEnvelope),
    OnionPacket {
        packet_b64_hex: String,
    },
    DirectSealed {
        recipient_peer_id: String,
        sealed_json: String,
    },
    BurnAck {
        recipient_peer_id: String,
        msg_id: String,
        signature_hex: String,
    },
    WipeSignal {
        target_peer_id: String,
        issuer_peer_id: String,
        timestamp_sec: u64,
        signature_hex: String,
    },
    HolePunchOffer {
        target_peer_id: String,
        public_addr: String,
    },
}

/// Construye token de autenticación Ed25519 para conectarse a un servidor relé WebSocket.
pub fn build_relay_auth(identity: &MasterIdentity) -> RelayAuthEnvelope {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let nonce_hex = hex::encode(nonce);

    let msg = format!("RELAY_AUTH_V1|{}|{}|{}", identity.peer_id(), ts, nonce_hex);
    let sig = identity.sign_bytes(msg.as_bytes());

    RelayAuthEnvelope {
        peer_id: identity.peer_id().to_string(),
        ed25519_pub_hex: hex::encode(identity.ed25519_pub()),
        timestamp_sec: ts,
        nonce_hex,
        signature_hex: hex::encode(sig),
    }
}

/// Descubrimiento STUN (RFC 5389 Binding Request) sobre UDP en userspace para Hole Punching.
pub async fn discover_stun_reflexive_addr(
    socket: &UdpSocket,
    stun_server: &str,
) -> Result<SocketAddr, NetworkError> {
    let mut req = [0u8; 20];
    // Binding Request: 0x0001, length 0x0000, Magic Cookie 0x2112A442
    req[0] = 0x00;
    req[1] = 0x01;
    req[2] = 0x00;
    req[3] = 0x00;
    req[4] = 0x21;
    req[5] = 0x12;
    req[6] = 0xA4;
    req[7] = 0x42;
    OsRng.fill_bytes(&mut req[8..20]);

    socket
        .send_to(&req, stun_server)
        .await
        .map_err(|e| NetworkError::StunFailed(e.to_string()))?;

    let mut buf = [0u8; 512];
    let (len, _) = timeout(Duration::from_millis(1500), socket.recv_from(&mut buf))
        .await
        .map_err(|_| NetworkError::StunFailed("Timeout STUN".into()))?
        .map_err(|e| NetworkError::StunFailed(e.to_string()))?;

    parse_stun_xor_mapped_addr(&buf[..len])
        .ok_or_else(|| NetworkError::StunFailed("Respuesta STUN sin XOR-MAPPED-ADDRESS".into()))
}

fn parse_stun_xor_mapped_addr(packet: &[u8]) -> Option<SocketAddr> {
    if packet.len() < 20 {
        return None;
    }
    let mut idx = 20;
    while idx + 4 <= packet.len() {
        let attr_type = u16::from_be_bytes([packet[idx], packet[idx + 1]]);
        let attr_len = u16::from_be_bytes([packet[idx + 2], packet[idx + 3]]) as usize;
        idx += 4;
        if idx + attr_len > packet.len() {
            break;
        }
        // XOR-MAPPED-ADDRESS = 0x0020
        if attr_type == 0x0020 && attr_len >= 8 && packet[idx + 1] == 0x01 {
            let port = u16::from_be_bytes([packet[idx + 2], packet[idx + 3]]) ^ 0x2112;
            let ip_bytes = [
                packet[idx + 4] ^ 0x21,
                packet[idx + 5] ^ 0x12,
                packet[idx + 6] ^ 0xA4,
                packet[idx + 7] ^ 0x42,
            ];
            let ip = std::net::Ipv4Addr::from(ip_bytes);
            return Some(SocketAddr::new(ip.into(), port));
        }
        let padded_len = (attr_len + 3) & !3;
        idx += padded_len;
    }
    None
}

/// Nivel 1: Intenta envío P2P directo por UDP cifrado con Noise_IK_25519_ChaChaPoly_BLAKE2s (timeout 2.5s).
pub async fn send_p2p_noise_ik(
    our_x25519_priv: &[u8; 32],
    peer_x25519_pub: &[u8; 32],
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<(), NetworkError> {
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| NetworkError::NoiseFailure(e.to_string()))?;

    let builder = snow::Builder::new(NOISE_PATTERN.parse().unwrap());
    let mut initiator = builder
        .local_private_key(our_x25519_priv)
        .remote_public_key(peer_x25519_pub)
        .build_initiator()
        .map_err(|e| NetworkError::NoiseFailure(e.to_string()))?;

    let mut noise_buf = Zeroizing::new(vec![0u8; 4096]);
    let len = initiator
        .write_message(payload, &mut noise_buf)
        .map_err(|e| NetworkError::NoiseFailure(e.to_string()))?;

    timeout(
        Duration::from_millis(P2P_HANDSHAKE_TIMEOUT_MS),
        socket.send_to(&noise_buf[..len], peer_addr),
    )
    .await
    .map_err(|_| NetworkError::P2pTimeout)?
    .map_err(|e| NetworkError::NoiseFailure(e.to_string()))?;

    // Esperar confirmación ACK de handshake Noise_IK del peer (máximo 2.5s)
    let mut ack_buf = [0u8; 256];
    let (ack_len, _) = timeout(
        Duration::from_millis(P2P_HANDSHAKE_TIMEOUT_MS),
        socket.recv_from(&mut ack_buf),
    )
    .await
    .map_err(|_| NetworkError::P2pTimeout)?
    .map_err(|_| NetworkError::P2pTimeout)?;

    let mut out = Zeroizing::new(vec![0u8; 256]);
    initiator
        .read_message(&ack_buf[..ack_len], &mut out)
        .map_err(|e| NetworkError::NoiseFailure(e.to_string()))?;

    Ok(())
}

/// Nivel 2: Envío vía Enrutamiento Cebolla 1024B con failover automático en `home_relays`.
pub async fn send_onion_with_failover(
    identity: &MasterIdentity,
    available_relays: &[OnionRelayNode],
    recipient_home_relays: &[OnionRelayNode],
    recipient_peer_id: &str,
    sealed_payload: &[u8],
) -> Result<(String, u8), NetworkError> {
    if recipient_home_relays.is_empty() && available_relays.is_empty() {
        return Err(NetworkError::AllRelaysFailed("Sin relés configurados".into()));
    }

    // Intentar con cada home_relay del destinatario en orden hasta que uno responda
    let candidates: Vec<&OnionRelayNode> = if recipient_home_relays.is_empty() {
        available_relays.iter().collect()
    } else {
        recipient_home_relays.iter().collect()
    };

    let mut last_err = String::new();
    for target_exit in candidates {
        let single_exit = vec![target_exit.clone()];
        let built = build_onion_packet(
            available_relays,
            &single_exit,
            recipient_peer_id,
            sealed_payload,
        )
        .map_err(|e| NetworkError::WebSocket(e.to_string()))?;

        let wire_msg = WireControlMessage::OnionPacket {
            packet_b64_hex: hex::encode(&built.packet_bytes),
        };
        let auth_msg = WireControlMessage::Auth(build_relay_auth(identity));

        match send_ws_messages(&built.entry_relay_url, &[auth_msg, wire_msg]).await {
            Ok(()) => return Ok((built.entry_relay_url, built.hop_count)),
            Err(e) => {
                last_err = format!("{}: {}", built.entry_relay_url, e);
            }
        }
    }

    Err(NetworkError::AllRelaysFailed(last_err))
}

pub async fn send_ws_messages(
    relay_url: &str,
    messages: &[WireControlMessage],
) -> Result<(), NetworkError> {
    let (mut ws_stream, _) = timeout(Duration::from_secs(4), connect_async(relay_url))
        .await
        .map_err(|_| NetworkError::WebSocket(format!("Timeout conectando a {}", relay_url)))?
        .map_err(|e| NetworkError::WebSocket(e.to_string()))?;

    for msg in messages {
        let json = serde_json::to_string(msg).map_err(|e| NetworkError::WebSocket(e.to_string()))?;
        ws_stream
            .send(Message::Text(json.into()))
            .await
            .map_err(|e| NetworkError::WebSocket(e.to_string()))?;
    }

    let _ = ws_stream.close(None).await;
    Ok(())
}

/// Verifica si un relé WebSocket está en línea (healthcheck rápido).
pub async fn probe_relay_online(relay_url: &str) -> bool {
    let Ok(Ok((mut ws, _))) = timeout(Duration::from_secs(3), connect_async(relay_url)).await else {
        return false;
    };
    let _ = ws.close(None).await;
    true
}

/// Conecta y escucha mensajes entrantes desde un relé WebSocket autenticado con Ed25519.
pub async fn listen_relay_loop(
    relay_url: String,
    auth: RelayAuthEnvelope,
    on_text_frame: impl Fn(String) + Send + Sync + 'static,
) {
    loop {
        if let Ok(Ok((ws_stream, _))) = timeout(Duration::from_secs(6), connect_async(&relay_url)).await {
            let (mut write, mut read) = ws_stream.split();
            if let Ok(auth_json) = serde_json::to_string(&WireControlMessage::Auth(auth.clone())) {
                let _ = write.send(Message::Text(auth_json.into())).await;
            }
            while let Some(Ok(msg)) = read.next().await {
                if let Message::Text(txt) = msg {
                    on_text_frame(txt.to_string());
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}
