use crate::identity::MasterIdentity;
use crate::onion::{build_onion_packet, OnionRelayNode, RelayEnvelope};
use futures_util::{SinkExt, StreamExt};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;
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

#[derive(Clone, Debug, Deserialize)]
struct AuthChallenge {
    #[serde(rename = "type")]
    msg_type: String,
    nonce_hex: String,
}

#[derive(Clone, Debug, Serialize)]
struct AuthResponse {
    #[serde(rename = "type")]
    msg_type: String,
    ed25519_pub_hex: String,
    x25519_pub_hex: String,
    signature_hex: String,
}

#[derive(Clone, Debug, Deserialize)]
struct AuthOk {
    #[serde(rename = "type")]
    msg_type: String,
}

/// Realiza el handshake `auth_challenge` -> `auth_response` -> `auth_ok` exigido por `p2p-chat-relay`.
async fn authenticate_ws_stream<S>(
    ws_stream: &mut S,
    identity: &MasterIdentity,
) -> Result<(), NetworkError>
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
        + SinkExt<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let challenge_msg = timeout(Duration::from_secs(5), ws_stream.next())
        .await
        .map_err(|_| NetworkError::WebSocket("Timeout esperando auth_challenge".into()))?
        .ok_or_else(|| NetworkError::WebSocket("Conexión cerrada antes de auth_challenge".into()))?
        .map_err(|e| NetworkError::WebSocket(e.to_string()))?;

    let challenge_txt = match challenge_msg {
        Message::Text(t) => t.to_string(),
        _ => return Err(NetworkError::WebSocket("Se esperaba texto auth_challenge".into())),
    };

    let challenge: AuthChallenge = serde_json::from_str(&challenge_txt)
        .map_err(|e| NetworkError::WebSocket(format!("auth_challenge inválido: {e}")))?;
    if challenge.msg_type != "auth_challenge" {
        return Err(NetworkError::WebSocket("Handshake inesperado".into()));
    }

    let nonce_bytes = hex::decode(&challenge.nonce_hex)
        .map_err(|_| NetworkError::WebSocket("nonce_hex inválido".into()))?;
    let sig = identity.sign_bytes(&nonce_bytes);

    let resp = AuthResponse {
        msg_type: "auth_response".to_string(),
        ed25519_pub_hex: hex::encode(identity.ed25519_pub()),
        x25519_pub_hex: hex::encode(identity.x25519_pub()),
        signature_hex: hex::encode(sig),
    };
    let resp_json = serde_json::to_string(&resp).map_err(|e| NetworkError::WebSocket(e.to_string()))?;
    ws_stream
        .send(Message::Text(resp_json.into()))
        .await
        .map_err(|e| NetworkError::WebSocket(e.to_string()))?;

    let ok_msg = timeout(Duration::from_secs(5), ws_stream.next())
        .await
        .map_err(|_| NetworkError::WebSocket("Timeout esperando auth_ok".into()))?
        .ok_or_else(|| NetworkError::WebSocket("Autenticación rechazada por el relé".into()))?
        .map_err(|e| NetworkError::WebSocket(e.to_string()))?;

    let ok_txt = match ok_msg {
        Message::Text(t) => t.to_string(),
        _ => return Err(NetworkError::WebSocket("Se esperaba auth_ok".into())),
    };
    let ok: AuthOk = serde_json::from_str(&ok_txt)
        .map_err(|e| NetworkError::WebSocket(format!("auth_ok inválido: {e}")))?;
    if ok.msg_type != "auth_ok" {
        return Err(NetworkError::WebSocket("auth_ok no confirmado".into()));
    }
    Ok(())
}

/// Descubrimiento STUN (RFC 5389 Binding Request) sobre UDP en userspace para Hole Punching.
pub async fn discover_stun_reflexive_addr(
    socket: &UdpSocket,
    stun_server: &str,
) -> Result<SocketAddr, NetworkError> {
    let mut req = [0u8; 20];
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
    msg_id: &str,
    sealed_bytes: &[u8],
    nonce_12: &[u8; 12],
    eph_pub_hex: &str,
    ttl_secs: Option<i64>,
) -> Result<(String, u8), NetworkError> {
    if recipient_home_relays.is_empty() && available_relays.is_empty() {
        return Err(NetworkError::AllRelaysFailed("Sin relés configurados".into()));
    }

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
            msg_id,
            sealed_bytes,
            nonce_12,
            eph_pub_hex,
            ttl_secs,
        )
        .map_err(|e| NetworkError::WebSocket(e.to_string()))?;

        match send_ws_binary_packet(&built.entry_relay_url, identity, built.packet_bytes.to_vec()).await {
            Ok(()) => return Ok((built.entry_relay_url, built.hop_count)),
            Err(e) => {
                last_err = format!("{}: {}", built.entry_relay_url, e);
            }
        }
    }

    Err(NetworkError::AllRelaysFailed(last_err))
}

async fn send_ws_binary_packet(
    relay_url: &str,
    identity: &MasterIdentity,
    packet_bytes: Vec<u8>,
) -> Result<(), NetworkError> {
    let (mut ws_stream, _) = timeout(Duration::from_secs(6), connect_async(relay_url))
        .await
        .map_err(|_| NetworkError::WebSocket(format!("Timeout conectando a {}", relay_url)))?
        .map_err(|e| NetworkError::WebSocket(e.to_string()))?;

    authenticate_ws_stream(&mut ws_stream, identity).await?;

    ws_stream
        .send(Message::Binary(packet_bytes.into()))
        .await
        .map_err(|e| NetworkError::WebSocket(e.to_string()))?;

    let _ = ws_stream.close(None).await;
    Ok(())
}

pub async fn send_ws_envelopes(
    relay_url: &str,
    identity: &MasterIdentity,
    envelopes: &[RelayEnvelope],
) -> Result<(), NetworkError> {
    let (mut ws_stream, _) = timeout(Duration::from_secs(6), connect_async(relay_url))
        .await
        .map_err(|_| NetworkError::WebSocket(format!("Timeout conectando a {}", relay_url)))?
        .map_err(|e| NetworkError::WebSocket(e.to_string()))?;

    authenticate_ws_stream(&mut ws_stream, identity).await?;

    for env in envelopes {
        let json = serde_json::to_string(env).map_err(|e| NetworkError::WebSocket(e.to_string()))?;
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
    let Ok(Ok((mut ws, _))) = timeout(Duration::from_secs(4), connect_async(relay_url)).await else {
        return false;
    };
    let _ = ws.close(None).await;
    true
}

/// Conecta, completa `auth_challenge` -> `auth_response` -> `auth_ok` y escucha mensajes entrantes.
pub async fn listen_relay_loop(
    relay_url: String,
    entropy: Vec<u8>,
    on_text_frame: impl Fn(String) + Send + Sync + 'static,
) {
    let Ok(identity) = MasterIdentity::from_entropy(&entropy) else {
        return;
    };

    loop {
        if let Ok(Ok((mut ws_stream, _))) = timeout(Duration::from_secs(6), connect_async(&relay_url)).await {
            if authenticate_ws_stream(&mut ws_stream, &identity).await.is_ok() {
                let (mut write, mut read) = ws_stream.split();
                let mut keepalive = tokio::time::interval(Duration::from_secs(25));
                keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

                loop {
                    tokio::select! {
                        _ = keepalive.tick() => {
                            if write.send(Message::Ping(Vec::new().into())).await.is_err() {
                                break;
                            }
                        }
                        incoming = read.next() => {
                            match incoming {
                                Some(Ok(Message::Text(txt))) => {
                                    on_text_frame(txt.to_string());
                                }
                                Some(Ok(Message::Ping(p))) => {
                                    let _ = write.send(Message::Pong(p)).await;
                                }
                                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}
