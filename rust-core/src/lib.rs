pub mod identity;
pub mod network;
pub mod onion;
pub mod ratchet;
pub mod volatile_store;

use crate::identity::{verify_ed25519_signature, MasterIdentity};
use crate::network::{
    discover_stun_reflexive_addr, listen_relay_loop, probe_relay_online, send_onion_with_failover,
    send_p2p_noise_ik, send_ws_envelopes,
};
use crate::onion::{OnionRelayNode, RelayEnvelope};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use crate::ratchet::{
    seal_sender_packet, unseal_sender_packet, FullDoubleRatchet, SealedInnerPayload,
    SealedSenderPacket,
};
use crate::volatile_store::VolatileVault;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::runtime::Runtime;
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!();

#[derive(Debug, Error, uniffi::Error)]
pub enum CoreError {
    #[error("Identidad no inicializada")]
    IdentityNotLoaded,
    #[error("Error criptográfico o de identidad: {msg}")]
    Crypto { msg: String },
    #[error("Error de QR: {msg}")]
    Qr { msg: String },
    #[error("Error de red: {msg}")]
    Network { msg: String },
    #[error("Contacto no verificado: {peer_id}")]
    UnknownContact { peer_id: String },
}

#[derive(uniffi::Record)]
pub struct GeneratedAccount {
    pub mnemonic_spanish_12: String,
    pub entropy_bytes: Vec<u8>,
    pub peer_id: String,
    pub sqlcipher_key_hex: String,
}

#[derive(uniffi::Record)]
pub struct UnlockedIdentityInfo {
    pub peer_id: String,
    pub ed25519_pub_hex: String,
    pub x25519_pub_hex: String,
    pub mlkem768_pub_hex: String,
    pub sqlcipher_key_hex: String,
}

#[derive(uniffi::Record)]
pub struct QrContactResult {
    pub peer_id: String,
    pub ed25519_pub_hex: String,
    pub x25519_pub_hex: String,
    pub mlkem768_pub_hex: String,
    pub home_relays: Vec<String>,
    pub safety_code_6: String,
}

#[derive(uniffi::Record)]
pub struct VolatileMessageView {
    pub id: String,
    pub peer_id: String,
    pub sender_peer_id: String,
    pub content: String,
    pub is_outgoing: bool,
    pub remaining_secs: u64,
    pub hard_remaining_secs: u64,
    pub is_paused: bool,
}

#[derive(uniffi::Enum)]
pub enum TransportMode {
    P2pNoiseIk,
    Onion { hops: u8, entry_relay: String },
}

#[derive(uniffi::Record)]
pub struct SendOutcome {
    pub message_id: String,
    pub transport: TransportMode,
    pub updated_ratchet_json: String,
}

#[derive(uniffi::Record)]
pub struct RelayConfigEntry {
    pub url: String,
    pub x25519_pub_hex: String,
}

#[derive(uniffi::Record)]
pub struct PeerRatchetUpdate {
    pub peer_id: String,
    pub ratchet_json: String,
}

struct PeerKeys {
    ed25519_pub: [u8; 32],
    x25519_pub: [u8; 32],
    home_relays: Vec<String>,
    direct_addr: Option<SocketAddr>,
}

struct CoreState {
    identity: Option<MasterIdentity>,
    ratchets: HashMap<String, FullDoubleRatchet>,
    dirty_ratchets: HashSet<String>,
    contacts: HashMap<String, PeerKeys>,
    vault: VolatileVault,
    available_relays: Vec<OnionRelayNode>,
    always_hide_ip: bool,
}

impl CoreState {
    fn new() -> Self {
        Self {
            identity: None,
            ratchets: HashMap::new(),
            dirty_ratchets: HashSet::new(),
            contacts: HashMap::new(),
            vault: VolatileVault::new(),
            available_relays: Vec::new(),
            always_hide_ip: false,
        }
    }

    fn zeroize_all(&mut self) {
        let _ = self.vault.burn_all();
        for (_, mut r) in self.ratchets.drain() {
            r.zeroize();
        }
        self.dirty_ratchets.clear();
        self.contacts.clear();
        self.identity = None;
    }
}

#[derive(uniffi::Object)]
pub struct SecureChatCore {
    state: Arc<Mutex<CoreState>>,
    runtime: Runtime,
    listener_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    outbound_ws: Mutex<Option<(String, tokio::sync::mpsc::Sender<tokio_tungstenite::tungstenite::Message>)>>,
}

#[uniffi::export]
impl SecureChatCore {
    #[uniffi::constructor]
    pub fn new() -> Result<Self, CoreError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let runtime = Runtime::new().map_err(|e| CoreError::Network { msg: e.to_string() })?;
        Ok(Self {
            state: Arc::new(Mutex::new(CoreState::new())),
            runtime,
            listener_handle: Mutex::new(None),
            outbound_ws: Mutex::new(None),
        })
    }

    /// Crea una nueva cuenta desde 16 bytes OsRng y devuelve las 12 palabras BIP-39 en español (mostrar 1 sola vez).
    pub fn create_new_account(&self) -> Result<GeneratedAccount, CoreError> {
        let (identity, phrase) = MasterIdentity::generate_new()
            .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
        let info = GeneratedAccount {
            mnemonic_spanish_12: phrase.to_string(),
            entropy_bytes: identity.entropy_bytes().to_vec(),
            peer_id: identity.peer_id().to_string(),
            sqlcipher_key_hex: identity.sqlcipher_key_hex().to_string(),
        };
        let mut st = self.state.lock().unwrap();
        st.identity = Some(identity);
        Ok(info)
    }

    /// Recupera la cuenta desde la frase de 12 palabras en español y devuelve la entropía para sellar en StrongBox.
    pub fn recover_from_mnemonic(&self, phrase: String) -> Result<GeneratedAccount, CoreError> {
        let identity = MasterIdentity::from_mnemonic_phrase(&phrase)
            .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
        let info = GeneratedAccount {
            mnemonic_spanish_12: String::new(), // No re-exponer en recuperación
            entropy_bytes: identity.entropy_bytes().to_vec(),
            peer_id: identity.peer_id().to_string(),
            sqlcipher_key_hex: identity.sqlcipher_key_hex().to_string(),
        };
        let mut st = self.state.lock().unwrap();
        st.identity = Some(identity);
        Ok(info)
    }

    /// Desbloquea la identidad en RAM usando los 16 bytes dessellados desde StrongBox.
    pub fn unlock_with_entropy(&self, entropy: Vec<u8>) -> Result<UnlockedIdentityInfo, CoreError> {
        let identity = MasterIdentity::from_entropy(&entropy)
            .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
        let info = UnlockedIdentityInfo {
            peer_id: identity.peer_id().to_string(),
            ed25519_pub_hex: hex::encode(identity.ed25519_pub()),
            x25519_pub_hex: hex::encode(identity.x25519_pub()),
            mlkem768_pub_hex: hex::encode(identity.mlkem_ek()),
            sqlcipher_key_hex: identity.sqlcipher_key_hex().to_string(),
        };
        let mut st = self.state.lock().unwrap();
        st.identity = Some(identity);
        Ok(info)
    }

    pub fn set_always_hide_ip(&self, enabled: bool) {
        let mut st = self.state.lock().unwrap();
        st.always_hide_ip = enabled;
    }

    pub fn set_available_relays(&self, relays: Vec<RelayConfigEntry>) {
        let mut st = self.state.lock().unwrap();
        st.available_relays = relays
            .into_iter()
            .filter_map(|r| {
                let bytes = hex::decode(&r.x25519_pub_hex).ok()?;
                if bytes.len() != 32 {
                    return None;
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Some(OnionRelayNode {
                    url: r.url,
                    x25519_pub: arr,
                })
            })
            .collect();
    }

    pub fn generate_ephemeral_qr(&self, home_relays: Vec<String>) -> Result<String, CoreError> {
        let st = self.state.lock().unwrap();
        let id = st.identity.as_ref().ok_or(CoreError::IdentityNotLoaded)?;
        id.generate_ephemeral_qr(home_relays)
            .map_err(|e| CoreError::Qr { msg: e.to_string() })
    }

    pub fn verify_and_register_qr(&self, qr_json: String) -> Result<QrContactResult, CoreError> {
        let mut st = self.state.lock().unwrap();
        let id = st.identity.as_ref().ok_or(CoreError::IdentityNotLoaded)?;
        let bundle = id
            .verify_ephemeral_qr(&qr_json)
            .map_err(|e| CoreError::Qr { msg: e.to_string() })?;

        let our_mlkem_hash = *blake3::hash(id.mlkem_ek()).as_bytes();
        let peer_mlkem_hash = bundle.mlkem768_hash;
        let shared_salt = compute_symmetric_salt(&our_mlkem_hash, &peer_mlkem_hash);

        let ratchet = FullDoubleRatchet::init_symmetric(
            id.x25519_secret(),
            &bundle.x25519_pub,
            &shared_salt,
        )
        .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;

        st.ratchets.insert(bundle.peer_id.clone(), ratchet);
        st.contacts.insert(
            bundle.peer_id.clone(),
            PeerKeys {
                ed25519_pub: bundle.ed25519_pub,
                x25519_pub: bundle.x25519_pub,
                home_relays: bundle.home_relays.clone(),
                direct_addr: None,
            },
        );

        let mlkem_hex = bundle
            .mlkem768_pub
            .map(hex::encode)
            .unwrap_or_else(|| hex::encode(bundle.mlkem768_hash));

        Ok(QrContactResult {
            peer_id: bundle.peer_id,
            ed25519_pub_hex: hex::encode(bundle.ed25519_pub),
            x25519_pub_hex: hex::encode(bundle.x25519_pub),
            mlkem768_pub_hex: mlkem_hex,
            home_relays: bundle.home_relays,
            safety_code_6: bundle.safety_code_6,
        })
    }

    /// Carga un contacto y su estado de ratchet desde SQLCipher hacia RAM al abrir la bóveda real.
    pub fn load_contact_into_ram(
        &self,
        peer_id: String,
        ed25519_pub_hex: String,
        x25519_pub_hex: String,
        mlkem768_pub_hex: String,
        home_relays: Vec<String>,
        ratchet_json: Option<String>,
    ) -> Result<(), CoreError> {
        let ed = decode_hex_arr::<32>(&ed25519_pub_hex)?;
        let xp = decode_hex_arr::<32>(&x25519_pub_hex)?;

        let mut st = self.state.lock().unwrap();
        let id = st.identity.as_ref().ok_or(CoreError::IdentityNotLoaded)?;
        let ratchet = if let Some(rj) = ratchet_json {
            FullDoubleRatchet::from_json(&rj).map_err(|e| CoreError::Crypto { msg: e.to_string() })?
        } else {
            let our_mlkem_hash = *blake3::hash(id.mlkem_ek()).as_bytes();
            let peer_hash = if mlkem768_pub_hex.len() == 64 {
                decode_hex_arr::<32>(&mlkem768_pub_hex)?
            } else {
                let ml = decode_hex_arr::<1184>(&mlkem768_pub_hex)?;
                *blake3::hash(&ml).as_bytes()
            };
            let shared_salt = compute_symmetric_salt(&our_mlkem_hash, &peer_hash);
            FullDoubleRatchet::init_symmetric(id.x25519_secret(), &xp, &shared_salt)
                .map_err(|e| CoreError::Crypto { msg: e.to_string() })?
        };
        st.ratchets.insert(peer_id.clone(), ratchet);
        st.contacts.insert(
            peer_id,
            PeerKeys {
                ed25519_pub: ed,
                x25519_pub: xp,
                home_relays,
                direct_addr: None,
            },
        );
        Ok(())
    }

    /// Cifra con FullDoubleRatchet + Padding 512B + Sealed Sender y envía (P2P Noise_IK o Cebolla 1024B).
    pub fn send_secure_message(
        &self,
        recipient_peer_id: String,
        plaintext: String,
        ttl_secs: Option<u64>,
    ) -> Result<SendOutcome, CoreError> {
        let msg_id = format!(
            "msg_{}",
            hex::encode(blake3::hash(format!("{}{}", recipient_peer_id, plaintext).as_bytes()).as_bytes())[..16]
                .to_string()
        );

        let (
            our_x_priv,
            peer_x_pub,
            peer_direct,
            always_hide,
            sealed_bytes,
            sealed_nonce,
            sealed_eph_hex,
            updated_ratchet_json,
            available_relays,
            recipient_relays,
            id_clone_data,
        ) = {
            let mut st = self.state.lock().unwrap();
            let our_peer_id = st
                .identity
                .as_ref()
                .ok_or(CoreError::IdentityNotLoaded)?
                .peer_id()
                .to_string();
            let our_ed_pub = *st.identity.as_ref().unwrap().ed25519_pub();
            let our_x_priv = *st.identity.as_ref().unwrap().x25519_secret();
            let our_entropy = st.identity.as_ref().unwrap().entropy_bytes();

            let peer = st
                .contacts
                .get(&recipient_peer_id)
                .ok_or_else(|| CoreError::UnknownContact {
                    peer_id: recipient_peer_id.clone(),
                })?;
            let peer_x_pub = peer.x25519_pub;
            let peer_direct = peer.direct_addr;
            let peer_home_urls = peer.home_relays.clone();

            let ratchet = st
                .ratchets
                .get_mut(&recipient_peer_id)
                .ok_or_else(|| CoreError::UnknownContact {
                    peer_id: recipient_peer_id.clone(),
                })?;

            let envelope = ratchet
                .encrypt(plaintext.as_bytes())
                .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
            let updated_ratchet_json = ratchet
                .to_json_zeroizing()
                .map_err(|e| CoreError::Crypto { msg: e.to_string() })?
                .to_string();

            let inner = SealedInnerPayload {
                sender_peer_id: our_peer_id.clone(),
                sender_ed25519_pub: our_ed_pub,
                ratchet_envelope: envelope,
            };
            let sealed = seal_sender_packet(&peer_x_pub, &inner)
                .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
            let sealed_nonce = sealed.nonce;
            let sealed_eph_hex = hex::encode(sealed.ephemeral_pub);
            let sealed_bytes =
                bincode::serialize(&sealed).map_err(|e| CoreError::Crypto { msg: e.to_string() })?;

            st.vault.insert_message(
                msg_id.clone(),
                recipient_peer_id.clone(),
                our_peer_id,
                plaintext,
                true,
                ttl_secs,
                None,
            );

            let available_relays = st.available_relays.clone();
            let recipient_relays: Vec<OnionRelayNode> = peer_home_urls
                .into_iter()
                .map(|url| {
                    let node_pub = available_relays
                        .iter()
                        .find(|n| n.url == url)
                        .map(|n| n.x25519_pub)
                        .unwrap_or(peer_x_pub);
                    OnionRelayNode {
                        url,
                        x25519_pub: node_pub,
                    }
                })
                .collect();

            (
                our_x_priv,
                peer_x_pub,
                peer_direct,
                st.always_hide_ip,
                sealed_bytes,
                sealed_nonce,
                sealed_eph_hex,
                updated_ratchet_json,
                available_relays,
                recipient_relays,
                our_entropy,
            )
        };

        let msg_id_for_net = msg_id.clone();
        let active_ws = self.outbound_ws.lock().unwrap().clone();
        let transport = self.runtime.block_on(async move {
            // Nivel 1: P2P Directo Noise_IK si no está activo "Ocultar IP siempre"
            if !always_hide {
                if let Some(addr) = peer_direct {
                    if send_p2p_noise_ik(&our_x_priv, &peer_x_pub, addr, &sealed_bytes)
                        .await
                        .is_ok()
                    {
                        return Ok(TransportMode::P2pNoiseIk);
                    }
                }
            }

            // Nivel 2: Enrutamiento Cebolla 1024B con degradación dinámica 1..3 saltos + failover + fallback CipherMessage
            let id = MasterIdentity::from_entropy(&id_clone_data)
                .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
            let (entry_relay, hops) = send_onion_with_failover(
                &id,
                &available_relays,
                &recipient_relays,
                &recipient_peer_id,
                &msg_id_for_net,
                &sealed_bytes,
                &sealed_nonce,
                &sealed_eph_hex,
                ttl_secs.map(|t| t as i64),
                active_ws.as_ref(),
            )
            .await
            .map_err(|e| CoreError::Network { msg: e.to_string() })?;

            Ok(TransportMode::Onion { hops, entry_relay })
        })?;

        Ok(SendOutcome {
            message_id: msg_id,
            transport,
            updated_ratchet_json,
        })
    }

    /// Descifra un paquete Sealed Sender recibido y lo inserta únicamente en VolatileVault (RAM).
    pub fn receive_sealed_packet(
        &self,
        sealed_json: String,
        ttl_secs: Option<u64>,
    ) -> Result<VolatileMessageView, CoreError> {
        let mut st = self.state.lock().unwrap();
        process_sealed_packet_in_state(&mut st, &sealed_json, ttl_secs)
    }

    /// Inicia la escucha en segundo plano contra el relé WebSocket autenticado con Ed25519.
    pub fn start_relay_listener(&self, relay_url: String) {
        self.stop_relay_listener();
        let entropy = {
            let st = self.state.lock().unwrap();
            let Some(id) = st.identity.as_ref() else {
                return;
            };
            id.entropy_bytes().to_vec()
        };
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        *self.outbound_ws.lock().unwrap() = Some((relay_url.clone(), tx));
        let state_arc = Arc::clone(&self.state);
        let handle = self.runtime.spawn(async move {
            listen_relay_loop(relay_url, entropy, rx, move |frame| {
                if let Ok(RelayEnvelope::CipherMessage {
                    ciphertext_b64,
                    ttl_secs,
                    ..
                }) = serde_json::from_str::<RelayEnvelope>(&frame)
                {
                    if let Ok(bytes) = B64.decode(ciphertext_b64.trim()) {
                        let mut st = state_arc.lock().unwrap();
                        let _ = process_sealed_bytes_in_state(
                            &mut st,
                            &bytes,
                            ttl_secs.map(|t| t as u64),
                        );
                    }
                }
            })
            .await;
        });
        *self.listener_handle.lock().unwrap() = Some(handle);
    }

    pub fn stop_relay_listener(&self) {
        *self.outbound_ws.lock().unwrap() = None;
        if let Some(h) = self.listener_handle.lock().unwrap().take() {
            h.abort();
        }
    }

    /// Exporta los ratchets actualizados al recibir mensajes para persistirlos en SQLCipher.
    pub fn drain_dirty_ratchets(&self) -> Vec<PeerRatchetUpdate> {
        let mut st = self.state.lock().unwrap();
        let dirty_ids: Vec<String> = st.dirty_ratchets.drain().collect();
        let mut out = Vec::with_capacity(dirty_ids.len());
        for pid in dirty_ids {
            if let Some(r) = st.ratchets.get(&pid) {
                if let Ok(json) = r.to_json_zeroizing() {
                    out.push(PeerRatchetUpdate {
                        peer_id: pid,
                        ratchet_json: json.to_string(),
                    });
                }
            }
        }
        out
    }

    pub fn mark_message_visible(&self, msg_id: String) {
        let mut st = self.state.lock().unwrap();
        st.vault.mark_visible(&msg_id);
    }

    pub fn pause_message_timer(&self, msg_id: String) {
        let mut st = self.state.lock().unwrap();
        st.vault.pause_timer(&msg_id);
    }

    pub fn resume_message_timer(&self, msg_id: String) {
        let mut st = self.state.lock().unwrap();
        st.vault.resume_timer(&msg_id);
    }

    pub fn get_volatile_messages(&self, peer_id: String) -> Vec<VolatileMessageView> {
        let mut st = self.state.lock().unwrap();
        let burned = st.vault.tick_and_purge();
        let msgs = st.vault.list_for_peer(&peer_id);
        drop(st);
        if !burned.is_empty() {
            self.dispatch_burn_acks(burned);
        }
        msgs.into_iter()
            .map(|m| VolatileMessageView {
                id: m.id,
                peer_id: m.peer_id,
                sender_peer_id: m.sender_peer_id,
                content: m.content,
                is_outgoing: m.is_outgoing,
                remaining_secs: m.remaining_secs,
                hard_remaining_secs: m.hard_remaining_secs,
                is_paused: m.is_paused,
            })
            .collect()
    }

    /// Ejecuta burn_all() en RAM (zeroize) y envía BurnAck cifrado para mensajes recibidos.
    pub fn burn_all(&self) {
        let burned = {
            let mut st = self.state.lock().unwrap();
            st.vault.burn_all()
        };
        if !burned.is_empty() {
            self.dispatch_burn_acks(burned);
        }
    }

    /// Limpieza total de RAM (identidad, ratchets y mensajes) al bloquear o activar Kill Switch.
    pub fn panic_zeroize_ram(&self) {
        self.stop_relay_listener();
        let mut st = self.state.lock().unwrap();
        st.zeroize_all();
    }

    /// Verifica un WipeSignal remoto firmado con Ed25519 de un contacto autorizado.
    pub fn verify_remote_wipe_signal(
        &self,
        issuer_peer_id: String,
        target_peer_id: String,
        timestamp_sec: u64,
        signature_hex: String,
    ) -> bool {
        let st = self.state.lock().unwrap();
        let Some(id) = st.identity.as_ref() else {
            return false;
        };
        if id.peer_id() != target_peer_id {
            return false;
        }
        let Some(contact) = st.contacts.get(&issuer_peer_id) else {
            return false;
        };
        let Ok(sig_vec) = hex::decode(&signature_hex) else {
            return false;
        };
        if sig_vec.len() != 64 {
            return false;
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_vec);
        let msg = format!("WIPE_V1|{}|{}|{}", issuer_peer_id, target_peer_id, timestamp_sec);
        verify_ed25519_signature(&contact.ed25519_pub, msg.as_bytes(), &sig_arr)
    }

    /// Prueba conectividad WebSocket con un nodo relé `wss://`.
    pub fn check_relay_online(&self, relay_url: String) -> bool {
        self.runtime.block_on(probe_relay_online(&relay_url))
    }

    /// Descubre dirección reflexiva STUN para UDP Hole Punching.
    pub fn discover_stun_endpoint(&self, stun_server: String) -> Result<String, CoreError> {
        self.runtime.block_on(async {
            let sock = UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| CoreError::Network { msg: e.to_string() })?;
            let addr = discover_stun_reflexive_addr(&sock, &stun_server)
                .await
                .map_err(|e| CoreError::Network { msg: e.to_string() })?;
            Ok(addr.to_string())
        })
    }
}

impl SecureChatCore {
    fn dispatch_burn_acks(&self, burned: Vec<(String, String)>) {
        let (relays, entropy, envs): (Vec<String>, Vec<u8>, Vec<RelayEnvelope>) = {
            let st = self.state.lock().unwrap();
            let Some(id) = st.identity.as_ref() else {
                return;
            };
            let relay_urls: Vec<String> = st.available_relays.iter().map(|r| r.url.clone()).collect();
            let envs = burned
                .into_iter()
                .map(|(peer_id, msg_id)| RelayEnvelope::BurnAck {
                    target_peer_id: peer_id,
                    from_peer_id: None,
                    msg_id,
                })
                .collect();
            (relay_urls, id.entropy_bytes().to_vec(), envs)
        };

        if let Some(first_relay) = relays.first().cloned() {
            self.runtime.spawn(async move {
                if let Ok(id) = MasterIdentity::from_entropy(&entropy) {
                    let _ = send_ws_envelopes(&first_relay, &id, &envs).await;
                }
            });
        }
    }
}

fn process_sealed_packet_in_state(
    st: &mut CoreState,
    sealed_data: &str,
    ttl_secs: Option<u64>,
) -> Result<VolatileMessageView, CoreError> {
    if let Ok(bytes) = hex::decode(sealed_data.trim()) {
        return process_sealed_bytes_in_state(st, &bytes, ttl_secs);
    }
    let packet: SealedSenderPacket = serde_json::from_str(sealed_data)
        .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
    let bytes = bincode::serialize(&packet).map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
    process_sealed_bytes_in_state(st, &bytes, ttl_secs)
}

fn process_sealed_bytes_in_state(
    st: &mut CoreState,
    sealed_bytes: &[u8],
    ttl_secs: Option<u64>,
) -> Result<VolatileMessageView, CoreError> {
    let packet: SealedSenderPacket = bincode::deserialize(sealed_bytes)
        .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;

    let (our_x_priv, our_mlkem_dk) = {
        let id = st.identity.as_ref().ok_or(CoreError::IdentityNotLoaded)?;
        (*id.x25519_secret(), id.mlkem_private_key())
    };

    let inner = unseal_sender_packet(&our_x_priv, &packet)
        .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
    let sender_id = inner.sender_peer_id.clone();

    let peer = st
        .contacts
        .get(&sender_id)
        .ok_or_else(|| CoreError::UnknownContact {
            peer_id: sender_id.clone(),
        })?;
    let peer_x_pub = peer.x25519_pub;

    if let Some(mlkem_ct) = inner.ratchet_envelope.header.mlkem_ct.as_deref() {
        let new_ratchet = FullDoubleRatchet::init_responder(
            &our_x_priv,
            &our_mlkem_dk,
            &peer_x_pub,
            mlkem_ct,
        )
        .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
        st.ratchets.insert(sender_id.clone(), new_ratchet);
    }

    let ratchet = st
        .ratchets
        .get_mut(&sender_id)
        .ok_or_else(|| CoreError::UnknownContact {
            peer_id: sender_id.clone(),
        })?;

    let plaintext = ratchet
        .decrypt(&inner.ratchet_envelope)
        .map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
    st.dirty_ratchets.insert(sender_id.clone());
    let text = Zeroizing::new(
        String::from_utf8(plaintext.to_vec())
            .map_err(|e| CoreError::Crypto { msg: e.to_string() })?,
    );

    let msg_id = format!(
        "in_{}_{}",
        sender_id.chars().take(8).collect::<String>(),
        inner.ratchet_envelope.header.n
    );
    st.vault.insert_message(
        msg_id.clone(),
        sender_id.clone(),
        sender_id.clone(),
        text.to_string(),
        false,
        ttl_secs,
        None,
    );

    let list = st.vault.list_for_peer(&sender_id);
    list.into_iter()
        .find(|m| m.id == msg_id)
        .map(|m| VolatileMessageView {
            id: m.id,
            peer_id: m.peer_id,
            sender_peer_id: m.sender_peer_id,
            content: m.content,
            is_outgoing: m.is_outgoing,
            remaining_secs: m.remaining_secs,
            hard_remaining_secs: m.hard_remaining_secs,
            is_paused: m.is_paused,
        })
        .ok_or(CoreError::Crypto {
            msg: "Error al leer mensaje volátil".into(),
        })
}

fn compute_symmetric_salt(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut hasher = blake3::Hasher::new_derive_key("p2p-secure-chat/sym-salt/v1");
    hasher.update(first);
    hasher.update(second);
    let mut out = [0u8; 32];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn decode_hex_arr<const N: usize>(s: &str) -> Result<[u8; N], CoreError> {
    let bytes = hex::decode(s).map_err(|e| CoreError::Crypto { msg: e.to_string() })?;
    if bytes.len() != N {
        return Err(CoreError::Crypto {
            msg: format!("Longitud hex inválida: esperada {}, obtenida {}", N, bytes.len()),
        });
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}
