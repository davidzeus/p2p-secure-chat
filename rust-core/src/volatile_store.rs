use std::collections::HashMap;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DEFAULT_TTL_SECS: u64 = 15;
pub const DEFAULT_HARD_TTL_SECS: u64 = 60;

#[derive(Clone, Debug)]
pub struct VolatileMessageSnapshot {
    pub id: String,
    pub peer_id: String,
    pub sender_peer_id: String,
    pub content: String,
    pub is_outgoing: bool,
    pub remaining_secs: u64,
    pub hard_remaining_secs: u64,
    pub is_paused: bool,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct VolatileEntry {
    id: String,
    peer_id: String,
    sender_peer_id: String,
    content: String,
    is_outgoing: bool,
    #[zeroize(skip)]
    ttl: Duration,
    #[zeroize(skip)]
    hard_ttl: Duration,
    #[zeroize(skip)]
    first_visible_at: Option<Instant>,
    #[zeroize(skip)]
    last_resumed_at: Option<Instant>,
    #[zeroize(skip)]
    consumed_active: Duration,
    #[zeroize(skip)]
    is_paused: bool,
}

impl VolatileEntry {
    fn remaining(&self, now: Instant) -> Duration {
        let Some(first) = self.first_visible_at else {
            return self.ttl;
        };
        let hard_elapsed = now.saturating_duration_since(first);
        if hard_elapsed >= self.hard_ttl {
            return Duration::ZERO;
        }
        let hard_left = self.hard_ttl - hard_elapsed;

        let active_elapsed = if self.is_paused {
            self.consumed_active
        } else if let Some(resumed) = self.last_resumed_at {
            self.consumed_active + now.saturating_duration_since(resumed)
        } else {
            self.consumed_active
        };

        let soft_left = self.ttl.saturating_sub(active_elapsed);
        soft_left.min(hard_left)
    }

    fn hard_remaining(&self, now: Instant) -> Duration {
        let Some(first) = self.first_visible_at else {
            return self.hard_ttl;
        };
        self.hard_ttl.saturating_sub(now.saturating_duration_since(first))
    }

    fn is_expired(&self, now: Instant) -> bool {
        self.first_visible_at.is_some() && self.remaining(now) == Duration::ZERO
    }
}

/// Almacén de mensajes 100% volátil en RAM. Ningún mensaje descifrado toca el disco ni SQLCipher.
/// Usa reloj monotónico (`std::time::Instant`), pausa táctil acotada (Hold-to-Read) y techo `hard_ttl`.
pub struct VolatileVault {
    entries: HashMap<String, VolatileEntry>,
}

impl VolatileVault {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn insert_message(
        &mut self,
        id: String,
        peer_id: String,
        sender_peer_id: String,
        content: String,
        is_outgoing: bool,
        ttl_secs: Option<u64>,
        hard_ttl_secs: Option<u64>,
    ) {
        let ttl = Duration::from_secs(ttl_secs.unwrap_or(DEFAULT_TTL_SECS));
        let hard_ttl = Duration::from_secs(hard_ttl_secs.unwrap_or(DEFAULT_HARD_TTL_SECS).max(ttl.as_secs()));
        self.entries.insert(
            id.clone(),
            VolatileEntry {
                id,
                peer_id,
                sender_peer_id,
                content,
                is_outgoing,
                ttl,
                hard_ttl,
                first_visible_at: None,
                last_resumed_at: None,
                consumed_active: Duration::ZERO,
                is_paused: false,
            },
        );
    }

    /// Arranca el temporizador monotónico únicamente cuando el usuario abre el chat y el mensaje es visible.
    pub fn mark_visible(&mut self, msg_id: &str) {
        let now = Instant::now();
        if let Some(entry) = self.entries.get_mut(msg_id) {
            if entry.first_visible_at.is_none() {
                entry.first_visible_at = Some(now);
                entry.last_resumed_at = Some(now);
                entry.is_paused = false;
            }
        }
    }

    /// Pausa táctil acotada (Hold-to-Read): detiene la cuenta regresiva normal,
    /// pero `hard_ttl` sigue corriendo desde `first_visible_at`.
    pub fn pause_timer(&mut self, msg_id: &str) {
        let now = Instant::now();
        if let Some(entry) = self.entries.get_mut(msg_id) {
            if entry.first_visible_at.is_some() && !entry.is_paused {
                if let Some(resumed) = entry.last_resumed_at.take() {
                    entry.consumed_active += now.saturating_duration_since(resumed);
                }
                entry.is_paused = true;
            }
        }
    }

    /// Reanuda la cuenta regresiva al soltar el dedo.
    pub fn resume_timer(&mut self, msg_id: &str) {
        let now = Instant::now();
        if let Some(entry) = self.entries.get_mut(msg_id) {
            if entry.first_visible_at.is_some() && entry.is_paused {
                entry.last_resumed_at = Some(now);
                entry.is_paused = false;
            }
        }
    }

    /// Purga mensajes expirados (zeroizando su contenido) y retorna `(peer_id, msg_id)` para enviar `BurnAck`.
    pub fn tick_and_purge(&mut self) -> Vec<(String, String)> {
        let now = Instant::now();
        let expired_ids: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| e.is_expired(now))
            .map(|(id, _)| id.clone())
            .collect();

        let mut burned = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(mut entry) = self.entries.remove(&id) {
                if !entry.is_outgoing {
                    burned.push((entry.peer_id.clone(), entry.id.clone()));
                }
                entry.zeroize();
            }
        }
        burned
    }

    pub fn list_for_peer(&mut self, peer_id: &str) -> Vec<VolatileMessageSnapshot> {
        let _ = self.tick_and_purge();
        let now = Instant::now();
        self.entries
            .values()
            .filter(|e| e.peer_id == peer_id)
            .map(|e| VolatileMessageSnapshot {
                id: e.id.clone(),
                peer_id: e.peer_id.clone(),
                sender_peer_id: e.sender_peer_id.clone(),
                content: e.content.clone(),
                is_outgoing: e.is_outgoing,
                remaining_secs: e.remaining(now).as_secs(),
                hard_remaining_secs: e.hard_remaining(now).as_secs(),
                is_paused: e.is_paused,
            })
            .collect()
    }

    /// Destruye toda la RAM volátil inmediatamente con zeroize.
    pub fn burn_all(&mut self) -> Vec<(String, String)> {
        let mut acks = Vec::new();
        for (_, mut entry) in self.entries.drain() {
            if !entry.is_outgoing {
                acks.push((entry.peer_id.clone(), entry.id.clone()));
            }
            entry.zeroize();
        }
        acks
    }
}

impl Drop for VolatileVault {
    fn drop(&mut self) {
        let _ = self.burn_all();
    }
}
