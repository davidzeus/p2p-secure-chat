# p2p-secure-chat-android

Cliente Android de mensajería ultra segura con arquitectura híbrida **Kotlin (Jetpack Compose) + Núcleo Nativo en Rust (`UniFFI`)**, diseñado para entornos de alto riesgo, cero confianza en infraestructura y resistencia frente a análisis forense, coerción física y vigilancia pasiva.

> **Repositorio del servidor relé (Docker / Rust / WebSocket TLS):**  
> [https://github.com/davidzeus/p2p-chat-relay](https://github.com/davidzeus/p2p-chat-relay)

---

## 1. Modelo de Amenazas y Principios de Diseño

- **Cero Login y Cero Identificadores de Hardware:** No utiliza número de teléfono, correo electrónico, contraseñas, dirección MAC, IMEI ni `ANDROID_ID`. Sin SDKs de telemetría ni servicios de terceros (sin Firebase/Crashlytics).
- **Cero Historial Persistente:** Ningún mensaje en claro toca el almacenamiento flash, `SharedPreferences` ni `SQLCipher`. Los mensajes descifrados existen únicamente en RAM (`VolatileVault`).
- **Higiene de Memoria en Rust:** Toda estructura con material criptográfico o texto en claro implementa `Zeroize` y `ZeroizeOnDrop` (`zeroize`).
- **Resistencia Poscuántica e Híbrida:** Establecimiento de sesión mediante `X25519 + ML-KEM-768` (FIPS 203 vía `libcrux-ml-kem`).
- **Ocultación de Metadatos:** `Sealed Sender` sobre sobres con padding constante a múltiplos de **512 bytes**, y transporte cebolla de **1024 bytes** fijos.

---

## 2. Arquitectura Criptográfica (`rust-core`)

### Identidad y Derivación Determinística ([`identity.rs`](rust-core/src/identity.rs))
1. En el primer arranque, `MasterIdentity::generate_new()` genera **16 bytes de entropía** con `OsRng` y deriva una frase semilla **BIP-39 de 12 palabras en español**, mostrada **una única vez** en pantalla protegida con `FLAG_SECURE`.
2. Desde esos 16 bytes, `BLAKE3` (`blake3::derive_key` / XOF) deriva determinísticamente:
   - Clave de firma **`Ed25519`** (`ed25519-dalek`).
   - Clave de intercambio **`X25519`** (`x25519-dalek`).
   - Par poscuántico **`ML-KEM-768`** (`libcrux-ml-kem`).
   - **`peer_id` público:** `blake3(ed25519_pub || x25519_pub)` en hexadecimal.
   - **Clave `SQLCipher` de 32 bytes:** usada exclusivamente para contactos verificados, `home_relays` y estado del ratchet.

### Intercambio Presencial por QR Efímero ([`identity.rs`](rust-core/src/identity.rs))
- Sin búsqueda global en servidores. El QR rota cada **60 segundos** y va firmado con `Ed25519`.
- Payload: `ed25519_pub_hex`, `x25519_pub_hex`, `mlkem768_pub_hex`, `home_relays` (lista ordenada `wss://`), `timestamp_sec`, `nonce_hex` y `signature_hex`.
- El verificador rechaza QRs con antigüedad `> 60s`, firma `Ed25519` inválida o clave `ML-KEM-768` inválida según FIPS 203, y calcula un código simétrico de 6 dígitos (`BLAKE3(min(pub_A, pub_B) || max(pub_A, pub_B))`) para verificación verbal en persona.

### Full Double Ratchet Híbrido y Sealed Sender ([`ratchet.rs`](rust-core/src/ratchet.rs))
- **Inicialización híbrida:** Combina el secreto compartido `X25519` y `ML-KEM-768` en la `Root Key` inicial.
- **Clave única por mensaje:** Cada mensaje cifra con una clave `ChaCha20-Poly1305` derivada de la cadena (`kdf_ck`) que se destruye con `zeroize()` inmediatamente después de cifrar/descifrar.
- **Post-Compromise Security:** Cada respuesta ejecuta rotación asimétrica `X25519` renovando `root_key`, `ck_s` y `ck_r`.
- **Caché de mensajes fuera de orden:** `skipped_keys` en RAM acotada a `MAX_SKIP = 64` con expulsión FIFO zeroizada.
- **Padding 512B y Sealed Sender:** Todo plaintext se rellena a múltiplos de 512 bytes (`pad_to_512`) antes del AEAD y se encapsula en `SealedSenderPacket` con clave efímera `X25519` para ocultar `sender_peer_id` y `sender_ed25519_pub` frente a los relés.

### Transporte Adaptativo: P2P `Noise_IK` + Cebolla 1024B ([`onion.rs`](rust-core/src/onion.rs), [`network.rs`](rust-core/src/network.rs))
- **Nivel 1 (P2P Directo):** Descubrimiento STUN (RFC 5389) + *UDP Hole Punching* coordinado por WebSocket, cifrando datagramas UDP en *userspace* (sin `VpnService`) con **`Noise_IK_25519_ChaChaPoly_BLAKE2s`** (`snow`).
- **Nivel 2 (Enrutamiento Cebolla 1024B con degradación dinámica):** Si el P2P directo falla tras **2.5s** (`P2P_HANDSHAKE_TIMEOUT_MS = 2500`) o está activo el modo *"Ocultar IP siempre"*, construye un paquete `OnionHop` de **1024 bytes** cifrado por capas (`X25519` efímero + `ChaCha20-Poly1305`):
  - `>= 3` nodos activos → **3 saltos**.
  - `2` nodos activos → **2 saltos**.
  - `1` nodo encendido (ej. servidor propio en casa) → **1 salto directo** al `home_relay` del destinatario.
- **Failover automático:** Si el primer `home_relay` del destinatario no responde, reintenta secuencialmente con el siguiente de su lista `home_relays`.

---

## 3. Defensas Anti-Coacción, Anti-Captura y Volatilidad (`android-app`)

| Mecanismo | Implementación | Propósito |
| :--- | :--- | :--- |
| **Sellado Hardware** | [`StrongBoxVault.kt`](android-app/app/src/main/java/com/securechat/p2p/security/StrongBoxVault.kt) | Sella los 16 bytes de entropía con AES-256-GCM en **StrongBox** (fallback TEE) exigiendo `BiometricPrompt` (`BIOMETRIC_STRONG \| DEVICE_CREDENTIAL`). |
| **Bóveda Invertida** | [`DecoyVaultScreen.kt`](android-app/app/src/main/java/com/securechat/p2p/ui/DecoyVaultScreen.kt) | Al abrir la app muestra siempre una interfaz señuelo vacía (*"Notas Privadas"*). La bóveda real solo se desbloquea con gesto oculto (mantener pulsado el candado 3s o palabra clave en buscador). |
| **Almacén 100% RAM** | [`volatile_store.rs`](rust-core/src/volatile_store.rs) | Temporizador monotónico (`std::time::Instant`) que arranca solo cuando el mensaje es visible. *Hold-to-Read* pausa la cuenta regresiva sujeto a `hard_ttl` (60s). Emite `BurnAck` cifrado al expirar o cerrar. |
| **Anti-Captura / Grabación** | [`MainActivity.kt`](android-app/app/src/main/java/com/securechat/p2p/MainActivity.kt) | `FLAG_SECURE` global, `ScreenCaptureCallback` (Android 14+) y `addScreenRecordingCallback` (Android 15+). Cualquier intento dispara `burn_all()` y bloqueo inmediato a señuelo. |
| **Ranura Táctil + Canary** | [`AntiCameraSlitMessage.kt`](android-app/app/src/main/java/com/securechat/p2p/ui/AntiCameraSlitMessage.kt) | Oculta el texto bajo máscara opaca y solo destapa una franja de ~56dp (1–2 líneas) bajo el dedo del usuario + micro-patrón forense derivado del `safetyCode6`. |
| **Antimiradas Local** | [`AntiLookObserver.kt`](android-app/app/src/main/java/com/securechat/p2p/security/AntiLookObserver.kt) | CameraX (cámara frontal) + ML Kit Face Detection en RAM: si detecta `0` rostros o `> 1` rostro, oculta los mensajes al instante. |
| **Dead Man's Switch** | [`DeadManWorker.kt`](android-app/app/src/main/java/com/securechat/p2p/security/DeadManWorker.kt) | `WorkManager` destruye la clave de StrongBox y la BD si la bóveda real no se abre en el plazo configurado (por defecto 24h). |
| **Gatillo Físico Silencioso** | [`HardwarePanicTrigger.kt`](android-app/app/src/main/java/com/securechat/p2p/security/HardwarePanicTrigger.kt) | 5 pulsaciones rápidas de volumen en `<= 2.5s` ejecutan `panic_zeroize_ram()`, `StrongBoxVault.destroyVault()` y cierre silencioso sin alertas visuales. |
| **WipeSignal Remoto** | [`lib.rs`](rust-core/src/lib.rs) | Verifica comandos `WipeSignal` firmados con `Ed25519` por un contacto autorizado para borrado remoto silencioso. |
| **Portapapeles Efímero** | [`SecureClipboard.kt`](android-app/app/src/main/java/com/securechat/p2p/security/SecureClipboard.kt) | Marca `EXTRA_IS_SENSITIVE` (Android 13+) y limpia el portapapeles automáticamente tras 20 segundos. |
| **BD SQLCipher Restringida** | [`EncryptedDatabase.kt`](android-app/app/src/main/java/com/securechat/p2p/data/EncryptedDatabase.kt) | Almacena únicamente contactos verificados, `home_relays`, nodos y estado del ratchet; nunca mensajes. |

---

## 4. Despliegue del Servidor Relé (`p2p-chat-relay`) y Certificate Pinning

El servidor relé compatible con este cliente se encuentra en:  
**[https://github.com/davidzeus/p2p-chat-relay](https://github.com/davidzeus/p2p-chat-relay)**

### Pasos de configuración
1. **Despliega tu nodo relé** siguiendo las instrucciones de [`davidzeus/p2p-chat-relay`](https://github.com/davidzeus/p2p-chat-relay) detrás de un proxy inverso TLS (Caddy o Nginx) exponiendo `wss://tu-nodo.ejemplo/ws`.
2. **Obtén el pin SHA-256 SPKI del certificado TLS** para habilitar *Certificate Pinning* en [`network_security_config.xml`](android-app/app/src/main/res/xml/network_security_config.xml):
   ```bash
   openssl s_client -connect tu-nodo.ejemplo:443 -servername tu-nodo.ejemplo | \
     openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | \
     openssl dgst -sha256 -binary | openssl enc -base64
   ```
   Actualiza el dominio y el `<pin digest="SHA-256">` en `android-app/app/src/main/res/xml/network_security_config.xml` (la app prohíbe `cleartextTrafficPermitted="false"` globalmente).
3. **Vincula el nodo en la aplicación:**
   - Desbloquea la bóveda real desde la pantalla señuelo (mantén presionado el candado 3s o escribe `#abrirboveda`).
   - Abre **Ajustes (engranaje)** → **Relés Hogar y Nodos Cebolla** ([`RelaySettingsScreen.kt`](android-app/app/src/main/java/com/securechat/p2p/ui/RelaySettingsScreen.kt)).
   - Ingresa la URL `wss://...` y la clave pública `X25519` (64 hex) del nodo, o importa el JSON de `/node-info`.
   - Márcalo como **Relé Hogar por defecto** y verifica conectividad con **Probar wss://**.

---

## 5. Compilación (`rust-core` + `android-app`)

### Requisitos previos
- Rust (`rustup`) con target `aarch64-linux-android`:
  ```bash
  rustup target add aarch64-linux-android
  cargo install cargo-ndk
  ```
- Android NDK configurado en `ANDROID_NDK_HOME`.
- Android SDK (API 35) y JDK 17.

### 1. Compilar librería nativa y bindings UniFFI
```bash
cd rust-core
chmod +x build-android.sh
./build-android.sh
```
Esto genera:
- `android-app/app/src/main/jniLibs/arm64-v8a/libp2p_secure_chat_core.so`
- `android-app/app/src/main/java/uniffi/p2p_secure_chat_core/`

### 2. Compilar APK Android
```bash
cd ../android-app
./gradlew assembleRelease
```
*(Para desarrollo/depuración puedes usar `./gradlew assembleDebug` o abrir `android-app/` en Android Studio).*
