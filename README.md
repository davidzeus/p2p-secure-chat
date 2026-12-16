# p2p-secure-chat-android

Aplicación de mensajería ultra segura para Android con arquitectura híbrida **Kotlin (Jetpack Compose) + Núcleo Nativo en Rust (`UniFFI`)**.

## Características principales

- **Identidad Cero-Login y Hardware (`StrongBox`):** 16 bytes de entropía (`OsRng`) -> frase semilla BIP-39 de 12 palabras en español (mostrada una sola vez) -> derivación determinística con `BLAKE3` (`Ed25519`, `X25519`, `ML-KEM-768` FIPS 203, `peer_id` y clave `SQLCipher`).
- **Full Double Ratchet Híbrido Poscuántico:** `X25519 + ML-KEM-768`, clave `ChaCha20-Poly1305` única por mensaje con `zeroize`, padding constante a bloques de 512 bytes y **Sealed Sender**.
- **Transporte Adaptativo:**
  - **Nivel 1:** P2P Directo UDP con STUN + Hole Punching y cifrado `Noise_IK_25519_ChaChaPoly_BLAKE2s` en *userspace*.
  - **Nivel 2:** Enrutamiento Cebolla de 1024 bytes con degradación dinámica (3, 2 o 1 salto directo al `home_relay`) y failover automático.
- **Defensas Anti-Coacción y Anti-Captura:** Bóveda invertida (interfaz señuelo vacía por defecto + gesto oculto), `VolatileVault` 100% en RAM con reloj monotónico y *Hold-to-Read*, `FLAG_SECURE` + callbacks de captura/grabación (Android 14/15+), lectura por ranura táctil (`AntiCameraSlitMessage`), marca de agua forense, antimiradas local con CameraX + ML Kit, *Dead Man's Switch*, `WipeSignal` firmado y gatillo físico silencioso (5 pulsaciones de volumen).

---

## Cómo compilar el núcleo Rust (`rust-core`) y generar bindings Kotlin

### Requisitos previos
1. Instalar Rust (`rustup`) y añadir el target de Android:
   ```bash
   rustup target add aarch64-linux-android
   ```
2. Instalar `cargo-ndk`:
   ```bash
   cargo install cargo-ndk
   ```
3. Configurar `ANDROID_NDK_HOME` apuntando al NDK instalado en tu SDK de Android.

### Compilación
Ejecuta el script incluido en `rust-core/`:
```bash
cd rust-core
chmod +x build-android.sh
./build-android.sh
```
Esto compilará `libp2p_secure_chat_core.so` en `android-app/app/src/main/jniLibs/arm64-v8a/` y generará los bindings Kotlin de UniFFI en `android-app/app/src/main/java/uniffi/p2p_secure_chat_core/`.

---

## Cómo configurar tu nodo relé inicial en casa (`wss://`)

1. **Despliega tu servidor relé Docker con TLS** detrás de un proxy inverso (Caddy / Nginx) con certificado válido y expón el endpoint WebSocket seguro `wss://relay.tudominio.ejemplo/ws`.
2. **Obtén el pin SHA-256 SPKI del certificado TLS** (opcional pero recomendado para Certificate Pinning):
   ```bash
   openssl s_client -connect relay.tudominio.ejemplo:443 -servername relay.tudominio.ejemplo | \
     openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | \
     openssl dgst -sha256 -binary | openssl enc -base64
   ```
   Edita `android-app/app/src/main/res/xml/network_security_config.xml` con tu dominio y el hash SHA-256 obtenido.
3. **Configura el Relé Hogar en la app:**
   - Abre la app (pantalla señuelo *"Notas Privadas"*).
   - Mantén presionado el ícono de candado superior durante **3 segundos** (o escribe `#abrirboveda` en el buscador) para crear tu identidad y sellarla en StrongBox.
   - Ve a **Ajustes (ícono de engranaje)** -> **Relés Hogar y Nodos Cebolla**.
   - Introduce tu URL `wss://relay.tudominio.ejemplo/ws` y la clave pública `X25519` (64 caracteres hex) de tu nodo, o importa directamente el JSON de `/node-info`.
   - Marca **"Establecer como Relé Hogar por defecto"** y pulsa **Probar wss://** para confirmar que aparece `Nodo ONLINE`.
   - Con un solo nodo encendido en casa, el constructor cebolla operará automáticamente en modo degradado de **1 salto directo** hasta que agregues más nodos comunitarios.
