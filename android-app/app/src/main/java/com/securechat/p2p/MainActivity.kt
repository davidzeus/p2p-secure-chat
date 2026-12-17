package com.securechat.p2p

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Bundle
import android.view.KeyEvent
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import com.securechat.p2p.data.EncryptedDatabase
import com.securechat.p2p.data.RelayNodeEntity
import com.securechat.p2p.data.VerifiedContactEntity
import com.securechat.p2p.security.DeadManWorker
import com.securechat.p2p.security.HardwarePanicTrigger
import com.securechat.p2p.security.StrongBoxVault
import com.securechat.p2p.ui.AppThemeOption
import com.securechat.p2p.ui.ChatListScreen
import com.securechat.p2p.ui.ChatRoomScreen
import com.securechat.p2p.ui.DecoyVaultScreen
import com.securechat.p2p.ui.OnboardingScreen
import com.securechat.p2p.ui.QrExchangeScreen
import com.securechat.p2p.ui.RelaySettingsScreen
import com.securechat.p2p.ui.SecureChatTheme
import uniffi.p2p_secure_chat_core.RelayConfigEntry
import uniffi.p2p_secure_chat_core.SecureChatCore
import java.util.Arrays
import java.util.function.Consumer

sealed interface AppRoute {
    data object Decoy : AppRoute
    data object Onboarding : AppRoute
    data object ChatList : AppRoute
    data class ChatRoom(val peerId: String) : AppRoute
    data object QrExchange : AppRoute
    data object RelaySettings : AppRoute
}

class MainActivity : FragmentActivity() {

    private lateinit var core: SecureChatCore
    private var db: EncryptedDatabase? = null

    private var currentRoute by mutableStateOf<AppRoute>(AppRoute.Decoy)
    private var contacts by mutableStateOf<List<VerifiedContactEntity>>(emptyList())
    private var relays by mutableStateOf<List<RelayNodeEntity>>(emptyList())
    private var alwaysHideIp by mutableStateOf(false)
    private var antiLookEnabled by mutableStateOf(true)
    private var slitMaskEnabled by mutableStateOf(true)
    private var myPeerId by mutableStateOf("")
    private var selectedTheme by mutableStateOf(AppThemeOption.STEALTH_EMERALD)

    private val panicTrigger = HardwarePanicTrigger {
        executeSilentPanicWipe()
    }

    private var screenCaptureCallback: Any? = null
    private var screenRecordingCallback: Any? = null

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                lockAndBurnRam()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // FLAG_SECURE global: impide capturas, grabación de pantalla y vista previa en recientes
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        core = SecureChatCore()
        registerReceiver(screenOffReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF))
        registerCaptureAndRecordingCallbacks()

        setContent {
            val activeTheme = if (currentRoute == AppRoute.Decoy) AppThemeOption.STEALTH_EMERALD else selectedTheme
            SecureChatTheme(themeOption = activeTheme) {
                when (val route = currentRoute) {
                    AppRoute.Decoy -> DecoyVaultScreen(
                        onHiddenGestureTriggered = { handleHiddenUnlockGesture() }
                    )

                    AppRoute.Onboarding -> OnboardingScreen(
                        core = core,
                        onSealAndFinish = { entropy, sqlKeyHex, peerId ->
                            StrongBoxVault.sealEntropyWithBiometric(
                                activity = this,
                                entropy = entropy,
                                onSuccess = {
                                    DeadManWorker.schedule(this)
                                    openDatabaseAndLoadRam(sqlKeyHex, peerId)
                                    currentRoute = AppRoute.ChatList
                                },
                                onError = { /* El usuario puede reintentar */ }
                            )
                        }
                    )

                    AppRoute.ChatList -> ChatListScreen(
                        myPeerId = myPeerId,
                        contacts = contacts,
                        alwaysHideIp = alwaysHideIp,
                        antiLookEnabled = antiLookEnabled,
                        currentTheme = selectedTheme,
                        onSelectTheme = { theme ->
                            selectedTheme = theme
                            db?.setSetting("app_theme", theme.id)
                        },
                        onToggleHideIp = { enabled ->
                            alwaysHideIp = enabled
                            core.setAlwaysHideIp(enabled)
                            db?.setSetting("always_hide_ip", enabled.toString())
                        },
                        onToggleAntiLook = { enabled ->
                            antiLookEnabled = enabled
                            db?.setSetting("anti_look_enabled", enabled.toString())
                        },
                        onOpenChat = { peerId -> currentRoute = AppRoute.ChatRoom(peerId) },
                        onOpenQrExchange = { currentRoute = AppRoute.QrExchange },
                        onOpenRelaySettings = { currentRoute = AppRoute.RelaySettings },
                        onLockNow = { lockAndBurnRam() }
                    )

                    is AppRoute.ChatRoom -> {
                        val contact = contacts.firstOrNull { it.peerId == route.peerId }
                        if (contact != null) {
                            ChatRoomScreen(
                                core = core,
                                contact = contact,
                                antiLookEnabled = antiLookEnabled,
                                slitMaskEnabled = slitMaskEnabled,
                                onToggleSlitMask = { enabled ->
                                    slitMaskEnabled = enabled
                                    db?.setSetting("slit_mask_enabled", enabled.toString())
                                },
                                onRatchetUpdated = { peerId, newJson ->
                                    db?.updateRatchetState(peerId, newJson)
                                },
                                onBack = {
                                    core.burnAll()
                                    currentRoute = AppRoute.ChatList
                                }
                            )
                        } else {
                            currentRoute = AppRoute.ChatList
                        }
                    }

                    AppRoute.QrExchange -> QrExchangeScreen(
                        core = core,
                        homeRelays = relays.map { it.url },
                        onContactVerified = { entity ->
                            db?.upsertContact(entity)
                            contacts = db?.getAllContacts() ?: emptyList()
                            currentRoute = AppRoute.ChatList
                        },
                        onBack = { currentRoute = AppRoute.ChatList }
                    )

                    AppRoute.RelaySettings -> RelaySettingsScreen(
                        core = core,
                        relays = relays,
                        onSaveRelay = { relay ->
                            db?.upsertRelay(relay)
                            val updated = db?.getAllRelays() ?: emptyList()
                            relays = updated
                            core.setAvailableRelays(
                                updated.map { RelayConfigEntry(it.url, it.x25519PubHex) }
                            )
                        },
                        onBack = { currentRoute = AppRoute.ChatList }
                    )
                }
            }
        }
    }

    private fun handleHiddenUnlockGesture() {
        if (!StrongBoxVault.hasSealedIdentity(this)) {
            currentRoute = AppRoute.Onboarding
            return
        }
        StrongBoxVault.unsealEntropyWithBiometric(
            activity = this,
            onSuccess = { entropy ->
                try {
                    val unlocked = core.unlockWithEntropy(entropy)
                    DeadManWorker.recordRealVaultUnlock(this)
                    openDatabaseAndLoadRam(unlocked.sqlcipherKeyHex, unlocked.peerId)
                    currentRoute = AppRoute.ChatList
                } finally {
                    Arrays.fill(entropy, 0.toByte())
                }
            },
            onError = {
                // Permanecer en señuelo si falla biometría
                currentRoute = AppRoute.Decoy
            }
        )
    }

    private fun openDatabaseAndLoadRam(sqlKeyHex: String, peerId: String) {
        myPeerId = peerId
        val opened = EncryptedDatabase.open(this, sqlKeyHex)
        db = opened

        val loadedContacts = opened.getAllContacts()
        contacts = loadedContacts
        loadedContacts.forEach { c ->
            core.loadContactIntoRam(
                peerId = c.peerId,
                ed25519PubHex = c.ed25519PubHex,
                x25519PubHex = c.x25519PubHex,
                mlkem768PubHex = c.mlkem768PubHex,
                homeRelays = c.homeRelays,
                ratchetJson = c.ratchetStateJson
            )
        }

        var loadedRelays = opened.getAllRelays()
        if (loadedRelays.none { it.url == "wss://brum.agnux.net.ar/ws" }) {
            val defaultRelay = RelayNodeEntity(
                url = "wss://brum.agnux.net.ar/ws",
                x25519PubHex = "f861fb3702c95c3717a69e7f5019b3066beb27efeee6c58751d037ec41e25f74",
                isHomeDefault = loadedRelays.isEmpty()
            )
            opened.upsertRelay(defaultRelay)
            loadedRelays = opened.getAllRelays()
        }
        relays = loadedRelays
        core.setAvailableRelays(
            loadedRelays.map { RelayConfigEntry(it.url, it.x25519PubHex) }
        )
        loadedRelays.firstOrNull { it.isHomeDefault }?.let { home ->
            core.startRelayListener(home.url)
        }

        val hideIp = opened.getSetting("always_hide_ip", "false").toBoolean()
        alwaysHideIp = hideIp
        core.setAlwaysHideIp(hideIp)

        antiLookEnabled = opened.getSetting("anti_look_enabled", "true").toBoolean()
        slitMaskEnabled = opened.getSetting("slit_mask_enabled", "true").toBoolean()

        selectedTheme = AppThemeOption.fromId(
            opened.getSetting("app_theme", AppThemeOption.STEALTH_EMERALD.id)
        )
    }

    private fun lockAndBurnRam() {
        runCatching {
            core.drainDirtyRatchets().forEach { upd ->
                db?.updateRatchetState(upd.peerId, upd.ratchetJson)
            }
        }
        core.burnAll()
        core.panicZeroizeRam()
        db?.close()
        db = null
        contacts = emptyList()
        myPeerId = ""
        currentRoute = AppRoute.Decoy
    }

    private fun executeSilentPanicWipe() {
        core.panicZeroizeRam()
        db?.close()
        db = null
        StrongBoxVault.destroyVault(this)
        contacts = emptyList()
        myPeerId = ""
        currentRoute = AppRoute.Decoy
        finishAndRemoveTask()
    }

    private fun registerCaptureAndRecordingCallbacks() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val cb = Activity.ScreenCaptureCallback {
                core.burnAll()
                lockAndBurnRam()
            }
            screenCaptureCallback = cb
            registerScreenCaptureCallback(mainExecutor, cb)
        }
        if (Build.VERSION.SDK_INT >= 35) {
            val wm = getSystemService(WindowManager::class.java)
            val recCb = Consumer<Int> { state ->
                if (state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE) {
                    core.burnAll()
                    lockAndBurnRam()
                }
            }
            screenRecordingCallback = recCb
            wm.addScreenRecordingCallback(mainExecutor, recCb)
        }
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent?): Boolean {
        if (panicTrigger.onKeyDown(keyCode)) {
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun onStop() {
        super.onStop()
        lockAndBurnRam()
    }

    override fun onDestroy() {
        super.onDestroy()
        unregisterReceiver(screenOffReceiver)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            (screenCaptureCallback as? Activity.ScreenCaptureCallback)?.let {
                unregisterScreenCaptureCallback(it)
            }
        }
        if (Build.VERSION.SDK_INT >= 35) {
            val wm = getSystemService(WindowManager::class.java)
            @Suppress("UNCHECKED_CAST")
            (screenRecordingCallback as? Consumer<Int>)?.let {
                wm.removeScreenRecordingCallback(it)
            }
        }
        lockAndBurnRam()
    }
}
