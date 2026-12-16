package com.securechat.p2p.data

import android.content.ContentValues
import android.content.Context
import net.zetetic.database.sqlcipher.SQLiteDatabase
import org.json.JSONArray
import java.io.File
import java.util.Arrays

data class VerifiedContactEntity(
    val peerId: String,
    val alias: String,
    val ed25519PubHex: String,
    val x25519PubHex: String,
    val mlkem768PubHex: String,
    val homeRelays: List<String>,
    val safetyCode6: String,
    val ratchetStateJson: String?
)

data class RelayNodeEntity(
    val url: String,
    val x25519PubHex: String,
    val isHomeDefault: Boolean
)

/**
 * Base de datos SQLCipher AES-256.
 * Almacena EXCLUSIVAMENTE contactos verificados, sus home_relays, nodos relé y estado del ratchet.
 * NUNCA almacena historial de mensajes.
 */
class EncryptedDatabase private constructor(private var db: SQLiteDatabase?) {

    companion object {
        private const val DB_NAME = "vault_contacts.db"

        init {
            System.loadLibrary("sqlcipher")
        }

        fun open(context: Context, keyHex: String): EncryptedDatabase {
            val dbFile: File = context.getDatabasePath(DB_NAME)
            dbFile.parentFile?.mkdirs()
            val keyBytes = keyHex.toByteArray(Charsets.UTF_8)
            val database = SQLiteDatabase.openOrCreateDatabase(
                dbFile,
                keyBytes,
                null,
                null,
                null
            )
            Arrays.fill(keyBytes, 0.toByte())

            database.execSQL(
                """
                CREATE TABLE IF NOT EXISTS contacts (
                    peer_id TEXT PRIMARY KEY NOT NULL,
                    alias TEXT NOT NULL,
                    ed25519_pub_hex TEXT NOT NULL,
                    x25519_pub_hex TEXT NOT NULL,
                    mlkem768_pub_hex TEXT NOT NULL,
                    home_relays_json TEXT NOT NULL,
                    safety_code_6 TEXT NOT NULL,
                    ratchet_state_json TEXT
                )
                """.trimIndent()
            )

            database.execSQL(
                """
                CREATE TABLE IF NOT EXISTS relays (
                    url TEXT PRIMARY KEY NOT NULL,
                    x25519_pub_hex TEXT NOT NULL,
                    is_home_default INTEGER NOT NULL DEFAULT 0
                )
                """.trimIndent()
            )

            database.execSQL(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    k TEXT PRIMARY KEY NOT NULL,
                    v TEXT NOT NULL
                )
                """.trimIndent()
            )

            return EncryptedDatabase(database)
        }
    }

    fun upsertContact(contact: VerifiedContactEntity) {
        val database = db ?: return
        val relaysJson = JSONArray(contact.homeRelays).toString()
        val cv = ContentValues().apply {
            put("peer_id", contact.peerId)
            put("alias", contact.alias)
            put("ed25519_pub_hex", contact.ed25519PubHex)
            put("x25519_pub_hex", contact.x25519PubHex)
            put("mlkem768_pub_hex", contact.mlkem768PubHex)
            put("home_relays_json", relaysJson)
            put("safety_code_6", contact.safetyCode6)
            put("ratchet_state_json", contact.ratchetStateJson)
        }
        database.insertWithOnConflict("contacts", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun updateRatchetState(peerId: String, ratchetJson: String) {
        val database = db ?: return
        val cv = ContentValues().apply {
            put("ratchet_state_json", ratchetJson)
        }
        database.update("contacts", cv, "peer_id = ?", arrayOf(peerId))
    }

    fun getAllContacts(): List<VerifiedContactEntity> {
        val database = db ?: return emptyList()
        val list = mutableListOf<VerifiedContactEntity>()
        database.rawQuery("SELECT * FROM contacts", null).use { cursor ->
            while (cursor.moveToNext()) {
                val relaysArr = JSONArray(cursor.getString(cursor.getColumnIndexOrThrow("home_relays_json")))
                val relays = List(relaysArr.length()) { i -> relaysArr.getString(i) }
                list.add(
                    VerifiedContactEntity(
                        peerId = cursor.getString(cursor.getColumnIndexOrThrow("peer_id")),
                        alias = cursor.getString(cursor.getColumnIndexOrThrow("alias")),
                        ed25519PubHex = cursor.getString(cursor.getColumnIndexOrThrow("ed25519_pub_hex")),
                        x25519PubHex = cursor.getString(cursor.getColumnIndexOrThrow("x25519_pub_hex")),
                        mlkem768PubHex = cursor.getString(cursor.getColumnIndexOrThrow("mlkem768_pub_hex")),
                        homeRelays = relays,
                        safetyCode6 = cursor.getString(cursor.getColumnIndexOrThrow("safety_code_6")),
                        ratchetStateJson = cursor.getString(cursor.getColumnIndexOrThrow("ratchet_state_json"))
                    )
                )
            }
        }
        return list
    }

    fun upsertRelay(relay: RelayNodeEntity) {
        val database = db ?: return
        if (relay.isHomeDefault) {
            database.execSQL("UPDATE relays SET is_home_default = 0")
        }
        val cv = ContentValues().apply {
            put("url", relay.url)
            put("x25519_pub_hex", relay.x25519PubHex)
            put("is_home_default", if (relay.isHomeDefault) 1 else 0)
        }
        database.insertWithOnConflict("relays", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getAllRelays(): List<RelayNodeEntity> {
        val database = db ?: return emptyList()
        val list = mutableListOf<RelayNodeEntity>()
        database.rawQuery("SELECT * FROM relays ORDER BY is_home_default DESC", null).use { cursor ->
            while (cursor.moveToNext()) {
                list.add(
                    RelayNodeEntity(
                        url = cursor.getString(cursor.getColumnIndexOrThrow("url")),
                        x25519PubHex = cursor.getString(cursor.getColumnIndexOrThrow("x25519_pub_hex")),
                        isHomeDefault = cursor.getInt(cursor.getColumnIndexOrThrow("is_home_default")) == 1
                    )
                )
            }
        }
        return list
    }

    fun setSetting(key: String, value: String) {
        val database = db ?: return
        val cv = ContentValues().apply {
            put("k", key)
            put("v", value)
        }
        database.insertWithOnConflict("settings", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getSetting(key: String, defaultValue: String = ""): String {
        val database = db ?: return defaultValue
        database.rawQuery("SELECT v FROM settings WHERE k = ?", arrayOf(key)).use { cursor ->
            return if (cursor.moveToFirst()) cursor.getString(0) else defaultValue
        }
    }

    fun close() {
        try {
            db?.close()
        } catch (_: Exception) {
        }
        db = null
    }
}
