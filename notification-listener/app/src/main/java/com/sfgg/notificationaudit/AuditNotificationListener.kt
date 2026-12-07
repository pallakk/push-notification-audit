package com.sfgg.notificationaudit

import android.app.Notification
import android.os.Handler
import android.os.Looper
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.Instant

/** Test-emulator only. No collection until a run explicitly selects a package. */
class AuditNotificationListener : NotificationListenerService() {
    private val handler = Handler(Looper.getMainLooper())
    private var connected = false
    private var lastRun: String? = null
    private val ticker = object : Runnable {
        override fun run() {
            if (!connected) return
            config()?.let { cfg ->
                val run = cfg.getString("run_id")
                if (lastRun != run) {
                    emit(cfg, "listener_ready")
                    lastRun = run
                }
                emit(cfg, "listener_heartbeat")
            } ?: run { lastRun = null }
            handler.postDelayed(this, 2000)
        }
    }
    private fun config(): JSONObject? = try {
        val cfg = JSONObject(File(filesDir, "audit_config.json").readText())
        if (cfg.optBoolean("active") && cfg.optLong("expires_ms") > System.currentTimeMillis() &&
            cfg.optString("run_id").matches(Regex("[A-Za-z0-9_-]{1,100}")) &&
            cfg.optString("package").matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+"))) cfg else null
    } catch (_: Exception) { null }

    override fun onListenerConnected() {
        super.onListenerConnected()
        connected = true
        lastRun = null
        handler.removeCallbacks(ticker)
        handler.post(ticker)
    }

    override fun onListenerDisconnected() {
        config()?.let { emit(it, "listener_disconnected") }
        connected = false
        handler.removeCallbacks(ticker)
        super.onListenerDisconnected()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        val cfg = config() ?: return
        if (!connected || sbn.packageName != cfg.getString("package")) return
        val n = sbn.notification
        val extras = n.extras
        val lines = JSONArray()
        extras?.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.forEach { lines.put(it.toString()) }
        emit(cfg, "notification_posted", JSONObject().apply {
            put("postTimeMs", sbn.postTime)
            put("notificationKey", sbn.key)
            put("id", sbn.id)
            put("tag", sbn.tag ?: JSONObject.NULL)
            put("channelId", n.channelId ?: JSONObject.NULL)
            put("category", n.category ?: JSONObject.NULL)
            put("title", extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: JSONObject.NULL)
            put("text", extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString() ?: JSONObject.NULL)
            put("bigText", extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString() ?: JSONObject.NULL)
            put("subText", extras?.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString() ?: JSONObject.NULL)
            put("textLines", lines)
            put("flags", n.flags)
        })
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification) {
        val cfg = config() ?: return
        if (!connected || sbn.packageName != cfg.getString("package")) return
        emit(cfg, "notification_removed", JSONObject().apply {
            put("notificationKey", sbn.key)
            put("id", sbn.id)
        })
    }

    private fun emit(cfg: JSONObject, event: String, fields: JSONObject = JSONObject()) {
        try {
            fields.put("timestamp", Instant.now().toString())
            fields.put("run_id", cfg.getString("run_id"))
            fields.put("package", cfg.getString("package"))
            fields.put("event", event)
            File(filesDir, "audit_${cfg.getString("run_id")}.jsonl").appendText(fields.toString() + "\n", Charsets.UTF_8)
        } catch (_: Exception) {
            // Avoid logging notification content to system logcat.
            android.util.Log.e("NOTIF_AUDIT", "Could not persist audit event")
        }
    }
}
