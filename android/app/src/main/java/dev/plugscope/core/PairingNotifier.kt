package dev.plugscope.core

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.RemoteInput
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.app.Notification
import dev.plugscope.R
import kotlin.concurrent.thread

/**
 * Lets the user type the wireless debugging pairing code into a notification, so the pairing dialog in
 * Settings stays open while the code is entered.
 */
object PairingNotifier {
    private const val CHANNEL = "pairing"
    private const val NOTIFICATION_ID = 7001
    const val ACTION_CODE = "dev.plugscope.PAIRING_CODE"
    const val KEY_CODE = "code"

    fun show(context: Context, text: String, askCode: Boolean) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, context.getString(R.string.pairing_channel), NotificationManager.IMPORTANCE_HIGH))
        val builder = Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle(context.getString(R.string.pairing_notification_title))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setOnlyAlertOnce(true)
        if (askCode) {
            val input = RemoteInput.Builder(KEY_CODE).setLabel(context.getString(R.string.pairing_code)).build()
            val intent = PendingIntent.getBroadcast(
                context, 0, Intent(context, PairingReceiver::class.java).setAction(ACTION_CODE),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            )
            builder.addAction(Notification.Action.Builder(null, context.getString(R.string.pairing_enter_code), intent).addRemoteInput(input).build())
        }
        manager.notify(NOTIFICATION_ID, builder.build())
    }

    fun cancel(context: Context) {
        context.getSystemService(NotificationManager::class.java).cancel(NOTIFICATION_ID)
    }
}

class PairingReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val code = RemoteInput.getResultsFromIntent(intent)?.getCharSequence(PairingNotifier.KEY_CODE)?.toString() ?: return
        val pending = goAsync()
        thread {
            try {
                AdbBridge.get(context).pairWithCode(code)
                PairingNotifier.show(context, context.getString(R.string.pairing_done), askCode = false)
            } catch (e: Exception) {
                PairingNotifier.show(context, context.getString(R.string.pairing_failed, e.message ?: e.javaClass.simpleName), askCode = true)
            } finally {
                pending.finish()
            }
        }
    }
}
