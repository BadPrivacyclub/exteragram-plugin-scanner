package dev.plugscope.core

import android.content.ComponentName
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import dev.plugscope.BuildConfig
import dev.plugscope.IPlugScopeService
import dev.plugscope.service.PlugScopeService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import rikka.shizuku.Shizuku

/** Tracks Shizuku availability and keeps the shell-side [PlugScopeService] bound. */
class ShizukuConnector(private val packageName: String) {

    enum class State { NOT_RUNNING, NO_PERMISSION, CONNECTING, READY, OUTDATED }

    private val _state = MutableStateFlow(State.NOT_RUNNING)
    val state: StateFlow<State> = _state

    private val _service = MutableStateFlow<IPlugScopeService?>(null)
    val service: StateFlow<IPlugScopeService?> = _service

    private val args = Shizuku.UserServiceArgs(ComponentName(packageName, PlugScopeService::class.java.name))
        .daemon(false)
        .processNameSuffix("shell")
        .debuggable(BuildConfig.DEBUG)
        .version(BuildConfig.VERSION_CODE)

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            if (binder != null && binder.pingBinder()) {
                _service.value = IPlugScopeService.Stub.asInterface(binder)
                _state.value = State.READY
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            _service.value = null
            refresh()
        }
    }

    private val binderReceived = Shizuku.OnBinderReceivedListener { refresh() }
    private val binderDead = Shizuku.OnBinderDeadListener {
        _service.value = null
        _state.value = State.NOT_RUNNING
    }
    private val permissionResult = Shizuku.OnRequestPermissionResultListener { _, _ -> refresh() }

    fun start() {
        Shizuku.addBinderReceivedListenerSticky(binderReceived)
        Shizuku.addBinderDeadListener(binderDead)
        Shizuku.addRequestPermissionResultListener(permissionResult)
    }

    fun stop() {
        Shizuku.removeBinderReceivedListener(binderReceived)
        Shizuku.removeBinderDeadListener(binderDead)
        Shizuku.removeRequestPermissionResultListener(permissionResult)
    }

    fun refresh() {
        if (!Shizuku.pingBinder()) {
            _state.value = State.NOT_RUNNING
            return
        }
        if (Shizuku.isPreV11() || Shizuku.getVersion() < 11) {
            _state.value = State.OUTDATED
            return
        }
        if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
            _state.value = State.NO_PERMISSION
            return
        }
        if (_service.value == null) {
            _state.value = State.CONNECTING
            Shizuku.bindUserService(args, connection)
        }
    }

    fun requestPermission() {
        if (Shizuku.pingBinder() && !Shizuku.shouldShowRequestPermissionRationale()) {
            Shizuku.requestPermission(REQUEST_CODE)
        }
    }

    companion object {
        private const val REQUEST_CODE = 4711
    }
}
