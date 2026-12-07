/*
 * Copyright (C) 2026 fyfixCOM
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.fyfix.patches.vphoneos

/**
 * Runtime helper injected into VPhoneOS by the "Force VIP user state for the engine" patch.
 *
 * It receives `this` (`UserInfo`) or the incoming `User` and adjusts the account state the
 * app forwards to the native engine, using only the app's own fields. Nothing is added to
 * the patched methods themselves beyond the static call, so their register layout is
 * untouched.
 *
 * `UserInfo` drives the engine through `SetNativeInfoCommon(id, 10, userInfo)` (logged in)
 * or `SetNativeInfoCommon(id, 11, null)` (guest). The kernel parses the resulting packet
 * and validates the account, which is where a non-VIP / stale account is rejected. Marking
 * the same object VIP — without changing its identity — is the least invasive way to make
 * that packet say "member".
 */
@Suppress("unused")
object VPhoneVipHelper {
    private const val TAG = "VPhoneVipHelper"
    private const val USER_CLASS = "com.vphonegaga.titan.user.User"
    private const val USER_INFO_CLASS = "com.vphonegaga.titan.user.UserInfo"

    private const val VIP_FIELD = "isVip"
    private const val LOGIN_STATE_FIELD = "loginState"
    private const val USER_FIELD = "user"

    @Volatile
    private var warned = false

    /**
     * Called from `UserInfo.<init>`, `onInstanceStarted`, `onInstanceReady`, `onUserLogin`
     * and `onUserPurchaseVip`.
     *
     * For a `UserInfo` the login state is only raised **after** the account check passed, so
     * a guest session stays a guest: the app then keeps sending its "not logged in" packet
     * (id 11) and behaves exactly like the stock build instead of reporting a member state
     * it cannot back up with a token.
     */
    @JvmStatic
    fun enforceVip(target: Any?) {
        runCatching {
            if (target == null) return

            when (target.javaClass.name) {
                USER_CLASS -> markUserVip(target)
                USER_INFO_CLASS -> {
                    val user = readField(target, USER_FIELD) ?: return
                    if (!markUserVip(user)) return

                    // `UserInfo` only offers the member packet when it considers the
                    // session logged in (`isLogin()` / `loginState != 0`); without this the
                    // engine would be told "guest" (id 11) even though an account is present.
                    if (readField(target, LOGIN_STATE_FIELD) == 0) {
                        writeField(target, LOGIN_STATE_FIELD, 1)
                    }
                }
            }
        }.onFailure { warn(it) }
    }

    /**
     * Set `User.isVip`, but only for an object that actually carries an account
     * (`uid` and `token2` both set).
     *
     * A guest `User` stays a guest on purpose: claiming VIP without the server-signed
     * token would produce a packet the kernel rejects outright, which is worse than the
     * stock guest path.
     */
    private fun markUserVip(user: Any): Boolean {
        val uid = readField(user, "uid") as? String
        val token2 = readField(user, "token2") as? String
        if (uid.isNullOrEmpty() || token2.isNullOrEmpty()) {
            warn(
                IllegalStateException(
                    "no account on this User (uid=${uid?.length}, token2=${token2?.length}); " +
                        "leaving the guest state alone"
                )
            )
            return false
        }
        writeField(user, VIP_FIELD, true)
        return true
    }

    // ---------------------------------------------------------------- reflection

    /** `getDeclaredField` up the hierarchy, because `loginState` is private. */
    private fun readField(instance: Any, name: String): Any? = runCatching {
        findField(instance.javaClass, name)?.also { it.isAccessible = true }?.get(instance)
    }.getOrNull()

    private fun writeField(instance: Any, name: String, value: Any?) {
        findField(instance.javaClass, name)?.also { it.isAccessible = true }?.set(instance, value)
    }

    private fun findField(type: Class<*>, name: String): java.lang.reflect.Field? {
        var current: Class<*>? = type
        while (current != null) {
            current.declaredFields.firstOrNull { it.name == name }?.let { return it }
            current = current.superclass
        }
        return null
    }

    private fun warn(error: Throwable) {
        if (warned) return
        warned = true
        runCatching {
            android.util.Log.w(TAG, "VIP state not forced: ${error.javaClass.simpleName}: ${error.message}")
        }
    }
}
