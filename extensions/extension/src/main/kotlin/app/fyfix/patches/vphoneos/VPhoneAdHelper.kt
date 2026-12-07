/*
 * Copyright (C) 2026 fyfixCOM
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.fyfix.patches.vphoneos

/**
 * Runtime helper used by the "VPhoneOS Disable Ads" patch.
 *
 * The app loads its splash / rewarded placements through three `ADHelper` methods that
 * share one shape: queue an `ADLoadRequest`, and — on the UI thread, once the SDK has
 * reported ready — drain the queue. `MyNativeActivity` waits for the answer of that
 * request before it continues extracting the ROM, so a request that is queued but never
 * drained (what stubbing these methods produced) freezes the start screen.
 *
 * [reportNoFill] answers the request immediately with the same "no ad available" result
 * the stock wrappers report on a network without fill, which the app already handles.
 */
@Suppress("unused")
object VPhoneAdHelper {
    private const val TAG = "VPhoneAdHelper"
    private const val CALLBACK_CLASS = "com.vphonegaga.titan.ads.IADLoadCallback"
    private const val ON_RESULT = "onADLoadResult"

    @JvmStatic
    fun reportNoFill(activity: Any?, callback: Any?) {
        if (callback == null) return
        runCatching {
            // Always post instead of running inline: the stock code answers from a posted
            // runnable too, and `ADHelper.loadSplashAd` has not returned yet when this is
            // called, so answering inline would re-enter the caller.
            android.os.Handler(android.os.Looper.getMainLooper())
                .post { invokeOnResult(callback) }
        }.onFailure {
            runCatching { android.util.Log.w(TAG, "could not answer the ad request: $it") }
        }
    }

    private fun invokeOnResult(callback: Any) {
        runCatching {
            val method = callback.javaClass.methods.firstOrNull {
                it.name == ON_RESULT && it.parameterCount == 1 &&
                    it.parameterTypes[0] == java.lang.Boolean.TYPE
            } ?: callback.javaClass.methods.firstOrNull {
                it.name == ON_RESULT && it.parameterCount == 1
            } ?: throw NoSuchMethodException("$CALLBACK_CLASS.$ON_RESULT(Z)V")

            method.invoke(callback, false)
        }.onFailure {
            runCatching { android.util.Log.w(TAG, "callback failed: $it") }
        }
    }
}
