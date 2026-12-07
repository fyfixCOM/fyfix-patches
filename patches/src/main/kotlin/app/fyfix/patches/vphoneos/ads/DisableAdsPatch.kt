package app.fyfix.patches.vphoneos.ads

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.bytecodePatch
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS_TITAN

/**
 * The three `ADHelper` placements, all with the same shape
 * (`Activity, IADLoadCallback`)V`):
 *
 * - `loadSplashAd` — requested by `MyNativeActivity` while the guest ROM is extracted,
 * - `loadLauncherAD` — launcher placement, the first fallback of the splash flow,
 * - `loadStartAd` — start-screen placement, requested by `StartActivity` before it moves
 *   to the home screen.
 *
 * Each of them only queues an `ADLoadRequest` and drains the queue from the UI thread once
 * the ad SDK reported ready. `processPendingLoads` bails out immediately when the SDK never
 * initialises, so on a build whose ad backend is a stub (`AppLovinADHelper` and friends of
 * the website version) the request is queued and never answered.
 */
internal object LoadSplashAdFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/ads/ADHelper;",
    name = "loadSplashAd",
    returnType = "V",
    parameters = listOf("Landroid/app/Activity;", "Lcom/vphonegaga/titan/ads/IADLoadCallback;"),
)

internal object LoadLauncherAdFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/ads/ADHelper;",
    name = "loadLauncherAD",
    returnType = "V",
    parameters = listOf("Landroid/app/Activity;", "Lcom/vphonegaga/titan/ads/IADLoadCallback;"),
)

internal object LoadStartAdFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/ads/ADHelper;",
    name = "loadStartAd",
    returnType = "V",
    parameters = listOf("Landroid/app/Activity;", "Lcom/vphonegaga/titan/ads/IADLoadCallback;"),
)

/**
 * Fixes the startup freeze caused by the previous "VPhoneOS Disable Ads" patch, and keeps
 * every placement switched off.
 *
 * **Why the old patch froze the app.** It replaced `ADHelper.loadSplashAd`,
 * `processPendingLoads` and `showSplashAd` with `return-void`. `MyNativeActivity` requests a
 * rewarded video while it extracts the guest ROM
 * (`NORMAL_MESSAGE_EXTRACT_ROM_REQUIRE_MASK`) and only continues once the request answers:
 *
 * ```java
 * ADHelper.loadSplashAd(activity, cb)
 *   -> cb.onADLoadResult(true)  => event 201 => showSplashAd(...)
 *   -> cb.onADLoadResult(false) => event 202 => loadLauncherAD(...) => 204 without fill
 * ```
 *
 * With the queue-writing method stubbed, nothing was ever queued; with the drain stubbed,
 * nothing was ever answered. No event was posted and the engine never received the mask
 * value, so the app sat on the "starting" dialog forever. The same hang is reachable on the
 * website build even without a patch, because its bundled ad helpers are stubs that only
 * ever answer `onADLoadResult(false)` — there is simply no code that answers a request the
 * SDK does not pick up.
 *
 * **What this patch does instead.** The stock methods are kept and the callback is answered
 * with "no ad available" from the UI thread, posted the same way the app posts its own
 * answer, so the app follows its `201 → 202 → 204` fallback chain and the engine start
 * proceeds. Nothing is stubbed out, so a future SDK that does answer still works.
 *
 * The remaining placements (interstitial, banner, native) are skipped by the app itself once
 * [app.fyfix.patches.vphoneos.premium.unlockVipPatch] has unlocked the VIP state, which
 * `ADHelper` consults before every load.
 */
@Suppress("unused")
val disableAdsPatch = bytecodePatch(
    name = "VPhoneOS Disable Ads",
    description = "Keeps every ad placement switched off and answers the rewarded-video " +
        "request of the engine start sequence immediately instead of leaving it queued, which " +
        "is what froze the app on the start screen in the previous implementation.",
    default = true,
) {
    compatibleWith(COMPATIBILITY_VPHONEOS, COMPATIBILITY_VPHONEOS_TITAN)
    // Carries the runtime helper invoked below.
    extendWith("extensions/extension.mpe")

    dependsOn(app.fyfix.patches.vphoneos.premium.unlockVipPatch)

    execute {
        listOf(LoadSplashAdFingerprint, LoadLauncherAdFingerprint, LoadStartAdFingerprint).forEach { fingerprint ->
            val method = fingerprint.method
            val implementation = method.implementation
                ?: throw PatchException("ADHelper.${method.name} has no implementation")

            // Non-static, two reference parameters: `p0` is `this`, `p1` the Activity and
            // `p2` the callback. Both are wide by exactly one register.
            if (method.parameters.size != 2 || implementation.registerCount < 3) {
                throw PatchException(
                    "Unexpected register layout for ADHelper.${method.name} " +
                        "(registerCount=${implementation.registerCount}, parameters=${method.parameters.size})"
                )
            }

            // Only `p0..p2` are read, so no local register is involved.
            method.addInstructions(
                0,
                """
                    invoke-static { p1, p2 }, Lapp/fyfix/patches/vphoneos/VPhoneAdHelper;->reportNoFill(Ljava/lang/Object;Ljava/lang/Object;)V
                    return-void
                """
            )
        }
    }
}
