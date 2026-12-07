package app.fyfix.patches.vphoneos.premium

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.bytecodePatch
import app.morphe.patcher.util.returnEarly
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS_TITAN

/**
 * `Lcom/vphonegaga/titan/user/User;->isVip()Z` — the client-side VIP getter.
 *
 * The app consults it before loading ads (`ADHelper$*`), before starting an extra instance
 * (`VPhoneManager`, the home page holders) and for the accelerated personal-centre options.
 * It is a plain getter over the `User.isVip` field, which the account server fills in.
 */
internal object IsVipFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/user/User;",
    name = "isVip",
    returnType = "Z",
    parameters = listOf(),
)

/**
 * `Lcom/vphonegaga/titan/user/User$Builder;->isVip(Z)Lcom/vphonegaga/titan/user/User$Builder;`
 *
 * Every `User` (fresh login, cached login, token refresh, `loginTestVip`) is built through
 * this builder, so forcing the flag here covers the objects that are stored in `UserInfo`
 * and later forwarded to the engine.
 */
internal object IsVipBuilderFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/user/User\$Builder;",
    name = "isVip",
    returnType = "Lcom/vphonegaga/titan/user/User\$Builder;",
    parameters = listOf("Z"),
)

/**
 * Unlocks the VIP state the app checks before loading ads, starting extra instances and
 * enabling the accelerated personal-centre features.
 *
 * This patch is the **Java-side** half:
 *
 * - `User.isVip()` always reports `true`, which is what every UI and ad gate reads,
 * - `User$Builder.isVip(...)` forces the flag on every user object the app builds, so a
 *   cached ("offline") login is covered too.
 *
 * The engine-side gates are separate: the certificate comparison inside
 * `libVPhoneGaGaLib.so` ([nativeSignatureBypassPatch]) and the account packet the kernel
 * validates ([enforceVipPacketPatch]). Keeping them independent means the VIP state can be
 * used on its own without touching the native libraries.
 */
@Suppress("unused")
val unlockVipPatch = bytecodePatch(
    name = "Unlock VPhoneOS VIP",
    description = "Reports the account as a logged-in VIP, so the client stops gating extra " +
        "instances, the Android 10+ / magisk / vulkan / tablet / 64-bit-only features, the " +
        "accelerated personal-centre options and the ad placements.",
    default = true,
) {
    compatibleWith(COMPATIBILITY_VPHONEOS, COMPATIBILITY_VPHONEOS_TITAN)

    execute {
        // 1. Every VIP check on an existing object goes through this getter.
        IsVipFingerprint.method.returnEarly(true)

        // 2. Every `User` the app builds starts out as VIP. The builder method is
        //    `synchronized`, so its header is `monitor-enter`; the argument is overwritten
        //    before that runs, and only `p0`/`p1` are touched — no local registers.
        val method = IsVipBuilderFingerprint.method
        val implementation = method.implementation
            ?: throw PatchException("User\$Builder.isVip has no implementation")
        if (implementation.registerCount < 2 || method.parameters.size != 1) {
            throw PatchException(
                "Unexpected register layout for User\$Builder.isVip " +
                    "(registerCount=${implementation.registerCount}, parameters=${method.parameters.size})"
            )
        }
        method.addInstructions(
            0,
            """
                const/4 p1, 0x1
            """
        )
    }
}
