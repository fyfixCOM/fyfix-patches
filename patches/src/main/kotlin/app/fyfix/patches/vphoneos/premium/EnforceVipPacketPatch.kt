package app.fyfix.patches.vphoneos.premium

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.bytecodePatch
import com.android.tools.smali.dexlib2.AccessFlags
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS_TITAN

/**
 * `Lcom/vphonegaga/titan/user/UserInfo;-><init>()V`
 *
 * Builds the `Material` objects from `ConfigMgr` and creates the initial `User`.
 */
internal object UserInfoConstructorFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/user/UserInfo;",
    name = "<init>",
    returnType = "V",
    parameters = listOf(),
)

/** `Lcom/vphonegaga/titan/user/UserInfo;->onUserLogin(Lcom/vphonegaga/titan/user/User;)V` */
internal object UserInfoOnUserLoginFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/user/UserInfo;",
    name = "onUserLogin",
    returnType = "V",
    parameters = listOf("Lcom/vphonegaga/titan/user/User;"),
)

/** `Lcom/vphonegaga/titan/user/UserInfo;->onUserPurchaseVip(Lcom/vphonegaga/titan/user/User;)V` */
internal object UserInfoOnUserPurchaseVipFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/user/UserInfo;",
    name = "onUserPurchaseVip",
    returnType = "V",
    parameters = listOf("Lcom/vphonegaga/titan/user/User;"),
)

/** `Lcom/vphonegaga/titan/user/UserInfo;->onInstanceStarted()V` */
internal object UserInfoOnInstanceStartedFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/user/UserInfo;",
    name = "onInstanceStarted",
    returnType = "V",
    parameters = listOf(),
)

/** `Lcom/vphonegaga/titan/user/UserInfo;->onInstanceReady()V` */
internal object UserInfoOnInstanceReadyFingerprint : Fingerprint(
    definingClass = "Lcom/vphonegaga/titan/user/UserInfo;",
    name = "onInstanceReady",
    returnType = "V",
    parameters = listOf(),
)

/**
 * Makes sure the VIP flag is set on the very object the app hands to the engine, not only
 * on the ones the UI reads.
 *
 * `UserInfo` forwards its account to the native layer with
 * `SetNativeInfoCommon(sInstanceId, 10, this)` once a session is logged in (and with
 * `11, null` for a guest). The kernel parses that packet, validates the account and is
 * where an instance start is refused; `UserInfo.isLogin()` — i.e. `loginState != 0` —
 * decides whether the member packet is sent at all.
 *
 * `User.isVip()` returning `true` (what "Unlock VPhoneOS VIP" does) only affects the callers
 * of that getter. The field inside the object that crosses the process boundary keeps
 * whatever the account server said. This patch closes that gap at every point where the
 * object is created or forwarded:
 *
 * - `UserInfo.<init>` — the initial `User` has no account yet; nothing is claimed,
 * - `onUserLogin` / `onUserPurchaseVip` — an account exists, so it is marked VIP before it
 *   is stored and forwarded,
 * - `onInstanceStarted` / `onInstanceReady` — the packet that starts / re-syncs the engine.
 *
 * A `User` without `uid` or `token2` is deliberately left as a guest: claiming VIP without
 * the server-signed token produces a packet the kernel rejects outright, which is worse than
 * the stock guest path. The checks live in `VPhoneVipHelper` in the extension.
 *
 * **Not a fix for `code: 51`.** That error comes from the start-up gate in
 * `libVPhoneGaGaLib.so` / `libuserkernel*.so` — see [nativeSignatureBypassPatch] and
 * [dexIntegrityPatch] — and is reachable on a build where this patch is not selected at all.
 * This patch is about the VIP state, which is why it is off by default: selecting it just to
 * make an instance start only adds a claim the kernel cannot validate.
 */
@Suppress("unused")
val enforceVipPacketPatch = bytecodePatch(
    name = "VPhoneOS Force VIP user state for the engine",
    description = "Marks the account object the app forwards to the native engine " +
        "(login, VIP purchase, instance start, instance ready) as VIP, so the kernel-side " +
        "account gate accepts the instance while the account identity stays unchanged.",
    // Off by default: forcing the account state on the object the engine receives does not
    // help the start-up gate (that is `code: 51`, fixed by the two resource patches) and it
    // makes the app claim a member state the kernel cannot validate. Enable it only when the
    // VIP features are wanted on an account that is already logged in.
    default = false,
) {
    compatibleWith(COMPATIBILITY_VPHONEOS, COMPATIBILITY_VPHONEOS_TITAN)
    // Carries the runtime helper invoked below.
    extendWith("extensions/extension.mpe")

    dependsOn(unlockVipPatch, nativeSignatureBypassPatch)

    execute {
        /** `UserInfo` methods that read `loginState` before they build the engine packet. */
        val loginSensitive = setOf("onUserLogin", "onInstanceStarted", "onInstanceReady")

        listOf(
            UserInfoConstructorFingerprint,
            UserInfoOnUserLoginFingerprint,
            UserInfoOnUserPurchaseVipFingerprint,
            UserInfoOnInstanceStartedFingerprint,
            UserInfoOnInstanceReadyFingerprint,
        ).forEach { fingerprint ->
            val method = fingerprint.method
            if (method.implementation == null) {
                throw PatchException("UserInfo.${method.name} has no implementation")
            }
            if (AccessFlags.STATIC.isSet(method.accessFlags)) {
                throw PatchException("UserInfo.${method.name} is static, expected an instance method")
            }

            // Only `p0` (and `p1` for the two `User`-taking methods) is passed on, so the
            // register layout of the patched method is never a concern.
            val hasUserArgument = method.parameters.size == 1
            val argument = if (hasUserArgument) "p1" else "p0"

            method.addInstructions(
                0,
                """
                    invoke-static { $argument }, Lapp/fyfix/patches/vphoneos/VPhoneVipHelper;->enforceVip(Ljava/lang/Object;)V
                """
            )

            if (method.name in loginSensitive) {
                // `loginState` is read *after* the head of these methods, so the helper can
                // still decide the login state there; nothing else is needed.
                check(argument == "p0") { "unexpected signature for ${method.name}" }
            }
        }
    }
}
