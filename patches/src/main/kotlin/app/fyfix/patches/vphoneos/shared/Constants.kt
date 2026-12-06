package app.fyfix.patches.vphoneos.shared

import app.morphe.patcher.patch.ApkFileType
import app.morphe.patcher.patch.AppTarget
import app.morphe.patcher.patch.Compatibility

object Constants {
    val COMPATIBILITY_VPHONEOS = Compatibility(
        name = "VPhoneOS",
        packageName = "com.yoyo.snake.rush",
        apkFileType = ApkFileType.APK,
        appIconColor = 0x3858F8,
        targets = listOf(
            // Verified against the APK dissected for this bundle
            // (versionName 5.3.2 / versionCode 7187, minSdk 23, targetSdk 36).
            AppTarget(version = "5.3.2", versionCode = 7187, minSdk = 23),
            // Any other version: patch away at your own risk.
            AppTarget(
                version = null,
                isExperimental = true
            )
        )
    )
}
