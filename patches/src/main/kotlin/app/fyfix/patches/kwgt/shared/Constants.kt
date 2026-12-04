package app.fyfix.patches.kwgt.shared

import app.morphe.patcher.patch.ApkFileType
import app.morphe.patcher.patch.AppTarget
import app.morphe.patcher.patch.Compatibility

object Constants {
    val COMPATIBILITY_KWGT = Compatibility(
        name = "KWGT",
        packageName = "org.kustom.widget",
        apkFileType = ApkFileType.APK,
        appIconColor = 0x5087BC,
        targets = listOf(
            AppTarget(version = "3.82b621115", versionCode = 382621115, minSdk = 26)
        )
    )
}
