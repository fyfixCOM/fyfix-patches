/*
 * Ported from hxreborn/morphe-patches (GPL-3.0-only).
 *
 * The upstream patch additionally depends on the PairIP removal/restore patches, because the
 * Play build virtualises `IsPro`. The build targeted here (3.82b621115) ships no PairIP classes,
 * so the flag getter is patched directly.
 */
package app.fyfix.patches.kwgt.premium

import app.fyfix.patches.kwgt.shared.Constants.COMPATIBILITY_KWGT
import app.morphe.patcher.patch.patch
import app.morphe.patcher.util.returnEarly

@Suppress("unused")
val unlockProPatch = patch(
    name = "Unlock Pro",
    description = "Unlocks Pro features, including imported and third-party presets, and removes ads.",
) {
    compatibleWith(COMPATIBILITY_KWGT)

    execute {
        IsProFingerprint.method.returnEarly(true)
    }
}
