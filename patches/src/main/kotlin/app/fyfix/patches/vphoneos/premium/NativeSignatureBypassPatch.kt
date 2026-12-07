package app.fyfix.patches.vphoneos.premium

import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.resourceFile
import app.morphe.patcher.patch.resourcePatch
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS_TITAN

/**
 * DER of the certificate the vendor ships in the APK signing block of the "website"
 * builds (`…_arm64_5.2.6.apk` and `…_arm64_5.3.2.apk`, both 2026-12): subject
 * `CN=Shenzhen Zhiduo Interactive Technology Co. Ltd`, valid 2019-11-26 → 2044-11-19.
 */
private const val VENDOR_CERTIFICATE_DER_HEX =
    "3082035d30820245a00302010202040e745523300d06092a864886f70d01010b0500305f3111300f" +
        "060355040813085368656e7a68656e3111300f060355040713085368656e7a68656e3137303506" +
        "0355040a132e5368656e7a68656e205a686964756f20496e74657261637469766520546563686e" +
        "6f6c6f677920436f2e204c7464301e170d3139313132363032353631365a170d34343131313930" +
        "32353631365a305f3111300f060355040813085368656e7a68656e3111300f0603550407130853" +
        "68656e7a68656e31373035060355040a132e5368656e7a68656e205a686964756f20496e746572" +
        "61637469766520546563686e6f6c6f677920436f2e204c746430820122300d06092a864886f70d" +
        "01010105000382010f003082010a028201010080e29cfcfcffcd191d5c270f8ede97ea180c5987" +
        "37a7e4121adc86c44cefad5254c7457563beb3ec57176b99f0bc892356e419f5da1cbfb703b438" +
        "b9f4477c78c9a7f993b1e41950f503a184ce976a555808d05aed8a39789b4031c595cd2e03a45f" +
        "18efdba68ff6b01a08f3d8a7e1841c5d0429eb4cb7c8d781ed8a8f25cefee4fa79e9a4ea353959" +
        "f6e654ccda08e997b0d524f1593da3afaf74f0da0e26ef6bf424c80ba7039b61ceb9b83f3b099b" +
        "ea925b57e50dbd1c6ae31348f72788e1bc5cfd88bd56846b7201ce1e9dd47c594bccbf20a5735f" +
        "800d1454c9ab777f36564d88cd23917b66383e40c8046470760b67baadc336b6254fef835fc12b" +
        "b7ff0203010001a321301f301d0603551d0e041604140fdc4cb4af78f0ba121f421b407abcb857" +
        "835b04300d06092a864886f70d01010b050003820101007a7b33c8d61ffe840dd48e5ed3e18017" +
        "6886288d4ee6161aaa582e69bdd13702a93e483d2513bdbdc2b5b0f326f0739758824da558b484" +
        "b44a88248e041d403d9e7d1611a2d177d5f150b4c92cc7cb7d0d9e1afee1bd3308dcc4706ed159" +
        "f83666bb3ecb7752a0e8b4eb8b1ba5ae77e706326cdf033429d40f43212b9860e96ec05d4bb3" +
        "2368bbfb0ca9ad6bc26fa237b9405629847da5c7e20ae53deb2f19e24b0958229852a509d154d0" +
        "d446e4d2178be3f0b146ffb6a5ccf893cfc609fedce2a8b8789066e3c6835fc1b0e6bb7f4e033" +
        "5116ee3120b925beea39a81856c4d817232c285ec40e4efe3ee0ccf80379d051a5eb080106a55" +
        "008f7dec4df50ce1"

/** SHA-1 of the certificate above; the value pinned inside `libVPhoneGaGaLib.so`. */
private val VENDOR_CERT_SHA1: ByteArray by lazy {
    MessageDigest.getInstance("SHA-1").digest(VENDOR_CERTIFICATE_DER_HEX.hexToByteArray())
}

private const val LIB_ARM64_V8A = "lib/arm64-v8a/libVPhoneGaGaLib.so"
private const val LIB_ARMEABI_V7A = "lib/armeabi-v7a/libVPhoneGaGaLib.so"

/** `mov w2, #0x14` — the `memcmp` length. */
private const val MOV_W2_20 = 0x52800282L
/** `mov w2, #0` — a zero-length compare is well defined and returns 0. */
private const val MOV_W2_0 = 0x52800002L

/** `cset w8, eq` — turns the comparison result into the gate verdict. */
private const val CSET_W8_EQ = 0x1A9F17E8L
/** `mov w8, #1` — verdict "signature valid". */
private const val MOV_W8_1 = 0x52800028L

/** `mov w0, #0` — "equal", stored raw into the state field by some builds. */
private const val MOV_W0_0 = 0x52800000L

/** How far past the length argument the verdict handling is looked for. */
private const val VERDICT_WINDOW = 0x40
/** How far past the address computation the length argument is looked for. */
private const val LENGTH_WINDOW = 0x14

/**
 * Neutralises the native APK-signature gate that aborts every re-signed build with
 * `initialize feature fail(51)` / `ENGINE_ERROR_VERIFY_FAIL`.
 *
 * **Background.** Nothing in the Java code reads the package signature (verified by
 * scanning every `invoke-*` in all eight dex files for `getPackageInfo`); the check lives
 * entirely in `libVPhoneGaGaLib.so`. That library pins the vendor certificate's SHA-1 and
 * compares it with `memcmp` against the certificate of the installed APK. Morphe re-signs
 * the APK, so the comparison can never match — which is why an unmodded website build
 * starts instances and a patched one does not.
 *
 * **How the sites are found.** Instead of hard-coding offsets (they move between builds:
 * 5.2.6 has them at `0x72de60`/`0x72febc`, 5.3.2 at `0x749284`/`0x74ab84`), the library is
 * scanned for the two `adrp`/`add` pairs that form the address of the pinned SHA-1, and the
 * surrounding instructions are inspected:
 *
 * - the `mov w2, #0x14` that follows is rewritten to `mov w2, #0`, which makes the
 *   comparison look at zero bytes, and
 * - the verdict that consumes the result right after the call (`cset w8, eq`, or a raw
 *   `str w0, [xN, #imm]` in builds that keep the result in a state field) is forced to
 *   "valid".
 *
 * Every candidate word is checked before anything is written, so a build whose shape
 * differs makes the patch fail instead of corrupting the library.
 *
 * ROM extraction, kernel startup and the input pipes are untouched.
 *
 * **arm64 only.** The 32-bit library pins the same certificate but reaches it without a
 * literal `adrp`/`add` pair, so it is left as-is; it only runs on 32-bit hosts, which is not
 * the arm64 hardware the reports come from.
 *
 * **A second table exists, and was not enough on its own.** The `libuserkernel*` libraries also
 * pin the size and CRC-32 of every `classes*.dex` entry, and the recompiled, re-signed APK no
 * longer matches any of them; [dexIntegrityPatch] neutralises that table. On the 5.2.6 report in
 * fyfixCOM/fyfix-patches issue #1, clearing only the CRC left `code: 51` in place, so this patch
 * alone is known *not* to be the whole gate.
 */
@Suppress("unused")
val nativeSignatureBypassPatch = resourcePatch(
    name = "VPhoneOS Bypass native signature check (fixes code 51)",
    description = "Locates the certificate pin inside lib/arm64-v8a/libVPhoneGaGaLib.so and " +
        "rewrites the memcmp length and the verdict that follows it, so a re-signed build no " +
        "longer fails the engine start with code 51 (ENGINE_ERROR_VERIFY_FAIL).",
    default = true,
) {
    compatibleWith(COMPATIBILITY_VPHONEOS, COMPATIBILITY_VPHONEOS_TITAN)

    execute {
        patchArm64(LIB_ARM64_V8A)
        reportArmv7(LIB_ARMEABI_V7A)
    }
}

private fun app.morphe.patcher.patch.ResourcePatchContext.patchArm64(libraryPath: String) {
    val library = resourceFile(libraryPath)
    if (!library.exists()) throw PatchException("$libraryPath is missing from the APK")

    val bytes = library.readBytes()
    val sites = patchSignatureGate(bytes, libraryPath)
    library.writeBytes(bytes)
    println(
        "VPhoneOS: patched the signature gate in $libraryPath " +
            "(${sites.size} site(s): ${sites.joinToString { "0x${it.toString(16)}" }})"
    )
}

/**
 * Applies the gate rewrite to [bytes] in place and returns the offsets of the `adrp`/`add`
 * pairs that were used, so the caller can report them.
 *
 * Kept separate from [patchArm64] so it can be exercised against a real library without an
 * APK around it (see the `tools/` evidence in the issue discussion).
 */
internal fun patchSignatureGate(bytes: ByteArray, label: String = "library"): List<Int> {
    val hashOffset = bytes.indexOf(VENDOR_CERT_SHA1)
    if (hashOffset < 0) {
        throw PatchException(
            "$label does not contain the pinned vendor certificate SHA-1 " +
                "(unexpected build), refusing to patch"
        )
    }

    val sites = findPinnedHashReferences(bytes, hashOffset)
    if (sites.isEmpty()) {
        throw PatchException(
            "$label pins the SHA-1 at 0x${hashOffset.toString(16)}, but no " +
                "adrp/add pair refers to it; please report this build"
        )
    }

    val writes = mutableListOf<Triple<Int, Long, Long>>()
    sites.forEach { site ->
        val lengthOffset = findWord(bytes, site + 4, LENGTH_WINDOW, MOV_W2_20)
            ?: throw PatchException(
                "$label: no `mov w2, #0x14` after the hash reference at " +
                    "0x${site.toString(16)}"
            )
        writes += Triple(lengthOffset, MOV_W2_20, MOV_W2_0)

        val cset = findWord(bytes, lengthOffset, VERDICT_WINDOW, CSET_W8_EQ)
        if (cset != null) {
            writes += Triple(cset, CSET_W8_EQ, MOV_W8_1)
            return@forEach
        }

        // Builds that keep the comparison result in a state field instead of a flag.
        val store = findRawStoreW0(bytes, lengthOffset, VERDICT_WINDOW)
            ?: throw PatchException(
                "$label: no verdict handling found after the hash reference at " +
                    "0x${site.toString(16)}"
            )
        writes += Triple(store, readWord(bytes, store), MOV_W0_0)
    }

    // Validate everything first: a half-patched library is worse than an unpatched one.
    writes.forEach { (offset, expected, _) ->
        val actual = readWord(bytes, offset)
        if (actual != expected) {
            throw PatchException(
                "$label: unexpected instruction 0x${actual.toString(16)} at " +
                    "0x${offset.toString(16)} (expected 0x${expected.toString(16)})"
            )
        }
    }
    writes.forEach { (offset, _, replacement) -> writeWord(bytes, offset, replacement) }
    return sites
}

private fun app.morphe.patcher.patch.ResourcePatchContext.reportArmv7(libraryPath: String) {
    val library = resourceFile(libraryPath)
    if (!library.exists()) return
    val hashOffset = library.readBytes().indexOf(VENDOR_CERT_SHA1)
    if (hashOffset < 0) {
        println("VPhoneOS: $libraryPath has no pinned SHA-1, skipping")
        return
    }
    println(
        "VPhoneOS: $libraryPath pins the vendor SHA-1 at 0x${hashOffset.toString(16)}; " +
            "the 32-bit gate is not rewritten (32-bit hosts only)"
    )
}

/**
 * Offsets of the `adrp xN, page(<hash>)` + `add xN, xN, #offset(<hash>)` pairs that address
 * the pinned SHA-1, restricted to the executable segment.
 */
private fun findPinnedHashReferences(bytes: ByteArray, hashOffset: Int): List<Int> {
    val page = hashOffset and 0xFFF.inv()
    val lowBits = hashOffset and 0xFFF
    val (start, end) = executableRange(bytes)
    val hits = mutableListOf<Int>()

    var offset = start
    while (offset + 8 <= end) {
        val adrp = readWord(bytes, offset)
        if ((adrp and 0x9F000000L) == 0x90000000L) {
            var immediate = ((adrp shr 29) and 0x3L) or (((adrp shr 5) and 0x7FFFFL) shl 2)
            if (immediate and (1L shl 20) != 0L) immediate -= 1L shl 21
            val target = ((offset and 0xFFF.inv()).toLong()) + (immediate shl 12)
            if (target == page.toLong()) {
                val reg = adrp and 0x1FL
                val add = readWord(bytes, offset + 4)
                val isAddImmediate = (add and 0xFFC00000L) == 0x91000000L
                val sameRegister = ((add shr 5) and 0x1FL) == reg && (add and 0x1FL) == reg
                if (isAddImmediate && sameRegister && ((add shr 10) and 0xFFFL) == lowBits.toLong()) {
                    hits += offset
                    offset += 8
                    continue
                }
            }
        }
        offset += 4
    }
    return hits
}

/** `(offset, filesz)` of the executable `PT_LOAD` of a 64-bit little-endian ELF. */
private fun executableRange(bytes: ByteArray): Pair<Int, Int> {
    if (bytes.size < 0x40 || bytes[0] != 0x7F.toByte() || bytes[4] != 2.toByte()) {
        throw PatchException("not a 64-bit ELF library")
    }
    val phoff = ByteBuffer.wrap(bytes, 0x20, 8).order(ByteOrder.LITTLE_ENDIAN).long.toInt()
    val phentsize = ByteBuffer.wrap(bytes, 0x36, 2).order(ByteOrder.LITTLE_ENDIAN).short.toInt() and 0xFFFF
    val phnum = ByteBuffer.wrap(bytes, 0x38, 2).order(ByteOrder.LITTLE_ENDIAN).short.toInt() and 0xFFFF
    for (index in 0 until phnum) {
        val base = phoff + index * phentsize
        val type = ByteBuffer.wrap(bytes, base, 4).order(ByteOrder.LITTLE_ENDIAN).int
        val flags = ByteBuffer.wrap(bytes, base + 4, 4).order(ByteOrder.LITTLE_ENDIAN).int
        if (type != 1 || flags and 1 == 0) continue
        val fileOffset = ByteBuffer.wrap(bytes, base + 8, 8).order(ByteOrder.LITTLE_ENDIAN).long.toInt()
        val fileSize = ByteBuffer.wrap(bytes, base + 32, 8).order(ByteOrder.LITTLE_ENDIAN).long.toInt()
        return fileOffset to (fileOffset + minOf(fileSize, bytes.size - fileOffset))
    }
    throw PatchException("no executable segment in the library")
}

/** Offset of [word] in `[from, from + window)`, or `null`. */
private fun findWord(bytes: ByteArray, from: Int, window: Int, word: Long): Int? {
    var offset = from + 4
    val end = minOf(from + window, bytes.size - 4)
    while (offset <= end) {
        if (readWord(bytes, offset) == word) return offset
        offset += 4
    }
    return null
}

/** Offset of the first `str w0, [xN, #imm]` in `[from, from + window)`, or `null`. */
private fun findRawStoreW0(bytes: ByteArray, from: Int, window: Int): Int? {
    var offset = from + 4
    val end = minOf(from + window, bytes.size - 4)
    while (offset <= end) {
        val word = readWord(bytes, offset)
        // STR (immediate, unsigned offset), 32-bit: size=10, opc=00, Rt must be w0 (not w31).
        if ((word and 0xFFC00000L) == 0xB9000000L && (word and 0x1FL) == 0L) return offset
        offset += 4
    }
    return null
}

private fun readWord(bytes: ByteArray, offset: Int): Long =
    ByteBuffer.wrap(bytes, offset, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL

private fun writeWord(bytes: ByteArray, offset: Int, value: Long) {
    require(offset >= 0 && offset + 4 <= bytes.size) { "offset 0x${offset.toString(16)} is outside the library" }
    ByteBuffer.wrap(bytes, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(value.toInt())
}

private fun ByteArray.indexOf(needle: ByteArray): Int {
    if (needle.isEmpty() || needle.size > size) return -1
    val last = size - needle.size
    var i = 0
    outer@ while (i <= last) {
        for (j in needle.indices) {
            if (this[i + j] != needle[j]) {
                i++
                continue@outer
            }
        }
        return i
    }
    return -1
}

private fun String.hexToByteArray(): ByteArray {
    require(length % 2 == 0) { "odd length hex string" }
    return ByteArray(length / 2) { index -> substring(index * 2, index * 2 + 2).toInt(16).toByte() }
}
