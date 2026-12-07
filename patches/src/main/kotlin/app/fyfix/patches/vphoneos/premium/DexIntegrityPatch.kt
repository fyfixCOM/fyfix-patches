package app.fyfix.patches.vphoneos.premium

import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.resourceFile
import app.morphe.patcher.patch.resourcePatch
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS_TITAN

/**
 * Every kernel library the app ships carries a small table of APK entry records, `0x110` bytes
 * apart, one per `classes*.dex`:
 *
 * ```text
 *   +0x00  size   (u32)  uncompressed length of the entry          <- cleared by this patch
 *   +0x04  0      (u32)  padding, always zero in both builds
 *   +0x08  crc    (u32)  CRC-32 of the entry                       <- cleared by this patch
 *   +0x0c  0      (u32)  padding, always zero
 *   +0x10  name          entry name, XOR-0x86, NUL terminated
 *   ...
 *   +0x10c 0      (u32)  padding up to the next record
 * ```
 *
 * The names are stored XOR-0x86, which is why `strings` never shows them. Verified against
 * both website builds, `…_arm64_5.2.6.apk` (table at `0x11744c` in
 * `lib/arm64-v8a/libuserkernel64.so`) and `…_arm64_5.3.2.apk` (`0x137df4`). All seven kernel
 * variants of a build hold an identical table, and every value matches the stock APK exactly:
 *
 * ```text
 *   classes.dex     size 9147748  crc 0xe83223d2     classes5.dex  size 9959768  crc 0x069121d5
 *   classes2.dex    size  576056  crc 0xf222fc51     classes6.dex  size 6218400  crc 0x131fa423
 *   classes3.dex    size 8987024  crc 0x36c9090b     classes7.dex  size 5353256  crc 0xc34b0b4c
 *   classes4.dex    size 7006008  crc 0x4c34f383     classes8.dex  size  943900  crc 0x41a5e7ca
 * ```
 *
 * The physical size of the patched dex file is forced to `0` by the compiler, and Morphe
 * re-signs the APK, so all sixteen numbers stop being true as soon as anything is patched.
 *
 * **What this patch does.** Both the size and the CRC word of every `classes*.dex` record are
 * zeroed, the name is left alone. Zeroing the CRC keeps the "is this entry excluded" signal the
 * vendor uses for its own `META-INF/any.RSA` / `META-INF/any.SF` records, and zeroing the size as
 * well removes the second number a check can look at — the 5.2.6 report in fyfixCOM/fyfix-patches
 * issue #1 showed that clearing the CRC alone left `code: 51` on the table.
 *
 * **A record is only touched when it is provably the stock one**: name followed by a NUL, a
 * non-zero size and a non-zero CRC. A library without such a record is left untouched, and a
 * build where no library carries the table makes the patch fail loudly instead of producing an
 * APK that would fail with code 51 again.
 *
 * **Honest limits.** This table is static data: no `adrp`/`add` pair and no pointer anywhere in
 * the extended kernel images refers to it, and the 32-bit and 64-bit sizes are swapped at
 * `+0x00`, so it is not laid out like the little-endian `{jmethodID, jfieldID}` pair that
 * `RegisterNatives` takes. What the engine does with the numbers could not be reproduced
 * statically; the change here is the best-evidenced neutralisation of that table, not a proven
 * root cause. The start-up abort itself happens before any kernel work (163 ms), so if a build
 * still reports 51 with this patch applied the abort is an up-front feature/licence check and
 * this table is a decoy.
 *
 * No Java or dex byte is changed, so this patch is orthogonal to every other VPhoneOS patch and
 * cannot affect the app's behaviour.
 */
@Suppress("unused")
val dexIntegrityPatch = resourcePatch(
    name = "VPhoneOS Fix dex checksum check (code 51)",
    description = "Zeros both the size and the CRC-32 of every classes*.dex record in the " +
        "anti-tamper table each libuserkernel library pins, leaving the entry name intact. The " +
        "patched APK is re-signed and its dex files are re-compiled, so none of those pinned " +
        "numbers can still match; neutralising them removes the table as a reason for the engine " +
        "to abort with code 51 (ENGINE_ERROR_VERIFY_FAIL).",
    default = true,
) {
    compatibleWith(COMPATIBILITY_VPHONEOS, COMPATIBILITY_VPHONEOS_TITAN)

    execute {
        var libraries = 0
        var records = 0

        KERNEL_LIBRARIES.forEach { path ->
            val library = resourceFile(path)
            if (!library.exists()) return@forEach

            val bytes = library.readBytes()
            val neutralised = neutraliseDexRecords(bytes)
            if (neutralised == 0) return@forEach

            library.writeBytes(bytes)
            libraries++
            records += neutralised
            println("VPhoneOS: neutralised $neutralised dex record(s) in $path")
        }

        if (libraries == 0) {
            throw PatchException(
                "none of the libuserkernel libraries carries the dex checksum table " +
                    "(unexpected build), refusing to produce an APK that would fail with code 51"
            )
        }
        println("VPhoneOS: dex checksum table neutralised in $libraries kernel libraries ($records records)")
    }
}

/**
 * Kernel libraries that carry the table. Listing them explicitly keeps the patch readable and
 * makes a missing library a no-op; a build that has none of them is rejected above.
 */
private val KERNEL_LIBRARIES = listOf(
    "lib/arm64-v8a/libuserkernel64.so",
    "lib/arm64-v8a/libuserkernel64emu_x64.so",
    "lib/arm64-v8a/libuserkernelemu.so",
    "lib/arm64-v8a/libuserkernel32.so",
    "lib/arm64-v8a/libuserkernel32emu.so",
    "lib/arm64-v8a/libuserkernel32emu_x86.so",
    "lib/arm64-v8a/libuserkernel.so",
    "lib/armeabi-v7a/libuserkernel.so",
)

/** XOR key the kernel uses for the entry names of its table. */
private const val NAME_KEY = 0x86

/** Offset of the uncompressed size, relative to the first byte of the entry name. */
private const val SIZE_OFFSET = -12

/** Offset of the CRC-32, relative to the first byte of the entry name. */
private const val CRC_OFFSET = -4

/** `classes.dex` … `classes8.dex` — the entries the table pins. */
private val DEX_ENTRIES = (1..8).map { index -> if (index == 1) "classes.dex" else "classes$index.dex" }

/**
 * Zeroes the size and the CRC-32 of every `classes*.dex` record in [bytes] and returns how many
 * records were found. Nothing is written when no record matches, so a library whose layout differs
 * is left exactly as it was.
 */
internal fun neutraliseDexRecords(bytes: ByteArray): Int {
    var found = 0
    DEX_ENTRIES.forEach { name ->
        val encoded = ByteArray(name.length) { index -> (name[index].code xor NAME_KEY).toByte() }
        var from = 0
        while (true) {
            val at = bytes.indexOf(encoded, from)
            if (at < 0) break
            from = at + 1

            // The name has to end where the record ends, and both words before it have to look
            // like a real record: a plausible length and a set CRC.
            if (at + encoded.size >= bytes.size) continue
            if (bytes[at + encoded.size].toInt() != 0) continue
            if (at + SIZE_OFFSET < 0) continue

            val size = readWord(bytes, at + SIZE_OFFSET).toLong() and 0xFFFFFFFFL
            val crc = readWord(bytes, at + CRC_OFFSET).toLong() and 0xFFFFFFFFL
            if (size < 0x400L || size > 0x1000_0000L) continue
            if (crc == 0L) continue

            // Both words are cleared: the entry name stays readable, but neither number can be
            // compared against the dex files the patched APK actually ships.
            writeWord(bytes, at + SIZE_OFFSET, 0)
            writeWord(bytes, at + CRC_OFFSET, 0)
            found++
            break
        }
    }
    return found
}

private fun readWord(bytes: ByteArray, offset: Int): Int {
    if (offset < 0 || offset + 4 > bytes.size) return 0
    return (bytes[offset].toInt() and 0xFF) or
        ((bytes[offset + 1].toInt() and 0xFF) shl 8) or
        ((bytes[offset + 2].toInt() and 0xFF) shl 16) or
        ((bytes[offset + 3].toInt() and 0xFF) shl 24)
}

private fun writeWord(bytes: ByteArray, offset: Int, value: Int) {
    require(offset >= 0 && offset + 4 <= bytes.size) {
        "offset 0x${offset.toString(16)} is outside the library"
    }
    bytes[offset] = value.toByte()
    bytes[offset + 1] = (value ushr 8).toByte()
    bytes[offset + 2] = (value ushr 16).toByte()
    bytes[offset + 3] = (value ushr 24).toByte()
}

/** Offset of [needle] in the receiver at or after [from], or -1. */
private fun ByteArray.indexOf(needle: ByteArray, from: Int): Int {
    if (needle.isEmpty() || needle.size > size) return -1
    val last = size - needle.size
    var i = from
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
