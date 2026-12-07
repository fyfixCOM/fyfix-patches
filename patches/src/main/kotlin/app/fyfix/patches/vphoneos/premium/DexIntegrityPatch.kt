package app.fyfix.patches.vphoneos.premium

import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.resourceFile
import app.morphe.patcher.patch.resourcePatch
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS
import app.fyfix.patches.vphoneos.shared.Constants.COMPATIBILITY_VPHONEOS_TITAN

/**
 * Every kernel library the app ships carries a small table of the APK entries it expects to
 * find unmodified: the entry name (XOR-0x86), its uncompressed size and its CRC-32.
 *
 * ```text
 *   META-INF/any.RSA   size 0x001300c9  crc 0x00000000   <- excluded: CRC 0 = "not checked"
 *   classes.dex      size 9147748     crc 0xe83223d2
 *   classes2.dex     size  576056     crc 0xf222fc51
 *   ...                                               <- records 0x110 bytes apart
 *   classes8.dex     size  943900     crc 0x41a5e7ca
 *   META-INF/any.SF    size 0           crc 0x00000000   <- excluded
 * ```
 *
 * The names are stored XOR-0x86, which is why `strings` does not show them; the numbers are
 * plain little-endian. All seven kernel variants of the website build hold an identical
 * table and every stored value matches the stock APK exactly — verified against both website
 * builds (5.2.6 and 5.3.2):
 *
 * `libuserkernel64.so`, `libuserkernelemu.so`, `libuserkernel32.so`,
 * `libuserkernel32emu.so`, `libuserkernel32emu_x86.so`, `libuserkernel64emu_x64.so`
 * (arm64-v8a) and `libuserkernel.so` (armeabi-v7a).
 *
 * **Why it matters.** Morphe rewrites `classes*.dex` as soon as a bytecode patch adds or
 * removes an instruction, so those CRCs stop matching the table the kernel ships with. That
 * is the second half of the start-up gate — the certificate comparison
 * [nativeSignatureBypassPatch] neutralises is only the first half — and it is what makes a
 * build fail with `code: 51` / `initialize feature fail!` even when the signature check is
 * patched out.
 *
 * **What this patch does.** The kernel treats a CRC of `0` as "this entry is not checked":
 * that is exactly how the vendor marks its own `META-INF` records, which the signing step
 * rewrites on every release. This patch applies the same marker to the `classes*.dex`
 * records — the CRC word only, the size and the name are left as they are — so a re-signed,
 * re-compiled APK is accepted instead of being hashed against the values of the original
 * build.
 *
 * The patch only touches a record it can prove is there: an XOR-0x86 `classesN.dex` name
 * followed by a terminator, preceded by a plausible size and a non-zero CRC. A library
 * without any such record is left untouched, and a build where no library has one makes the
 * patch fail loudly instead of producing an APK that would fail with code 51 again.
 *
 * No Java or dex byte is changed, so this patch is orthogonal to every other VPhoneOS patch
 * and cannot affect the app's behaviour.
 */
@Suppress("unused")
val dexIntegrityPatch = resourcePatch(
    name = "VPhoneOS Fix dex checksum check (code 51)",
    description = "Clears the CRC-32 of every classes*.dex record in the anti-tamper table " +
        "that each libuserkernel library pins. A zero CRC is the vendor's own \"do not check\" " +
        "marker, so the engine stops rejecting an APK whose dex files were changed by the " +
        "patcher. This is the remaining half of code 51 once the certificate check is bypassed.",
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
            val excluded = excludeDexRecords(bytes)
            if (excluded == 0) return@forEach

            library.writeBytes(bytes)
            libraries++
            records += excluded
            println("VPhoneOS: excluded $excluded dex record(s) in $path")
        }

        if (libraries == 0) {
            throw PatchException(
                "none of the libuserkernel libraries carries the dex checksum table " +
                    "(unexpected build), refusing to produce an APK that would fail with code 51"
            )
        }
        println("VPhoneOS: dex checksum check neutralised in $libraries kernel libraries ($records records)")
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

/** Offset of the CRC-32 field, relative to the first byte of the entry name. */
private const val CRC_OFFSET = -4

/** Offset of the uncompressed size, relative to the first byte of the entry name. */
private const val SIZE_OFFSET = -12

/** `classes.dex` … `classes8.dex` — the entries the table pins. */
private val DEX_ENTRIES = (1..8).map { index -> if (index == 1) "classes.dex" else "classes$index.dex" }

/**
 * Clears the CRC-32 word of every `classes*.dex` record in [bytes] (a zero CRC means "entry
 * not checked") and returns how many records were found. Nothing is written when no record
 * matches.
 */
internal fun excludeDexRecords(bytes: ByteArray): Int {
    var found = 0
    DEX_ENTRIES.forEach { name ->
        val encoded = ByteArray(name.length) { index -> (name[index].code xor NAME_KEY).toByte() }
        var from = 0
        while (true) {
            val at = bytes.indexOf(encoded, from)
            if (at < 0) break
            from = at + 1

            // The name has to end where the record ends, and both words before it have to look
            // like a real record: a plain length and a set CRC.
            if (at + encoded.size >= bytes.size) continue
            if (bytes[at + encoded.size].toInt() != 0) continue
            if (at + SIZE_OFFSET < 0) continue

            val size = readWord(bytes, at + SIZE_OFFSET).toLong() and 0xFFFFFFFFL
            val crc = readWord(bytes, at + CRC_OFFSET).toLong() and 0xFFFFFFFFL
            if (size < 0x400L || size > 0x1000_0000L) continue
            if (crc == 0L) continue

            // Only the CRC is cleared: the kernel skips an entry whose CRC is 0, and leaving the
            // size alone keeps the record otherwise identical to the stock one.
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
