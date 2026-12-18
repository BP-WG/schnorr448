package org.lnpbp.schnorr448

import io.cyphernet.decaf448.Decaf448Native
import java.io.File
import java.lang.foreign.Arena
import java.lang.foreign.SymbolLookup
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.HexFormat

/**
 * Resolves and loads `libschnorr448` into `Arena.global()` via Project Panama
 * `SymbolLookup.libraryLookup`, reusing [Decaf448Native] for `libdecaf448` and
 * host platform detection.
 */
internal object NativeLibrary {
    val decaf448Lookup: SymbolLookup
        get() = Decaf448Native.lookup

    val schnorr448Lookup: SymbolLookup by lazy {
        SymbolLookup.libraryLookup(resolveProtoLibraryPath(), Arena.global())
    }

    private data class ZigSources(
        val protoSrc: Path,
        val decafRoot: Path,
    )

    private fun resolveProtoLibraryPath(): Path {
        val plat = Decaf448Native.platform
        val libFilename = plat.sharedLibName("schnorr448")

        System.getenv("SCHNORR448_LIB_PATH")?.takeIf { it.isNotBlank() }?.let { raw ->
            val p = Path.of(raw)
            if (Files.isRegularFile(p)) {
                return p.toAbsolutePath()
            }
        }

        System.getenv("SCHNORR448_LIB_DIR")?.takeIf { it.isNotBlank() }?.let { dir ->
            val candidate = Path.of(dir).resolve(libFilename)
            if (Files.isRegularFile(candidate)) {
                return candidate.toAbsolutePath()
            }
            throw IllegalStateException("Missing prebuilt `$libFilename` in `$dir`")
        }

        val resourcePath = "/org/lnpbp/schnorr448/native/${plat.resourceId}/$libFilename"
        NativeLibrary::class.java.getResourceAsStream(resourcePath)?.use { stream ->
            val tempDir = Files.createTempDirectory("schnorr448-jni-")
            val extracted = tempDir.resolve(libFilename)
            Files.copy(stream, extracted, StandardCopyOption.REPLACE_EXISTING)
            extracted.toFile().deleteOnExit()
            tempDir.toFile().deleteOnExit()
            return extracted
        }

        val tmpBase = sequenceOf(
            System.getenv("JUNIE_TMPDIR"),
            System.getenv("TMPDIR"),
            System.getProperty("java.io.tmpdir"),
        ).firstOrNull { !it.isNullOrEmpty() }
            ?: throw IllegalStateException("Unable to determine system temporary directory")

        val sources = locateZigSources()
        val zigBin = findZigExecutable(plat.resourceId.startsWith("windows"))
        val zigOptimize = System.getenv("SCHNORR448_ZIG_OPTIMIZE")?.takeIf { it.isNotEmpty() } ?: "ReleaseFast"
        val zigTarget = System.getenv("SCHNORR448_ZIG_TARGET")?.takeIf { it.isNotEmpty() } ?: plat.zigTriple

        val cacheKey = computeSourceFingerprint(sources, zigBin, zigOptimize, zigTarget)
        val cacheRoot = Path.of(tmpBase).toAbsolutePath().normalize()
            .resolve("schnorr448-kotlin-native-cache")
            .resolve(cacheKey)
        Files.createDirectories(cacheRoot)

        val protoFinal = cacheRoot.resolve(libFilename)
        if (Files.isRegularFile(protoFinal)) {
            return protoFinal
        }

        synchronized(NativeLibrary::class.java) {
            if (Files.isRegularFile(protoFinal)) {
                return protoFinal
            }
            val buildScratch = Files.createTempDirectory(cacheRoot, "zig-build-")
            try {
                val localCache = buildScratch.resolve("zig-local-cache").also { Files.createDirectories(it) }
                val globalCache = buildScratch.resolve("zig-global-cache").also { Files.createDirectories(it) }
                val protoTmp = buildScratch.resolve(libFilename)

                val decafModRoot = sources.decafRoot.resolve("src").resolve("root.zig")
                val protoCApi = sources.protoSrc.resolve("c_api.zig")
                val isWin = plat.resourceId.startsWith("windows")

                val cmd = buildList {
                    add(zigBin)
                    add("build-lib")
                    add("-dynamic")
                    add("-O$zigOptimize")
                    add("-target")
                    add(zigTarget)
                    if (!isWin) add("-fPIC")
                    add("-femit-bin=$protoTmp")
                    add("--dep")
                    add("decaf448")
                    add("-Mroot=$protoCApi")
                    add("-O$zigOptimize")
                    add("-target")
                    add(zigTarget)
                    if (!isWin) add("-fPIC")
                    add("-Mdecaf448=$decafModRoot")
                }

                val pb = ProcessBuilder(cmd)
                pb.environment()["ZIG_LOCAL_CACHE_DIR"] = localCache.toString()
                pb.environment()["ZIG_GLOBAL_CACHE_DIR"] = globalCache.toString()
                pb.redirectErrorStream(true)
                val proc = pb.start()
                val output = String(proc.inputStream.readAllBytes(), StandardCharsets.UTF_8)
                val exit = proc.waitFor()
                check(exit == 0) {
                    "`$zigBin build-lib -dynamic` failed with exit code $exit while building `$protoFinal`:\n$output"
                }

                try {
                    Files.move(protoTmp, protoFinal, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
                } catch (_: Exception) {
                    Files.move(protoTmp, protoFinal, StandardCopyOption.REPLACE_EXISTING)
                }
            } finally {
                deleteRecursivelyBestEffort(buildScratch)
            }
        }
        return protoFinal
    }

    private fun findZigExecutable(isWindows: Boolean): String {
        System.getenv("ZIG")?.takeIf { it.isNotBlank() && File(it).canExecute() }?.let { return it }
        val exe = if (isWindows) "zig.exe" else "zig"
        val dirs = (System.getenv("PATH") ?: "").split(File.pathSeparator).filter { it.isNotBlank() } +
            listOf("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin")
        for (dir in dirs) {
            val f = File(dir, exe)
            if (f.canExecute()) return f.absolutePath
        }
        throw IllegalStateException("Failed to locate `zig` compiler (install Zig 0.17.1+ or set ZIG=/path/to/zig)")
    }

    private fun deleteRecursivelyBestEffort(root: Path) {
        if (!Files.exists(root)) return
        try {
            Files.walk(root).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach { p ->
                    try {
                        Files.deleteIfExists(p)
                    } catch (_: Exception) {
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun locateZigSources(): ZigSources {
        val searchStarts = LinkedHashSet<Path>()
        System.getenv("SCHNORR448_ZIG_DIR")?.takeIf { it.isNotEmpty() }?.let {
            searchStarts.add(Path.of(it).toAbsolutePath().normalize())
        }
        searchStarts.add(Path.of("").toAbsolutePath().normalize())
        try {
            val codeLoc = NativeLibrary::class.java.protectionDomain?.codeSource?.location
            if (codeLoc != null) {
                searchStarts.add(Path.of(codeLoc.toURI()).toAbsolutePath().normalize())
            }
        } catch (_: Exception) {
        }

        for (start in searchStarts) {
            var cur: Path? = if (Files.isDirectory(start)) start else start.parent
            while (cur != null) {
                val zigCandidates = listOf(
                    cur,
                    cur.resolve("zig"),
                    cur.resolve("kotlin").resolve("zig"),
                )
                for (zigDir in zigCandidates) {
                    val protoSrc = zigDir.resolve("src")
                    val decafRoot = zigDir.resolve("decaf448")
                    if (isValidSourcePair(protoSrc, decafRoot)) {
                        return ZigSources(protoSrc.toRealPath(), decafRoot.toRealPath())
                    }
                }

                val repoProto = cur.resolve("src")
                val repoDecaf = cur.resolve("deps").resolve("decaf448.zig")
                if (isValidSourcePair(repoProto, repoDecaf)) {
                    return ZigSources(repoProto.toRealPath(), repoDecaf.toRealPath())
                }

                cur = cur.parent
            }
        }

        throw IllegalStateException(
            "Unable to locate bundled Zig sources (`kotlin/zig/` or repository `src/` + `deps/decaf448.zig/`)",
        )
    }

    private fun isValidSourcePair(protoSrc: Path, decafRoot: Path): Boolean =
        Files.isRegularFile(protoSrc.resolve("c_api.zig")) &&
            Files.isRegularFile(decafRoot.resolve("src").resolve("root.zig"))

    private fun computeSourceFingerprint(
        sources: ZigSources,
        zigBin: String,
        zigOptimize: String,
        zigTarget: String,
    ): String {
        val md = MessageDigest.getInstance("SHA-256")
        fun updateStr(s: String) {
            md.update(s.toByteArray(StandardCharsets.UTF_8))
            md.update(0.toByte())
        }
        updateStr("v3")
        updateStr(zigBin)
        updateStr(zigOptimize)
        updateStr(zigTarget)

        for (dir in listOf(sources.protoSrc, sources.decafRoot.resolve("src"))) {
            Files.walk(dir).use { stream ->
                stream
                    .filter { Files.isRegularFile(it) && it.toString().endsWith(".zig") }
                    .sorted()
                    .forEach { file ->
                        updateStr(dir.relativize(file).toString())
                        md.update(Files.readAllBytes(file))
                        md.update(0.toByte())
                    }
            }
        }
        return HexFormat.of().formatHex(md.digest()).substring(0, 32)
    }
}
