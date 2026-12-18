import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.1.20"
    `java-library`
    `maven-publish`
    signing
}

group = providers.gradleProperty("mavenGroup").getOrElse("org.lnpbp")
version = providers.gradleProperty("mavenVersion").getOrElse("0.2.0")
description = "Hedged deterministic SHA-256 Schnorr signatures, HMAC-SHA256 BIP-32 derivation, and MuSig2* (BIP-0327) multi-signatures over Decaf448 (RFC 9496)."

repositories {
    mavenCentral()
}

dependencies {
    api("io.cyphernet:decaf448:0.2.0")
    testImplementation(kotlin("test"))
}

java {
    sourceCompatibility = JavaVersion.VERSION_22
    targetCompatibility = JavaVersion.VERSION_22
    withSourcesJar()
    withJavadocJar()
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_22)
        allWarningsAsErrors.set(true)
    }
}

private data class TargetSpec(
    val dir: String,
    val zigTarget: String,
    val protoName: String,
    val pic: Boolean,
)

private val allZigTargets = listOf(
    TargetSpec("macos-aarch64", "aarch64-macos.14.0", "libschnorr448.dylib", true),
    TargetSpec("macos-x86_64", "x86_64-macos.14.0", "libschnorr448.dylib", true),
    TargetSpec("linux-x86_64", "x86_64-linux-gnu", "libschnorr448.so", true),
    TargetSpec("linux-aarch64", "aarch64-linux-gnu", "libschnorr448.so", true),
    TargetSpec("windows-x86_64", "x86_64-windows-gnu", "schnorr448.dll", false),
    TargetSpec("windows-aarch64", "aarch64-windows-gnu", "schnorr448.dll", false),
)

private fun hostZigTarget(): TargetSpec {
    val osName = System.getProperty("os.name").lowercase()
    val archName = System.getProperty("os.arch").lowercase()
    val osPart = when {
        osName.contains("mac") || osName.contains("darwin") -> "macos"
        osName.contains("linux") -> "linux"
        osName.contains("win") -> "windows"
        else -> error("Unsupported host OS: $osName")
    }
    val archPart = when (archName) {
        "aarch64", "arm64" -> "aarch64"
        "amd64", "x86_64" -> "x86_64"
        else -> error("Unsupported host CPU architecture: $archName")
    }
    return allZigTargets.first { it.dir == "$osPart-$archPart" }
}

val generatedNativesDir = layout.buildDirectory.dir("generated-native-resources")

fun buildZigTargets(targets: List<TargetSpec>, outBase: java.io.File, scratchDir: java.io.File) {
    val repoRoot = projectDir.parentFile
    val protoSrc = projectDir.resolve("zig/src").takeIf { it.resolve("c_api.zig").isFile }?.canonicalFile
        ?: repoRoot.resolve("src").canonicalFile
    val decafRoot = projectDir.resolve("zig/decaf448").takeIf { it.resolve("src/root.zig").isFile }?.canonicalFile
        ?: repoRoot.resolve("deps/decaf448.zig").canonicalFile

    val zigBin = System.getenv("ZIG")?.takeIf { it.isNotEmpty() } ?: "zig"
    val optimize = System.getenv("SCHNORR448_ZIG_OPTIMIZE")?.takeIf { it.isNotEmpty() } ?: "ReleaseFast"
    outBase.deleteRecursively()

    val localCache = scratchDir.resolve("local").apply { mkdirs() }
    val globalCache = scratchDir.resolve("global").apply { mkdirs() }

    val decafMod = decafRoot.resolve("src/root.zig").absolutePath
    val protoCApi = protoSrc.resolve("c_api.zig").absolutePath

    for (spec in targets) {
        val dir = outBase.resolve("org/lnpbp/schnorr448/native/${spec.dir}").apply { mkdirs() }
        val outFile = dir.resolve(spec.protoName)
        val depPerModFlags = mutableListOf("-O$optimize", "-fstrip", "-target", spec.zigTarget)
        if (spec.pic) depPerModFlags.add("-fPIC")

        val cmd = mutableListOf(
            zigBin,
            "build-lib",
            "-dynamic",
            "-O$optimize",
            "-fstrip",
            "-target",
            spec.zigTarget,
            "-femit-bin=${outFile.absolutePath}",
        )
        if (spec.pic) cmd.add("-fPIC")
        cmd.addAll(listOf("--dep", "decaf448", "-Mroot=$protoCApi") + depPerModFlags + listOf("-Mdecaf448=$decafMod"))

        val pb = ProcessBuilder(cmd)
        pb.environment()["ZIG_LOCAL_CACHE_DIR"] = localCache.absolutePath
        pb.environment()["ZIG_GLOBAL_CACHE_DIR"] = globalCache.absolutePath
        pb.inheritIO()
        val rc = pb.start().waitFor()
        check(rc == 0) { "zig build-lib failed with exit code $rc for ${spec.zigTarget}" }
    }
}

val compileZigNative by tasks.registering {
    outputs.dir(generatedNativesDir)
    doLast {
        buildZigTargets(listOf(hostZigTarget()), generatedNativesDir.get().asFile, temporaryDir.resolve("zig-cache"))
    }
}

val compileAllZigNatives by tasks.registering {
    outputs.dir(generatedNativesDir)
    doLast {
        buildZigTargets(allZigTargets, generatedNativesDir.get().asFile, temporaryDir.resolve("zig-cache"))
    }
}

sourceSets.main {
    resources.srcDir(generatedNativesDir)
}

tasks.named("processResources") {
    dependsOn(
        if (providers.gradleProperty("bundleAllNatives").isPresent) {
            compileAllZigNatives
        } else {
            compileZigNative
        }
    )
}

tasks.withType<Jar>().configureEach {
    from(projectDir.parentFile.resolve("LICENSE")) {
        into("META-INF")
    }
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "schnorr448"
            from(components["java"])
            pom {
                name.set("schnorr448")
                description.set(project.description)
                url.set("https://github.com/BP-WG/schnorr448")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                        distribution.set("repo")
                    }
                }
                developers {
                    developer {
                        id.set("dr-orlovsky")
                        name.set("Dr Maxim Orlovsky")
                        email.set("orlovsky@lnp-bp.org")
                        organization.set("LNP/BP Standards Association")
                        organizationUrl.set("https://lnp-bp.org")
                    }
                }
                scm {
                    connection.set("scm:git:git://github.com/BP-WG/schnorr448.git")
                    developerConnection.set("scm:git:ssh://git@github.com:BP-WG/schnorr448.git")
                    url.set("https://github.com/BP-WG/schnorr448")
                }
            }
        }
    }
    repositories {
        maven {
            name = "stagingDeploy"
            url = layout.buildDirectory.dir("staging-deploy").get().asFile.toURI()
        }
    }
}

signing {
    val signingKey = providers.gradleProperty("signingKey").orNull ?: System.getenv("SIGNING_KEY")
    val signingPassword = providers.gradleProperty("signingPassword").orNull ?: System.getenv("SIGNING_PASSWORD")
    val useGpgCmd = providers.gradleProperty("useGpgCmd").map { it.toBoolean() }.getOrElse(false)

    if (!signingKey.isNullOrBlank()) {
        useInMemoryPgpKeys(signingKey, signingPassword ?: "")
        sign(publishing.publications["mavenJava"])
    } else if (useGpgCmd || project.hasProperty("signing.gnupg.keyName") || project.hasProperty("signing.keyId")) {
        if (useGpgCmd) {
            useGpgCmd()
        }
        sign(publishing.publications["mavenJava"])
    }
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}
