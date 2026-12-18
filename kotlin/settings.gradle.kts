rootProject.name = "schnorr448"

val localDecafKotlin = file("../deps/decaf448.zig/kotlin")
if (localDecafKotlin.resolve("build.gradle.kts").isFile) {
    includeBuild(localDecafKotlin)
}
