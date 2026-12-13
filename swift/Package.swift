// swift-tools-version: 6.0

import Foundation
import PackageDescription

private func hostTarget(env: [String: String]) -> String {
    if let explicit = env["SCHNORR448_ZIG_TARGET"], !explicit.isEmpty {
        return explicit
    }
    #if os(macOS)
    #if arch(arm64)
    return "aarch64-macos.14.0"
    #elseif arch(x86_64)
    return "x86_64-macos.14.0"
    #else
    return ""
    #endif
    #else
    return ""
    #endif
}

private func fnv1a64Hex(_ s: String) -> String {
    var hash: UInt64 = 0xcbf2_9ce4_8422_2325
    for b in s.utf8 {
        hash ^= UInt64(b)
        hash &*= 0x0000_0100_0000_01b3
    }
    return String(hash, radix: 16)
}

let env = ProcessInfo.processInfo.environment
let optimize = env["SCHNORR448_ZIG_OPTIMIZE"] ?? "ReleaseFast"
let targetTriple = hostTarget(env: env)

let ffiPlugins: [Target.PluginUsage]
let linkerFlags: [String]

if let libDir = env["SCHNORR448_LIB_DIR"], !libDir.isEmpty {
    let decafDir = env["DECAF448_LIB_DIR"] ?? libDir
    linkerFlags = ["\(libDir)/libschnorr448.a", "\(decafDir)/libdecaf448.a"]
    ffiPlugins = []
} else {
    let keyHash = fnv1a64Hex("schnorr448-0.1.0|\(optimize)|\(targetTriple)")
    let outLibDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("schnorr448-swift-\(keyHash)").path
    linkerFlags = ["\(outLibDir)/libschnorr448.a", "\(outLibDir)/libdecaf448.a"]
    ffiPlugins = [.plugin(name: "ZigBuildPlugin")]
}

var testSwiftSettings: [SwiftSetting] = []
var testLinkerSettings: [LinkerSetting] = []
#if os(macOS)
if !(env["DEVELOPER_DIR"] ?? "").contains("Xcode.app") {
    testSwiftSettings.append(.unsafeFlags([
        "-plugin-path",
        "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing",
    ]))
    testLinkerSettings.append(.unsafeFlags([
        "-Xlinker", "-rpath",
        "-Xlinker", "/Library/Developer/CommandLineTools/Library/Developer/Frameworks",
    ]))
}
#endif

let package = Package(
    name: "Schnorr448",
    platforms: [
        .macOS(.v14),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9),
        .visionOS(.v1),
    ],
    products: [
        .library(name: "Schnorr448", targets: ["Schnorr448"]),
    ],
    targets: [
        .plugin(
            name: "ZigBuildPlugin",
            capability: .buildTool()
        ),
        .target(
            name: "_CSchnorr448",
            publicHeadersPath: "include"
        ),
        .target(
            name: "Schnorr448",
            dependencies: ["_CSchnorr448"],
            linkerSettings: [.unsafeFlags(linkerFlags)],
            plugins: ffiPlugins
        ),
        .testTarget(
            name: "Schnorr448Tests",
            dependencies: ["Schnorr448", "_CSchnorr448"],
            swiftSettings: testSwiftSettings,
            linkerSettings: testLinkerSettings
        ),
    ]
)
