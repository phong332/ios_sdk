// swift-tools-version: 5.9
// Reconstructed Swift Package for BDSDK (Layer 1) + Statically Embedded SKYSDK (Layer 2) [M]
// Target Binary Identity: ios-arm64/BDSDK.framework/BDSDK (SHA-256: b8c6bdea7ce3a57d6a670804d0a0e8ed0f5998ba2ce81db17208047b6192bde4)

import PackageDescription

let package = Package(
    name: "BDSDKReconstructed",
    platforms: [
        .iOS(.v12) // Matches Mach-O LC_BUILD_VERSION minos = 12.0 [M]
    ],
    products: [
        .library(
            name: "BDSDK",
            targets: ["BDSDK"]
        ),
        .library(
            name: "SKYSDK",
            targets: ["SKYSDK"]
        ),
    ],
    targets: [
        // Objective-C dynamic runtime bridge (0x004000..0x0045e0) [M]
        .target(
            name: "BDSDKObjC",
            path: "BDSDKObjC",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedFramework("Foundation"),
                .linkedFramework("UIKit"),
            ]
        ),
        // Layer 2: Embedded SKYSDK / WebAdAss-1.1.0-ios15 (0x010320..0x0745bc) [M]
        .target(
            name: "SKYSDK",
            path: "SKYSDK",
            linkerSettings: [
                .linkedFramework("Foundation"),
                .linkedFramework("UIKit"),
                .linkedFramework("WebKit"),
                .linkedFramework("Network"),
                .linkedFramework("AdSupport"),
                .linkedFramework("AppTrackingTransparency"),
            ]
        ),
        // Layer 1: Public BDSDK Wrapper (0x0045e0..0x010320) [M]
        .target(
            name: "BDSDK",
            dependencies: ["BDSDKObjC", "SKYSDK"],
            path: "BDSDK",
            exclude: [
                "SKYSDKRuntimeInvoker.h",
                "SKYSDKRuntimeInvoker.m",
            ],
            linkerSettings: [
                .linkedFramework("Foundation"),
                .linkedFramework("UIKit"),
                .linkedFramework("WebKit"),
            ]
        ),
    ]
)
