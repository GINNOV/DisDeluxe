// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "DisDeluxe",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(
            name: "DisDeluxeCore",
            targets: ["DisDeluxeCore"]
        ),
        .executable(
            name: "disdeluxe",
            targets: ["disdeluxe"]
        )
    ],
    targets: [
        .target(
            name: "DisDeluxeCore",
            path: "Sources/DisDeluxeCore"
        ),
        .executableTarget(
            name: "disdeluxe",
            dependencies: ["DisDeluxeCore"],
            path: "Sources/disdeluxe"
        ),
        .testTarget(
            name: "DisDeluxeCoreTests",
            dependencies: ["DisDeluxeCore"],
            path: "Tests/DisDeluxeCoreTests"
        )
    ]
)
