// swift-tools-version:5.9
import PackageDescription

// What the SecondKey iPhone app speaks and signs. The app itself is closed source; this part
// of it is open, so that anybody can read what an approval with Face ID is made of, and a test
// in the open repository runs it against the signer (internal/signer/swift_test.go).
//
// It has no dependency, no networking and no use of the chip: the app brings its transport and
// its Secure Enclave keys.
let package = Package(
    name: "SecondKeyProtocol",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "SecondKeyProtocol", targets: ["SecondKeyProtocol"])],
    targets: [
        .target(name: "SecondKeyProtocol"),
        .executableTarget(name: "phone-interop", dependencies: ["SecondKeyProtocol"]),
    ]
)
