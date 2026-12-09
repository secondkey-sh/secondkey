// secondkey-enclave: the only part of SecondKey that talks to the Secure Enclave.
//
// It creates a P-256 key that cannot leave this Mac's chip and that the chip refuses to use
// without an application password, and it signs with such a key when given the password. It
// never shows a dialog: needing one is an error.
//
// One JSON request on standard input, one JSON reply on standard output. Secrets travel on
// standard input only, never in arguments.
//
//   {"op":"available"}                                  -> {"ok":true}
//   {"op":"create","password":B64}                      -> {"blob":B64,"public":B64}   (public: X9.63 point)
//   {"op":"sign","blob":B64,"password":B64,"data":B64}  -> {"signature":B64}           (r || s, 64 bytes, over SHA-256(data))
//   {"op":"create-box","password":B64}                  -> {"blob":B64,"public":B64}   (a key that only agrees, never signs)
//   {"op":"agree","blob":B64,"password":B64,"public":B64} -> {"shared":B64}            (x coordinate, 32 bytes)
//
// A box key is for a secret kept under an SSH key's password: something encrypted to its public
// half opens only with what the chip answers here, on this Mac, with that password.
//
// The blob is the key wrapped by the chip. It is useless on any other machine, and useless on
// this one without the password.
//
// Build: swiftc -O main.swift -o secondkey-enclave
import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct Failure: Error { let text: String }

func reply(_ obj: [String: Any]) -> Never {
    let data = try! JSONSerialization.data(withJSONObject: obj)
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write("\n".data(using: .utf8)!)
    exit(obj["error"] == nil ? 0 : 1)
}

func describe(_ e: Error) -> String {
    if let f = e as? Failure { return f.text }
    let n = e as NSError
    // CryptoTokenKit -3 is what the chip answers to a wrong application password.
    if n.domain == "CryptoTokenKit" && n.code == -3 { return "wrong unlock secret" }
    if n.domain == LAError.errorDomain && n.code == LAError.Code.notInteractive.rawValue {
        return "the key needs its unlock secret"
    }
    return "\(n.domain) \(n.code): \(n.localizedDescription)"
}

func context(_ password: Data) throws -> LAContext {
    let c = LAContext()
    c.interactionNotAllowed = true
    guard c.setCredential(password, type: .applicationPassword) else {
        throw Failure(text: "could not set the unlock secret")
    }
    return c
}

// passwordOnly is the rule for every key made here: the chip uses it with the password and
// nothing else. AfterFirstUnlock: usable with the screen locked. ThisDeviceOnly: never in a backup.
func passwordOnly() throws -> SecAccessControl {
    var err: Unmanaged<CFError>?
    guard
        let ac = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            [.privateKeyUsage, .applicationPassword], &err)
    else { throw err!.takeRetainedValue() as Error }
    return ac
}

func field(_ req: [String: Any], _ name: String) throws -> Data {
    guard let s = req[name] as? String, let d = Data(base64Encoded: s), !d.isEmpty else {
        throw Failure(text: "missing or bad field \"\(name)\"")
    }
    return d
}

do {
    let input = FileHandle.standardInput.readDataToEndOfFile()
    guard let req = try JSONSerialization.jsonObject(with: input) as? [String: Any],
        let op = req["op"] as? String
    else { throw Failure(text: "bad request") }

    guard SecureEnclave.isAvailable else { throw Failure(text: "this Mac has no Secure Enclave") }

    switch op {
    case "available":
        reply(["ok": true])

    case "create":
        let key = try SecureEnclave.P256.Signing.PrivateKey(
            accessControl: try passwordOnly(), authenticationContext: try context(try field(req, "password")))
        reply([
            "blob": key.dataRepresentation.base64EncodedString(),
            "public": key.publicKey.x963Representation.base64EncodedString(),
        ])

    case "sign":
        let key = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: try field(req, "blob"),
            authenticationContext: try context(try field(req, "password")))
        let sig = try key.signature(for: try field(req, "data"))
        reply(["signature": sig.rawRepresentation.base64EncodedString()])

    case "create-box":
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            accessControl: try passwordOnly(), authenticationContext: try context(try field(req, "password")))
        reply([
            "blob": key.dataRepresentation.base64EncodedString(),
            "public": key.publicKey.x963Representation.base64EncodedString(),
        ])

    case "agree":
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: try field(req, "blob"),
            authenticationContext: try context(try field(req, "password")))
        let shared = try key.sharedSecretFromKeyAgreement(
            with: try P256.KeyAgreement.PublicKey(x963Representation: try field(req, "public")))
        reply(["shared": shared.withUnsafeBytes { Data($0) }.base64EncodedString()])

    default:
        throw Failure(text: "unknown op \"\(op)\"")
    }
} catch {
    reply(["error": describe(error)])
}
