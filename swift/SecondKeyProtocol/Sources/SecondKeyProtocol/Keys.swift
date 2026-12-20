import CryptoKit
import Foundation

/// A P-256 key that signs. In the app it is a Secure Enclave key: the device key needs no
/// face and signs the phone's calls; the approval key signs only after Face ID.
///
/// `signature(for:)` is ECDSA over SHA-256 of the message, in DER, as
/// `SecureEnclave.P256.Signing.PrivateKey.signature(for:)` gives it. `publicKey` is the
/// uncompressed point (65 bytes), its `x963Representation`.
public protocol SigningKey {
    var publicKey: Data { get }
    func signature(for message: Data) throws -> Data
}

/// The P-256 key a Mac locks this phone's copies of halves to. In the app it is a Secure
/// Enclave key behind Face ID. It never leaves the chip: all the chip gives is the shared
/// secret of one exchange (the x coordinate, 32 bytes).
public protocol BoxKey {
    var publicKey: Data { get }
    func sharedSecret(with ephemeral: Data) throws -> Data
}

public enum PhoneError: Error, Equatable {
    /// The signer said no. `text` is its own words, for the person.
    case refused(status: Int, text: String)
    /// An answer that was not sealed by the signer this phone is paired with.
    case notTheSigner
    /// The Mac asked for a signature over another text than the one for the request shown.
    /// Nothing was signed.
    case notTheRequestShown
    /// Not a time this request can be approved for.
    case notATimeOffered
    /// A choice of servers that are not among the request's own. Nothing was asked or signed.
    case notServersAsked
    /// The Mac's SecondKey is from before a phone could approve fewer servers: say "Update
    /// SecondKey on the Mac to approve fewer servers here", and offer all of them, or the
    /// approval site. Nothing was signed.
    case macTooOld
    /// The Mac's SecondKey is from before a phone could read the keys and the Activity: say
    /// "Update SecondKey on the Mac to see its keys here", and lead to the approval site, which
    /// shows them. Waiting requests are read and approved as before.
    case macTooOldToRead
    /// The Mac's SecondKey is from before a phone could lock a key: say "Update SecondKey on the
    /// Mac to lock keys here", and lead to the approval site, where the key's card locks it, or
    /// to `secondkey lock NAME` at the Mac. Nothing was locked.
    case macTooOldToLock
    /// A key or a Mac to read of that is not a name. Nothing was asked.
    case notAName
    /// Not a pairing code, with why.
    case badPairingCode(String)
    /// The Mac has other keys for this phone than the ones it sent.
    case otherKeys
}

/// The code a person compares between the app, the Mac's terminal and the Passkeys page: the
/// approval key and the box key, named as one.
public func phoneCode(approvalKey: Data, boxKey: Data) -> String {
    let hash = SHA256.hash(data: approvalKey + boxKey)
    let hex = hash.prefix(6).map { String(format: "%02x", $0) }.joined()
    let a = hex.startIndex, b = hex.index(a, offsetBy: 4), c = hex.index(b, offsetBy: 4)
    return "\(hex[a..<b])-\(hex[b..<c])-\(hex[c...])"
}
