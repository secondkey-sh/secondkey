import CryptoKit
import Foundation

/// A short secret encrypted to an X25519 public key, as `internal/sealbox` makes it.
///
/// A box is: one-time public key (32 bytes) || AES-256-GCM ciphertext and tag. The key comes
/// from HKDF-SHA256 over the X25519 shared secret, salted with both public keys. `info` names
/// what the box is for and is authenticated, so a box made for one purpose does not open as
/// another. The key is used once, so the nonce is fixed.
public enum SealBox {
    public static let publicKeySize = 32
    /// The size of an uncompressed P-256 public key, which starts a copy of a key's half.
    public static let p256KeySize = 65

    public enum Failure: Error {
        case badRecipient
        case doesNotOpen
    }

    static func key(shared: SharedSecret, ephemeral: Data, recipient: Data, info: String) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: ephemeral + recipient,
            sharedInfo: Data(("secondkey-sealbox-v1\n" + info).utf8), outputByteCount: 32)
    }

    /// What opens a copy of a key's half that a Mac locked to this phone's box key, and no other
    /// copy (`sealbox.P256BoxKey`): made of the chip's shared secret with the copy's one-time
    /// key, for what the copy is for. This is what leaves the phone, never the shared secret,
    /// which opens whatever copy the one-time key was taken from.
    static func copyKey(shared: Data, ephemeral: Data, boxKey: Data, info: String) throws -> Data {
        guard shared.count == 32, ephemeral.count == p256KeySize, boxKey.count == p256KeySize else { throw Failure.doesNotOpen }
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: shared), salt: ephemeral + boxKey,
            info: Data(("secondkey-sealbox-v1\np256\n" + info).utf8), outputByteCount: 32)
        return key.withUnsafeBytes { Data($0) }
    }

    static let nonce = try! AES.GCM.Nonce(data: Data(count: 12))

    /// Encrypts `message` to `recipient`, an X25519 public key.
    public static func seal(to recipient: Data, info: String, _ message: Data) throws -> Data {
        guard recipient.count == publicKeySize,
              let to = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: recipient) else {
            throw Failure.badRecipient
        }
        let once = Curve25519.KeyAgreement.PrivateKey()
        let ephemeral = once.publicKey.rawRepresentation
        guard let shared = try? once.sharedSecretFromKeyAgreement(with: to) else { throw Failure.badRecipient }
        let sealed = try AES.GCM.seal(
            message, using: key(shared: shared, ephemeral: ephemeral, recipient: recipient, info: info),
            nonce: nonce, authenticating: Data(info.utf8))
        return ephemeral + sealed.ciphertext + sealed.tag
    }

    /// Opens a box made for `key` with the same `info`.
    public static func open(with key: Curve25519.KeyAgreement.PrivateKey, info: String, _ box: Data) throws -> Data {
        let box = Data(box)
        guard box.count >= publicKeySize + 16,
              let ephemeral = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: box.prefix(publicKeySize)),
              let shared = try? key.sharedSecretFromKeyAgreement(with: ephemeral) else {
            throw Failure.doesNotOpen
        }
        let derived = self.key(
            shared: shared, ephemeral: Data(box.prefix(publicKeySize)),
            recipient: key.publicKey.rawRepresentation, info: info)
        let body = box.dropFirst(publicKeySize)
        guard let sealed = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: body.dropLast(16), tag: body.suffix(16)),
              let message = try? AES.GCM.open(sealed, using: derived, authenticating: Data(info.utf8)) else {
            throw Failure.doesNotOpen
        }
        return message
    }
}
