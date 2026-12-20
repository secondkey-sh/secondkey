import CryptoKit
import Foundation

/// One sealed call of a phone to the signer and its sealed answer, as `internal/channel` reads
/// and writes them.
///
/// Whatever carries the frames (the Mac's front end, a tunnel, a relay) can read neither and
/// can make neither. A call is sealed to the signer's channel key, which the phone learned from
/// the pairing code scanned at the Mac. Inside it are the call, signed by the phone's device
/// key, and a one-time key for the answer. The answer is sealed to that key: only the signer
/// could read it out of the call, so an answer that opens came from the signer.
public enum Channel {
    static let requestInfo = "secondkey-phone-v1\nrequest"
    static let replyInfo = "secondkey-phone-v1\nreply\n"
    /// The longest frame either side takes.
    public static let maxFrame = 64 * 1024

    struct Request: Encodable {
        var phone: String
        var op: String
        var body: Data?
        var ts: Int64
        var nonce: String
        var reply: Data
        var sig: Data = Data()

        /// What the device key signs: every part of the call, the answer's key too, each
        /// written as its length and then its bytes.
        var signingBytes: Data {
            var out = Data("secondkey-phone-v1\n".utf8)
            func part(_ p: Data) {
                out += Data("\(p.count):".utf8)
                out += p
                out.append(0x0a)
            }
            part(Data(phone.utf8))
            part(Data(op.utf8))
            part(Data(SHA256.hash(data: body ?? Data())))
            part(Data(String(ts).utf8))
            part(Data(nonce.utf8))
            part(reply)
            return out
        }
    }

    /// A call on its way: the frame to send, and what opens its answer and no other.
    public struct Sealed {
        public let frame: Data
        let replyKey: Curve25519.KeyAgreement.PrivateKey
        let nonce: String

        /// Opens the answer to this call. An answer that does not open did not come from the
        /// signer this phone is paired with, whatever it says.
        public func open(_ answer: Data) throws -> Answer {
            guard answer.count <= Channel.maxFrame,
                  let plain = try? SealBox.open(with: replyKey, info: Channel.replyInfo + nonce, answer),
                  let status = try? JSONDecoder().decode(Status.self, from: plain) else {
                throw PhoneError.notTheSigner
            }
            return Answer(status: status.status, json: plain)
        }
    }

    struct Status: Decodable { var status: Int }
    struct Body<T: Decodable>: Decodable { var body: T }
    struct Refusal: Decodable { var error: String? }

    /// The signer's answer: a status as HTTP numbers them, and the answer itself.
    public struct Answer {
        public let status: Int
        let json: Data

        /// The answer's body, or the signer's refusal in its own words.
        public func body<T: Decodable>(_ type: T.Type) throws -> T {
            guard status == 200 else {
                let text = (try? JSONDecoder().decode(Body<Refusal>.self, from: json))?.body.error
                throw PhoneError.refused(status: status, text: text ?? "the Mac refused, and did not say why")
            }
            return try JSONDecoder().decode(Body<T>.self, from: json).body
        }
    }

    /// Signs one call with the device key and seals it to the signer's channel key.
    public static func seal(
        phone: String, op: String, body: Data?, at time: Date, signerKey: Data, device: SigningKey
    ) throws -> Sealed {
        let replyKey = Curve25519.KeyAgreement.PrivateKey()
        var generator = SystemRandomNumberGenerator()
        let nonce = (0..<16).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max, using: &generator)) }.joined()
        var request = Request(
            phone: phone, op: op, body: (body?.isEmpty ?? true) ? nil : body,
            ts: Int64(time.timeIntervalSince1970), nonce: nonce, reply: replyKey.publicKey.rawRepresentation)
        request.sig = try device.signature(for: request.signingBytes)
        let frame = try SealBox.seal(to: signerKey, info: requestInfo, JSONEncoder().encode(request))
        return Sealed(frame: frame, replyKey: replyKey, nonce: nonce)
    }
}
