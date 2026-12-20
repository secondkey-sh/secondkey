import Foundation

/// A pairing code: what the QR code holds that a Mac shows for
/// `sudo secondkey admin phone add NAME`.
///
///     secondkey-approve://pair?v=1&name=NAME&key=KEY&token=TOKEN&url=ADDRESS
///
/// `key` is the signer's channel key, which every call is sealed to from then on; `token` works
/// once, for ten minutes. A pairing by itself allows nothing: the person compares the phone's
/// code at the Mac, a passkey allows the phone's keys, and the Mac puts them on its own list.
///
/// A Mac that listens at the relay adds `&relay=ADDRESS&mailbox=NAME`: the second way to the
/// same signer, for a phone that cannot reach `url` (see `RelayWay`).
public struct Pairing: Equatable {
    public static let scheme = "secondkey-approve"

    public let name: String
    /// Where the phone reaches the Mac's front end.
    public let url: URL
    public let signerKey: Data
    public let token: Data
    /// The way through the relay, when the Mac listens there.
    public let relay: RelayWay?

    public init(link: String) throws {
        guard let parts = URLComponents(string: link.trimmingCharacters(in: .whitespacesAndNewlines)),
              parts.scheme == Pairing.scheme, parts.host == "pair" else {
            throw PhoneError.badPairingCode("This is not a SecondKey pairing code.")
        }
        var query: [String: String] = [:]
        for item in parts.queryItems ?? [] { query[item.name] = item.value ?? "" }
        guard query["v"] == "1" else {
            throw PhoneError.badPairingCode("This pairing code is from a newer SecondKey. Update the app.")
        }
        guard let key = Data(base64URL: query["key"] ?? ""), key.count == SealBox.publicKeySize,
              let token = Data(base64URL: query["token"] ?? ""), !token.isEmpty else {
            throw PhoneError.badPairingCode("This pairing code is damaged. Ask for a new one at the Mac.")
        }
        let name = query["name"] ?? ""
        guard name.range(of: "^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$", options: .regularExpression) != nil,
              let url = URL(string: query["url"] ?? ""), let scheme = url.scheme, ["https", "http"].contains(scheme),
              url.host?.isEmpty == false, url.user == nil, url.query == nil else {
            throw PhoneError.badPairingCode("This pairing code names no Mac to reach.")
        }
        self.name = name
        self.url = url
        self.signerKey = key
        self.token = token
        // Taken only whole and well-formed; a code without it still pairs.
        self.relay = RelayWay(relay: query["relay"] ?? "", mailbox: query["mailbox"] ?? "")
    }

    /// Where frames are posted.
    public var endpoint: URL { url.appendingPathComponent("v1/phone") }
}

/// The second way to a Mac's signer: the Mac's mailbox at the relay.
///
/// A phone that cannot reach the Mac's own address (no Tailscale on it, or Tailscale off) posts
/// the same sealed frames to `endpoint`. The Mac's front end keeps a connection open to the
/// relay, takes them from there and sends the sealed answers back the same way.
///
/// The relay carries bytes it cannot read. A frame is sealed to the signer's key and signed by
/// this phone's device key; an answer is sealed to a one-time key of this call. So the relay
/// can drop a call or answer with an error, which stops an approval, and it can do nothing
/// that causes one: `PhoneClient` takes no answer the signer did not seal for the call it
/// made. What the relay does learn is that this phone and a Mac talk, when, from which
/// addresses, and how long each frame is.
///
/// The Mac does not hold a call open there. Ask for the list with no `wait` and ask again
/// every few seconds while the app is on the screen.
public struct RelayWay: Equatable, Codable {
    /// The relay, such as https://relay.secondkey-sh.workers.dev.
    public let relay: URL
    /// The Mac's mailbox there: 32 lower-case hex letters.
    public let mailbox: String

    /// `nil` unless both are well-formed: the relay an https address with nothing after the
    /// host (plain http only on this machine, for tests), the mailbox exactly its 32 letters,
    /// since it goes into an address.
    public init?(relay: String, mailbox: String) {
        guard mailbox.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil,
              let parts = URLComponents(string: relay), let scheme = parts.scheme, let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              parts.path.isEmpty || parts.path == "/",
              scheme == "https" || (scheme == "http" && (host == "localhost" || host == "127.0.0.1")),
              let url = URL(string: scheme + "://" + host + (parts.port.map { ":\($0)" } ?? "")) else {
            return nil
        }
        self.relay = url
        self.mailbox = mailbox
    }

    /// Where frames are posted.
    public var endpoint: URL { relay.appendingPathComponent("v1/mailbox").appendingPathComponent(mailbox) }
}

extension Data {
    init?(base64URL text: String) {
        var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        self.init(base64Encoded: s)
    }
}
