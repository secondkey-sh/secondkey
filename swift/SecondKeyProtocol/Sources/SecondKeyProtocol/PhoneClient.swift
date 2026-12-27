import CryptoKit
import Foundation

/// The phone's calls to the signer, and the checks the app makes before Face ID signs.
///
/// What a phone can do is no more than a passkey can: read the unlocks that wait, approve one
/// on all the servers asked or fewer of them, for the time asked or a shorter one, and deny
/// one. It reads the keys and the Activity too (`Reading.swift`), to show them, and locks a key
/// with a tap and no Face ID (`Locking.swift`), which only takes access away. It starts no
/// unlock and changes nothing else. The signer checks every call, and the Mac that asked checks
/// every approval again against the request it made, so this code can refuse an unlock and
/// cannot cause one.
public struct PhoneClient {
    public let name: String
    public let signerKey: Data
    public let device: SigningKey
    /// Carries one sealed frame and returns the sealed answer: a POST to `Pairing.endpoint`, or
    /// to `RelayWay.endpoint` where the Mac cannot be reached. Send one frame one way only: the
    /// signer takes a frame once, and a second copy is refused as a replay.
    public var send: (Data) async throws -> Data
    /// The phone's clock. The signer takes calls within a minute of its own.
    public var now: () -> Date = { Date() }

    public init(name: String, signerKey: Data, device: SigningKey, send: @escaping (Data) async throws -> Data) {
        self.name = name
        self.signerKey = signerKey
        self.device = device
        self.send = send
    }

    struct Nothing: Codable {}

    func call<Out: Decodable>(_ op: String, _ body: (some Encodable)?, as type: Out.Type) async throws -> Out {
        let json = try body.map { try JSONEncoder().encode($0) }
        let sealed = try Channel.seal(phone: name, op: op, body: json, at: now(), signerKey: signerKey, device: device)
        return try sealed.open(try await send(sealed.frame)).body(type)
    }

    struct Enrol: Encodable {
        var token: Data
        var device_key: Data
        var public_key: Data
        var box_key: Data
        var signature: Data
    }

    /// Sends the phone's keys with the pairing code's one-time token. The approval key signs
    /// once here, over a text that approves nothing, to show the app can use the key it offers.
    public func enrol(token: Data, approval: SigningKey, box: BoxKey) async throws -> PhoneStatus {
        let text = Data(SHA256.hash(
            data: Data("secondkey-phone-enrol-v1\n\(name)\n".utf8) + approval.publicKey + box.publicKey + device.publicKey))
        let body = Enrol(
            token: token, device_key: device.publicKey, public_key: approval.publicKey, box_key: box.publicKey,
            signature: try approval.signature(for: text))
        let status = try await call("enrol", body, as: PhoneStatus.self)
        guard status.names(phoneCode(approvalKey: approval.publicKey, boxKey: box.publicKey)) else {
            throw PhoneError.otherKeys
        }
        return status
    }

    /// Whether a passkey has allowed this phone.
    public func status() async throws -> PhoneStatus {
        try await call("status", Nothing?.none, as: PhoneStatus.self)
    }

    struct ListAsk: Encodable {
        var have: String?
        var wait: Int?
    }

    /// The unlocks that wait. With `have` (the last list's name) and `wait` (up to 50 seconds)
    /// it answers when the list changes.
    public func list(have: String? = nil, wait: Int? = nil) async throws -> PhoneList {
        try await call("list", ListAsk(have: have, wait: wait), as: PhoneList.self)
    }

    struct Push: Encodable {
        var address: String?
        var env: String?
    }

    /// Says where Apple delivers a notification to the app on this phone: the device token as
    /// lower-case hex, and whether Apple's sandbox knows it (an app run from Xcode) or its
    /// production service (TestFlight and the App Store). `nil` stops notifications.
    ///
    /// The Mac's front end hands the address to the relay when an unlock waits. The relay is
    /// told nothing of the request and writes the notification's words itself, so the app must
    /// treat a notification as a reason to ask the Mac, never as a fact about a request.
    public func push(address: String?, sandbox: Bool) async throws {
        let body = Push(address: address, env: address == nil ? nil : (sandbox ? "sandbox" : "production"))
        _ = try await call("push", body, as: Nothing.self)
    }

    /// Unpairs this phone at the Mac.
    public func remove() async throws {
        _ = try await call("remove", Nothing?.none, as: Nothing.self)
    }

    struct ChallengeAsk: Encodable {
        var id: String
        var seconds: Int64?
        var hosts: [String]?
        var deny: Bool?
    }

    /// Asks what Face ID is to sign for the request on the screen, and takes the answer only if
    /// it is the text this phone writes itself for what it shows: the request's hash worked out
    /// again, the action, the time and the servers chosen. The signer's word for the text is
    /// not enough, since the text is all that a signature says.
    ///
    /// `servers`: approve on these only, which must be among `request.hosts`; `nil`, or every
    /// one of them, is all. A server the request does not name throws `notServersAsked` before
    /// anything is asked. A denial is for the whole request and takes none. A Mac whose
    /// SecondKey is from before a phone could choose servers throws `macTooOld`.
    public func challenge(for request: PhoneRequest, seconds: Int64? = nil, servers: [String]? = nil, deny: Bool = false) async throws -> CheckedChallenge {
        let time = deny ? request.seconds : (seconds ?? request.seconds)
        guard deny || request.mayApprove(for: time) else { throw PhoneError.notATimeOffered }
        if deny, let servers, !servers.isEmpty { throw PhoneError.notServersAsked }
        let only = deny ? nil : try request.fewer(servers)
        let ask = ChallengeAsk(id: request.id, seconds: (deny || time == request.seconds) ? nil : time, hosts: only, deny: deny ? true : nil)
        let got: WireChallenge
        do {
            got = try await call("challenge", ask, as: WireChallenge.self)
        } catch PhoneError.refused(status: 400, text: let text) where only != nil && text.contains("unknown field \"hosts\"") {
            // A signer from before refuses every field it does not know, and says which.
            throw PhoneError.macTooOld
        }
        let want = request.intent(deny: deny, seconds: time, only: only)
        guard got.intent == want, got.nonce.count == 32 else { throw PhoneError.notTheRequestShown }
        return CheckedChallenge(
            request: request, deny: deny, seconds: time, only: only, intent: want, nonce: got.nonce, ephemeral: deny ? nil : got.ephemeral)
    }

    /// Face ID: the approval key signs the checked text, and for a key kept only with passkeys
    /// the box key answers for this phone's copy of the half. What is sent is not that answer
    /// but the key worked out from it for the Mac and the SSH key of the request on the screen,
    /// which opens their copy and no other. It is locked to the request's one-time key, which is
    /// part of what was signed.
    public func decision(_ challenge: CheckedChallenge, approval: SigningKey, box: BoxKey) throws -> PhoneDecision {
        let signature = try approval.signature(for: challenge.message)
        var out = PhoneDecision(
            id: challenge.request.id,
            proof: Proof(intent: challenge.intent, nonce: challenge.nonce, local: LocalAssertion(public_key: approval.publicKey, signature: signature)))
        if let ephemeral = challenge.ephemeral, !ephemeral.isEmpty {
            let shared = try box.sharedSecret(with: ephemeral)
            let key = try SealBox.copyKey(shared: shared, ephemeral: ephemeral, boxKey: box.publicKey, info: challenge.request.halfInfo)
            out.answer_key = try SealBox.seal(to: challenge.request.recipient, info: challenge.request.answerKeyInfo, key)
        }
        return out
    }

    /// Sends a decision made from a checked challenge: an approval or a denial, as it says.
    ///
    /// A Mac whose SecondKey is from before `answer_key` cannot take an approval of a key kept
    /// only with passkeys. That throws `refused` with words for the person: what such a Mac
    /// could read opens more than the request shown, so it is never sent in its place.
    public func send(_ decision: PhoneDecision, deny: Bool) async throws {
        do {
            _ = try await call(deny ? "deny" : "approve", decision, as: Nothing.self)
        } catch PhoneError.refused(status: 400, text: let text) where text.contains("unknown field \"answer_key\"") {
            throw PhoneError.refused(status: 400, text: PhoneClient.updateTheMac)
        }
    }

    static let updateTheMac = "Update SecondKey on the Mac to approve this key here, or approve it with your passkey on the approval site. Nothing was unlocked."
}
