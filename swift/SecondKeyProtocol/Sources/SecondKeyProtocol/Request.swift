import CryptoKit
import Foundation

/// All a phone is sent of a waiting request: the facts its hash covers, and nothing else.
///
/// The app shows these and only these as the request. Before Face ID signs, it works the hash
/// out again from them (`hash`) and takes a text to sign only if it is the one it would write
/// itself (`intent`). A test in the open repository fails when the signer sends a phone a field
/// that the hash does not cover.
public struct PhoneRequest: Codable, Equatable, Identifiable {
    public var id: String
    /// The Mac that asked.
    public var agent: String
    /// The servers the unlock is for.
    public var hosts: [String]
    /// The users it may log in as, as the signed text writes them.
    public var user: String
    public var mode: String
    public var command: String
    public var `repeat`: Bool
    /// How long was asked, in seconds.
    public var seconds: Int64
    /// The reason the agent gave. It is the agent's claim, and is shown as one.
    public var reason: String
    /// When it was asked: nanoseconds since 1970, as the hash takes it.
    public var created: Int64
    public var key: String
    public var fingerprint: String
    /// The one-time key the key's half is released to. Part of what is signed.
    public var recipient: Data
    /// Which programs on the Mac may use the key once unlocked: session, app or any.
    public var scope: String
    /// The program the Mac tied the unlock to, in words.
    public var program: String

    enum CodingKeys: String, CodingKey {
        case id, agent, hosts, user, mode, command, `repeat`, seconds, reason, created, key, fingerprint, recipient, scope, program
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        agent = try c.decode(String.self, forKey: .agent)
        hosts = try c.decodeIfPresent([String].self, forKey: .hosts) ?? []
        user = try c.decodeIfPresent(String.self, forKey: .user) ?? ""
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? ""
        command = try c.decodeIfPresent(String.self, forKey: .command) ?? ""
        `repeat` = try c.decodeIfPresent(Bool.self, forKey: .repeat) ?? false
        seconds = try c.decode(Int64.self, forKey: .seconds)
        reason = try c.decodeIfPresent(String.self, forKey: .reason) ?? ""
        created = try c.decode(Int64.self, forKey: .created)
        key = try c.decodeIfPresent(String.self, forKey: .key) ?? ""
        fingerprint = try c.decodeIfPresent(String.self, forKey: .fingerprint) ?? ""
        recipient = try c.decodeIfPresent(Data.self, forKey: .recipient) ?? Data()
        scope = try c.decodeIfPresent(String.self, forKey: .scope) ?? ""
        program = try c.decodeIfPresent(String.self, forKey: .program) ?? ""
    }

    /// The hash an approval names: `wire.RequestHash`. Every fact is written as its length and
    /// then its bytes, so no text in one (a reason, a command) can pass for another.
    public var hash: Data {
        var h = SHA256()
        func field(_ b: Data) {
            h.update(data: Data("\(b.count):".utf8))
            h.update(data: b)
            h.update(data: Data([0x0a]))
        }
        func text(_ s: String) { field(Data(s.utf8)) }
        h.update(data: Data("secondkey-request-v2\n".utf8))
        text(id)
        text(agent)
        text(String(hosts.count))
        hosts.forEach(text)
        text(user)
        text(mode)
        text(command)
        text(`repeat` ? "true" : "false")
        text(String(seconds))
        text(reason)
        text(String(created))
        text(key)
        text(fingerprint)
        field(recipient)
        if !scope.isEmpty {
            text(scope)
            text(program)
        }
        return Data(h.finalize())
    }

    /// The standard shorter times, in seconds, as a Mac of now takes them (`wire.ShorterSteps`).
    public static let steps: [Int64] = [15, 30, 60, 120, 240, 480, 720, 1440].map { Int64($0) * 60 }
    /// The ones a Mac from before the list said any takes: eight hours at most.
    public static let stepsBefore: [Int64] = [15, 30, 60, 120, 240, 480].map { Int64($0) * 60 }

    /// The times to offer for this request: the time asked first, then up to three of the
    /// shorter ones the Mac takes, longest first. Never a longer one. (`wire.ShorterTimes`)
    ///
    /// `among`: the times the Mac's list named (`PhoneList.times`). None, from a Mac from
    /// before: the ones every Mac takes, so that nothing is offered that it would refuse.
    public func times(among steps: [Int64]?) -> [Int64] {
        var out = [seconds]
        let known = (steps ?? []).filter { Self.steps.contains($0) }
        for step in (known.isEmpty ? Self.stepsBefore : known).sorted().reversed() where step < seconds && out.count < 4 {
            out.append(step)
        }
        return out
    }

    /// The times every Mac takes for this request: `times(among: nil)`.
    public var times: [Int64] { times(among: nil) }

    /// Whether an approval of this request may be for `time`: the time asked, or a standard
    /// step below it (`wire.MayApproveFor`). Whether this Mac takes that step is its to say.
    public func mayApprove(for time: Int64) -> Bool {
        time > 0 && (time == seconds || (time < seconds && Self.steps.contains(time)))
    }

    /// The servers an approval is for, out of those asked (`wire.FewerServers`): `nil` for all
    /// of them, which is what `nil`, an empty choice or every one of them means. Otherwise the
    /// ones chosen, each once, in the order the signed text writes them: by their bytes, as Go
    /// sorts. A server this request does not name is refused, never dropped.
    public func fewer(_ chosen: [String]?) throws -> [String]? {
        guard let chosen, !chosen.isEmpty else { return nil }
        var only: [String] = []
        for h in chosen.sorted(by: { $0.utf8.lexicographicallyPrecedes($1.utf8) }) where only.last != h {
            guard hosts.contains(h) else { throw PhoneError.notServersAsked }
            only.append(h)
        }
        return only.count == hosts.count ? nil : only
    }

    /// The text Face ID signs to approve this request for `seconds`, or to deny it: the same
    /// text a passkey signs (`wire.ApproveIntent`). `only`: fewer servers than were asked, as
    /// `fewer` gives them; `nil` for all.
    public func intent(deny: Bool = false, seconds: Int64? = nil, only: [String]? = nil) -> String {
        let hex = hash.map { String(format: "%02x", $0) }.joined()
        var text = "secondkey-intent-v1\n\(deny ? "deny" : "approve")\n\(id)\n\(hex)\n\(seconds ?? self.seconds)"
        if let only, !only.isEmpty {
            text += "\nonly\n" + only.joined(separator: ",")
        }
        return text
    }

    /// What this phone's copy of the key's half is locked for (`wire.TouchIDHalfInfo`).
    var halfInfo: String { "touch-id-half\n\(agent)\n\(key)" }

    /// What the key that opens this phone's copy is for, on its way: the Mac that asked, the key
    /// and this request (`wire.AnswerKeyInfo`).
    var answerKeyInfo: String { "touch-id-answer-key\n\(agent)\n\(key)\n\(id)" }
}

/// One waiting request as a phone is told of it. `ready`: the Mac can release the key's half
/// on this phone's Face ID now; otherwise `why` says what is missing, in the signer's fixed
/// words. Neither is part of what an approval is for.
public struct PhoneWaiting: Decodable, Equatable, Identifiable {
    public var request: PhoneRequest
    public var ready: Bool
    public var why: String?
    public var id: String { request.id }
}

/// One of a list that is decoded by itself: one that has a shape this version does not know
/// is left out and counted, and does not take the rest of the answer with it.
struct Lossy<T: Decodable>: Decodable {
    let value: T?
    init(from decoder: Decoder) throws { value = try? T(from: decoder) }
}

/// The answer to "list". `have` names the list, to wait for a change of it.
public struct PhoneList: Decodable, Equatable {
    public var requests: [PhoneWaiting]
    /// How many requests of the answer this version could not read, and so does not show: from
    /// a newer SecondKey on the Mac. The app says so, and that the approval site shows them.
    public var unread: Int
    public var have: String
    /// How many new keys wait to be confirmed on the approval site. A number, nothing of a key:
    /// the app confirms none, it only leads there.
    public var keysWaiting: Int
    /// How many requests wait that only the approval site can answer: certificate requests,
    /// which need a passkey. A number, nothing of a request: the app only leads there.
    public var siteRequests: Int
    /// How many logins without an unlock stand that nobody has dismissed. A number, nothing of
    /// a login: the app only leads to the approval site, where they are shown.
    public var findings: Int
    /// The `have` of the keys as they are now (`PhoneKeys.have`), and part of this list's own
    /// `have`: an app that waits on the list hears that the keys changed too, and then calls
    /// `keys()` with no wait. Empty from a Mac from before, and for a phone no passkey allowed.
    public var keysHave: String
    /// The standard shorter times this Mac takes, in seconds, for `PhoneRequest.times(among:)`.
    /// Empty from a Mac from before, which takes eight hours at most as a shorter time.
    public var times: [Int64]

    enum CodingKeys: String, CodingKey {
        case requests, have, findings, times
        case keysWaiting = "keys_waiting"
        case siteRequests = "site_requests"
        case keysHave = "keys_have"
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let all = try c.decodeIfPresent([Lossy<PhoneWaiting>].self, forKey: .requests) ?? []
        requests = all.compactMap(\.value)
        unread = all.count - requests.count
        have = try c.decodeIfPresent(String.self, forKey: .have) ?? ""
        keysWaiting = try c.decodeIfPresent(Int.self, forKey: .keysWaiting) ?? 0
        siteRequests = try c.decodeIfPresent(Int.self, forKey: .siteRequests) ?? 0
        findings = try c.decodeIfPresent(Int.self, forKey: .findings) ?? 0
        keysHave = try c.decodeIfPresent(String.self, forKey: .keysHave) ?? ""
        times = try c.decodeIfPresent([Int64].self, forKey: .times) ?? []
    }
}

/// The phone as the signer has it. `allowed`: a passkey allowed its keys.
///
/// `relay` and `mailbox`: the way through the relay as the Mac has it now, absent when the Mac
/// does not listen there. The answer is sealed, so this is the signer's word. Keep `way` each
/// time a status arrives, in place of what the pairing code said: a phone paired before there
/// were mailboxes learns of it so, and a way that was turned off at the Mac is dropped.
public struct PhoneStatus: Decodable, Equatable {
    public var name: String
    /// The first three groups of this phone's code, which is all a Mac from before knows. Do not
    /// show it: show `phoneCode`, worked out here.
    public var code: String
    /// The whole code, from a Mac of now.
    public var fullCode: String?
    public var allowed: Bool
    public var relay: String?
    public var mailbox: String?

    enum CodingKeys: String, CodingKey {
        case name, code, allowed, relay, mailbox
        case fullCode = "full_code"
    }

    /// Whether the Mac has the keys this code is of, as far as it says.
    func names(_ whole: String) -> Bool {
        if let fullCode { return fullCode == whole }
        return code == whole || code == shortCode(whole)
    }

    /// The way through the relay, if the Mac named one that is well-formed.
    public var way: RelayWay? { RelayWay(relay: relay ?? "", mailbox: mailbox ?? "") }
}

/// What the signer asks Face ID to sign, as it arrives. The app never signs one of these as it
/// comes: `PhoneClient.challenge` checks it against the request shown first.
struct WireChallenge: Decodable {
    var intent: String
    var nonce: Data
    var expires: String?
    var ephemeral: Data?
}

/// A text to sign that was checked against the request on the screen. Only
/// `PhoneClient.challenge` makes one, so nothing unchecked reaches Face ID.
public struct CheckedChallenge {
    public let request: PhoneRequest
    public let deny: Bool
    /// The time the approval is for, in seconds.
    public let seconds: Int64
    /// The servers the approval is for, when fewer than the request asked; `nil` for all of
    /// them. Show these as what is approved: they are in the signed text.
    public let only: [String]?
    public let intent: String
    let nonce: Data
    let ephemeral: Data?

    /// What the approval key signs: SHA-256 of the nonce and the text (`wire.Challenge`). The
    /// key hashes it once more, as every signature does.
    public var message: Data { Data(SHA256.hash(data: nonce + Data(intent.utf8))) }
}

struct LocalAssertion: Encodable {
    var public_key: Data
    var signature: Data
}

struct Proof: Encodable {
    var intent: String
    var nonce: Data
    var local: LocalAssertion
}

/// An approval or a denial ready to send: Face ID's signature, and for a key kept only with
/// passkeys what opens this phone's copy, locked to the request's one-time key so that only the
/// Mac that asked can use it.
public struct PhoneDecision: Encodable {
    var id: String
    var proof: Proof
    var answer_key: Data?
}
