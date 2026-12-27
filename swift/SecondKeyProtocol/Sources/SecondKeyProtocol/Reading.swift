import Foundation

// What the phone reads beside the unlocks that wait: the keys and the Activity, as the approval
// site shows them (`internal/wire/phonekeys.go`). The device key reads, with no face. Nothing
// here is part of an approval: the app approves a request from `PhoneRequest`, which the
// request hash covers, and never from these. They are names and states only, never an address,
// a host key or a fingerprint, and the broker's word: a broker that was taken over can show a
// wrong state or a wrong history, as it can on the approval site.

/// The shapes of names, as `internal/wire/valid.go` has them. The app shows no key whose names
/// do not have them.
enum Shape {
    static func name(_ s: String) -> Bool { matches(s, "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$") }
    static func user(_ s: String) -> Bool { matches(s, "^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$") }
    /// What a person called their Mac: one line of at most 40 characters, no control
    /// character, no space at either end (`wire.ValidDisplayName`).
    static func label(_ s: String) -> Bool {
        !s.isEmpty && s.unicodeScalars.count <= 40 && s.trimmingCharacters(in: .whitespaces) == s
            && !s.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) }
    }
    static func matches(_ s: String, _ pattern: String) -> Bool {
        guard let r = s.range(of: pattern, options: .regularExpression) else { return false }
        return r == s.startIndex..<s.endIndex
    }
}

/// One key, as the broker tells the phone of it. Times are seconds since 1970, 0 for none.
public struct PhoneKey: Decodable, Equatable, Identifiable {
    /// The Mac that has the key, by its name at the broker.
    public var agent: String
    public var name: String
    /// The key's servers, by name, and the users it logs in as.
    public var hosts: [String]
    public var users: [String]
    /// "missing" (not made on the Mac yet), "unconfirmed" (made, and waits for a passkey on the
    /// approval site: the phone confirms no key, and is told no code to compare) or "ready".
    public var status: String
    /// Who keeps the broker's half: "signer" or "passkeys"; empty for a key not made.
    public var kept: String
    /// Face ID on this phone can approve an unlock of it. For a key kept only with passkeys,
    /// only once this phone holds its copy (`secondkey phone ready` on the Mac).
    public var canApprove: Bool
    /// The Mac that has it asked the broker moments ago.
    public var online: Bool
    /// Unlocked, and of the unlock that lasts longest: when it ends, who approved it, and its
    /// servers when fewer than all (`limited`, empty for all). `programs`: what every live
    /// unlock is for ("any program" for one tied to none). Locking ends them all.
    public var unlocked: Bool
    public var ends: Int64
    public var by: String
    public var limited: [String]
    public var programs: [String]
    /// An unlock was started on the approval site, and the Mac has not taken it up yet.
    public var opened: Bool
    /// When it was last unlocked, now or before.
    public var lastUnlocked: Int64

    public var id: String { agent + "/" + name }

    enum CodingKeys: String, CodingKey {
        case agent, name, hosts, users, status, kept, online, unlocked, ends, by, limited, programs, opened
        case canApprove = "can_approve"
        case lastUnlocked = "last_unlocked"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        agent = try c.decode(String.self, forKey: .agent)
        name = try c.decode(String.self, forKey: .name)
        hosts = try c.decodeIfPresent([String].self, forKey: .hosts) ?? []
        users = try c.decodeIfPresent([String].self, forKey: .users) ?? []
        status = try c.decodeIfPresent(String.self, forKey: .status) ?? ""
        kept = try c.decodeIfPresent(String.self, forKey: .kept) ?? ""
        canApprove = try c.decodeIfPresent(Bool.self, forKey: .canApprove) ?? false
        online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
        unlocked = try c.decodeIfPresent(Bool.self, forKey: .unlocked) ?? false
        ends = try c.decodeIfPresent(Int64.self, forKey: .ends) ?? 0
        by = try c.decodeIfPresent(String.self, forKey: .by) ?? ""
        limited = try c.decodeIfPresent([String].self, forKey: .limited) ?? []
        programs = try c.decodeIfPresent([String].self, forKey: .programs) ?? []
        opened = try c.decodeIfPresent(Bool.self, forKey: .opened) ?? false
        lastUnlocked = try c.decodeIfPresent(Int64.self, forKey: .lastUnlocked) ?? 0
    }

    /// Whether its names have the shapes they must (`wire.ValidPhoneKey`). A check of shape
    /// only: the broker can still tell of a wrong state.
    var wellFormed: Bool {
        Shape.name(agent) && Shape.name(name) && ["missing", "unconfirmed", "ready"].contains(status)
            && ["", "signer", "passkeys"].contains(kept) && ends >= 0 && lastUnlocked >= 0
            && (hosts + limited).allSatisfy(Shape.name) && users.allSatisfy(Shape.user)
    }
}

/// The answer to "keys": every key of every Mac of the broker, sorted by Mac and name. `names`:
/// what each Mac's person called it, by its agent name, to show beside that name. `have` names
/// the answer, to wait for a change of it. Keys and names of the wrong shape are left out.
public struct PhoneKeys: Decodable, Equatable {
    public var keys: [PhoneKey]
    /// How many keys of the answer are left out: of a shape or a state this version does not
    /// know. The app says so, where it would otherwise say there are no keys.
    public var unread: Int
    public var names: [String: String]
    public var have: String

    enum CodingKeys: String, CodingKey { case keys, names, have }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let all = try c.decodeIfPresent([Lossy<PhoneKey>].self, forKey: .keys) ?? []
        keys = all.compactMap(\.value).filter(\.wellFormed)
        unread = all.count - keys.count
        names = (try c.decodeIfPresent([String: String].self, forKey: .names) ?? [:]).filter { Shape.name($0.key) && Shape.label($0.value) }
        have = try c.decodeIfPresent(String.self, forKey: .have) ?? ""
    }
}

/// One login the Mac reported. `time` is seconds since 1970.
public struct PhoneLogin: Decodable, Equatable {
    public var time: Int64
    public var host: String
    public var user: String

    enum CodingKeys: String, CodingKey { case time, host, user }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        time = try c.decodeIfPresent(Int64.self, forKey: .time) ?? 0
        host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        user = try c.decodeIfPresent(String.self, forKey: .user) ?? ""
    }
}

/// One request from start to finish, as the approval site's Activity tells it, less the
/// certificates' serial numbers and the key's fingerprint, with only its last few logins.
/// Times are seconds since 1970, 0 for none; `requested` and `granted` are seconds.
public struct PhoneStory: Decodable, Equatable {
    /// The request's id; empty for one the policy refused, which never was a request.
    public var id: String
    public var time: Int64
    public var agent: String
    public var user: String
    /// "key" for an unlock; "session", "command" or "auto" for a certificate.
    public var mode: String
    public var hosts: [String]
    /// The servers the unlock was given for, when the approver gave it for fewer than `hosts`
    /// (a passkey on the approval site, or Face ID); empty when it was for every server asked.
    public var limited: [String]
    public var command: String
    public var `repeat`: Bool
    /// The agent's reason: its claim, to be shown as one.
    public var reason: String
    public var requested: Int64
    public var scope: String
    public var program: String
    /// pending, live, ended, released, revoked, denied, expired, cancelled or refused.
    public var status: String
    public var approver: String
    /// The decision carries a signature: a passkey's, or Touch ID's or Face ID's, as
    /// `approver` says.
    public var passkey: Bool
    public var decided: Int64
    public var granted: Int64
    public var ends: Int64
    public var certificates: Int
    public var ended: Int64
    /// Who ended it: "agent" (it gave the access back) or who locked it.
    public var endedBy: String
    /// Why the policy refused it.
    public var why: String
    /// Opened on the approval site in advance; `parent`: issued under such an unlock.
    public var opened: Bool
    public var parent: String
    public var note: String
    public var key: String
    /// The key's half left the broker for the Mac.
    public var released: Bool
    /// Logins the Mac reported under it, where to, and the last few of them, oldest first.
    public var signatures: Int
    public var signedHosts: [String]
    public var logins: [PhoneLogin]
    /// The Mac would not unlock, and why, as a code the approval pages turn into a sentence.
    public var refused: String

    enum CodingKeys: String, CodingKey {
        case id, time, agent, user, mode, hosts, limited, command, `repeat`, reason, requested, scope, program, status, approver, passkey
        case decided, granted, ends, certificates, ended, why, opened, parent, note, key, released, signatures, logins, refused
        case endedBy = "ended_by"
        case signedHosts = "signed_hosts"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func s(_ k: CodingKeys) throws -> String { try c.decodeIfPresent(String.self, forKey: k) ?? "" }
        func n(_ k: CodingKeys) throws -> Int64 { try c.decodeIfPresent(Int64.self, forKey: k) ?? 0 }
        func b(_ k: CodingKeys) throws -> Bool { try c.decodeIfPresent(Bool.self, forKey: k) ?? false }
        id = try s(.id)
        time = try n(.time)
        agent = try s(.agent)
        user = try s(.user)
        mode = try s(.mode)
        hosts = try c.decodeIfPresent([String].self, forKey: .hosts) ?? []
        limited = try c.decodeIfPresent([String].self, forKey: .limited) ?? []
        command = try s(.command)
        `repeat` = try b(.repeat)
        reason = try s(.reason)
        requested = try n(.requested)
        scope = try s(.scope)
        program = try s(.program)
        status = try s(.status)
        approver = try s(.approver)
        passkey = try b(.passkey)
        decided = try n(.decided)
        granted = try n(.granted)
        ends = try n(.ends)
        certificates = try c.decodeIfPresent(Int.self, forKey: .certificates) ?? 0
        ended = try n(.ended)
        endedBy = try s(.endedBy)
        why = try s(.why)
        opened = try b(.opened)
        parent = try s(.parent)
        note = try s(.note)
        key = try s(.key)
        released = try b(.released)
        signatures = try c.decodeIfPresent(Int.self, forKey: .signatures) ?? 0
        signedHosts = try c.decodeIfPresent([String].self, forKey: .signedHosts) ?? []
        logins = try c.decodeIfPresent([PhoneLogin].self, forKey: .logins) ?? []
        refused = try s(.refused)
    }
}

/// The answer to "activity": the approval site's history, newest first, as many whole stories
/// as fit in one sealed answer. `more`: older ones were left out, which the approval site shows.
/// `keys` and `agents`: every key and Mac the history names, to filter by.
public struct PhoneActivity: Decodable, Equatable {
    public var stories: [PhoneStory]
    public var more: Bool
    public var keys: [String]
    public var agents: [String]

    enum CodingKeys: String, CodingKey { case stories, more, keys, agents }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        stories = try c.decodeIfPresent([PhoneStory].self, forKey: .stories) ?? []
        more = try c.decodeIfPresent(Bool.self, forKey: .more) ?? false
        keys = (try c.decodeIfPresent([String].self, forKey: .keys) ?? []).filter(Shape.name)
        agents = (try c.decodeIfPresent([String].self, forKey: .agents) ?? []).filter(Shape.name)
    }
}

extension PhoneClient {
    struct KeysAsk: Encodable {
        var have: String?
        var wait: Int?
    }

    struct ActivityAsk: Encodable {
        var key: String?
        var agent: String?
    }

    /// A signer from before these calls refuses them as a call a phone cannot make.
    func reading<Out: Decodable>(_ op: String, _ body: some Encodable, as type: Out.Type) async throws -> Out {
        do {
            return try await call(op, body, as: type)
        } catch PhoneError.refused(status: 404, text: let text) where text == "a phone cannot ask for that" {
            throw PhoneError.macTooOldToRead
        }
    }

    /// Every key of every Mac of the broker and its state. With `have` (the last answer's) and
    /// `wait` (up to 50 seconds) it answers when they change. Reading needs no Face ID.
    public func keys(have: String? = nil, wait: Int? = nil) async throws -> PhoneKeys {
        try await reading("keys", KeysAsk(have: have, wait: wait), as: PhoneKeys.self)
    }

    /// The approval site's history, newest first: of one key, of one Mac (its agent name), or of
    /// all. A name of the wrong shape throws `notAName` before anything is asked.
    public func activity(key: String? = nil, agent: String? = nil) async throws -> PhoneActivity {
        for name in [key, agent].compactMap({ $0 }) where !Shape.name(name) { throw PhoneError.notAName }
        return try await reading("activity", ActivityAsk(key: key, agent: agent), as: PhoneActivity.self)
    }
}
