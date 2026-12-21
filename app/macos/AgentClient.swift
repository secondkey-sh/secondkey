// The app's only way into SecondKey: the local agent's socket, as `secondkey status`, `unlock`
// and `lock` use it. The app holds no key, password or half. The one secret that passes through
// it is an access key a person types into it, on its way to the agent (AddAWS.swift). It can approve with Touch ID, by a
// key the agent keeps and hands only to this app, once a passkey has allowed it (TouchID.swift).

import Darwin
import Foundation

// Mirrors AgentRequest in internal/client/agent.go. Nil fields are left out, as Go's omitempty.
struct AgentRequest: Encodable {
    var op: String
    var key: String?
    // name.set: what to call this Mac on your other Macs and in this app; empty takes it away.
    var name: String?
    var id: String?
    // unlock: the time asked for. touchid.prompt: a shorter time to approve for, one of the
    // prompt's times; none is the time asked.
    var duration: String?
    var reason: String?
    var wait: Int?
    var hosts: [String]?
    // unlock: which programs may use the key; see internal/client/scope.go.
    var scope: String?
    // touchid.offer: the new Touch ID keys. touchid.approve: Touch ID's signature, and for a
    // key kept with passkeys the chip's shared secret with the prompt's ephemeral key.
    var publicKey: Data?
    var blob: Data?
    var boxKey: Data?
    var boxBlob: Data?
    var intent: String?
    var nonce: Data?
    var signature: Data?
    var shared: Data?
    // presence: the person is at this Mac.
    var here: Bool?
    // watch: the change last seen.
    var since: Int64?
    // notify.test: phone, backup, or nothing for both.
    var channel: String?
    // cloud.who and cloud.add: an access key a person typed into the app, on its way to the
    // local agent. It is in no other request, and the app keeps no copy.
    var accessKey: String?
    var secret: Data?
    var region: String?
    var role: String?
}

struct HostAddr: Decodable, Hashable {
    var name: String
    var address: String?
    var port: Int?
    // As a key's server: who the key logs in as here, when its users differ by server.
    var users: [String]?
}

// Mirrors AgentKey (with KeyMeta) in internal/client/agent.go.
struct AgentKey: Decodable, Identifiable, Hashable {
    var name: String
    var publicKey: String?
    var fingerprint: String?
    var hosts: [HostAddr]?
    var users: [String]?
    // At the broker: missing (not made here), unconfirmed, ready, or mismatch (this Mac's key is
    // not the one the broker has); empty if the broker could not be asked.
    var status: String?
    var maxTtl: String?
    // How long an unlock lasts when nobody asks for a time, if the policy says.
    var defaultTtl: String?
    // openOnly: unlocked only from the approval pages; this Mac cannot ask. byLabel: the policy
    // names its servers by label. added: its servers added on the approval pages. The broker's
    // word, for what the app offers; nothing is unlocked by them.
    var openOnly: Bool?
    // untilLocked: an unlock a program asks for lasts until it is locked, at most 7 days, and
    // then its max_ttl and default_ttl are those 7 days. The broker's word, for what the app
    // offers and says; how long an unlock lasts comes from what was approved.
    var untilLocked: Bool?
    var byLabel: Bool?
    var added: [String]?
    var unlocked: Bool?
    var only: [String]?
    var left: Int64?
    var grant: String?
    var pending: String?
    var authorized: String?
    // With status "mismatch": the key the broker has under this name, if any.
    var brokerFingerprint: String?
    // Unlocked: which programs may use it, in words (see internal/client/scope.go).
    var `for`: String?
    // Every unlock of the key, each for its own program, and every request that waits for the
    // phone. The fields above describe the first.
    var unlocks: [AgentUnlock]?
    var waiting: [AgentPending]?
    // The two halves of the key's password. half: this Mac holds its one. kept: who keeps the
    // other, "signer" or "passkeys", and split: that copy is a half, not yet the whole password
    // of a key from before the split. The last two are the broker's word.
    var half: Bool?
    var kept: String?
    var split: Bool?
    // While Touch ID is on: "ready" (it can approve an unlock of this key now) or "next" (a key
    // kept with passkeys, which gets Touch ID's copy at its next unlock approved on the phone).
    var touchId: String?
    // The iPhones on this Mac's list that cannot approve this key yet: a key kept with passkeys,
    // of which each gets its copy at the key's next unlock. `secondkey phone ready` asks for
    // those unlocks. The broker's word.
    var phonesNext: [String]?
    // For a key of git hosts: the account it is on each, by server, as the host greeted the
    // local agent's own login. The host's word, shown and not relied on.
    var accounts: [String: String]?
    // For a key for a cloud account: which, and what this Mac keeps under it.
    var cloud: AgentCloud?
    // Deleting or replacing the key, or the access key it keeps, is for an administrator: it
    // cannot be got back, and any program of yours could ask for it.
    var needsAdmin: Bool?

    var id: String { name }
    // A key for an AWS account: nothing to log in to, and nothing to install. The aws command
    // gets credentials from it while it is unlocked.
    var isCloud: Bool { cloud != nil }
    var cloudWords: String { "AWS account " + (cloud?.account ?? "") }
    // A key for git hosts (GitHub, GitLab): its one user is git. ssh there is for git, not a
    // login, so there is nothing to connect to.
    var isGit: Bool { users == ["git"] && !usersDiffer }
    // A key that signs files and logs in nowhere: its one user is sign, and each of its servers
    // is named sign- and what it signs as (internal/wire/signing.go). Read from what the broker
    // says of the key, as isGit is; nothing else marks it.
    var isSign: Bool { users == ["sign"] && !usersDiffer && Sign.places(hostNames) }
    // What it signs as: OpenSSH's namespaces, as in ssh-keygen -Y sign -n.
    var signNamespaces: [String] { isSign ? hostNames.map(Sign.namespace) : [] }
    var signWords: String { "signs files as " + signNamespaces.joined(separator: ", ") }
    // The line for an allowed-signers file, as `secondkey sign signers NAME` prints it.
    var signersLine: String? {
        guard isSign, let p = publicKey?.trimmingCharacters(in: .whitespacesAndNewlines), !p.isEmpty else { return nil }
        return Sign.signersLine(namespaces: signNamespaces, publicKey: p)
    }
    // A key that is on no server: for a cloud account, or one that signs files.
    var noServers: Bool { isCloud || isSign }
    var isUnlocked: Bool { unlocked ?? false }
    // An unlock with this much left that stays until it is locked: longer than an unlock for any
    // program may be, so one the person ends, not its time.
    func staysUntilLocked(_ left: Int) -> Bool { (untilLocked ?? false) && left > Day.seconds }
    var isPending: Bool { !(pending ?? "").isEmpty }
    var allUnlocks: [AgentUnlock] {
        if let u = unlocks, !u.isEmpty { return u }
        return isUnlocked ? [AgentUnlock(grant: grant ?? "", left: left, only: only, for: self.for)] : []
    }
    var allWaiting: [AgentPending] {
        if let w = waiting, !w.isEmpty { return w }
        return isPending ? [AgentPending(id: pending ?? "", for: nil)] : []
    }
    // Whether some unlock of the key covers this server.
    func opens(_ server: String) -> Bool {
        allUnlocks.contains { ($0.only ?? []).isEmpty || ($0.only ?? []).contains(server) }
    }
    var hostNames: [String] { (hosts ?? []).map(\.name) }
    // Who the key logs in as on one of its servers: that server's own users, else the key's.
    func usersOn(_ server: String) -> [String] {
        if let own = (hosts ?? []).first(where: { $0.name == server })?.users, !own.isEmpty { return own }
        return users ?? []
    }
    // Whether its users differ by server.
    var usersDiffer: Bool { (hosts ?? []).contains { !($0.users ?? []).isEmpty } }
}

// One unlock of a key: for which program, servers and how long. Mirrors AgentUnlock in
// internal/client/agent.go.
struct AgentUnlock: Decodable, Hashable, Identifiable {
    var grant: String
    var left: Int64?
    var only: [String]?
    var `for`: String?
    var id: String { grant }
    var who: String { (self.for ?? "").isEmpty ? "any program" : self.for! }
}

// A request for a key that waits for the phone. Mirrors AgentPending.
struct AgentPending: Decodable, Hashable, Identifiable {
    var id: String
    var `for`: String?
    var who: String { (self.for ?? "").isEmpty ? "any program" : self.for! }
}

struct AcceptedPasskey: Decodable, Hashable {
    var approver: String
    var code: String
}

// Mirrors AgentReply in internal/client/agent.go.
struct AgentReply: Decodable {
    var error: String?
    // With an error: nothing was done, and an administrator may have it done.
    var needsAdmin: Bool?
    var id: String?
    var status: String?
    var left: Int64?
    var keys: [AgentKey]?
    var agent: String?
    var broker: String?
    var pubkey: String?
    var fingerprint: String?
    var warning: String?
    var accepts: [AcceptedPasskey]?
    var site: String?
    // status: what you called this Mac, as its broker keeps it.
    var name: String?
    var touchId: AgentTouchID?
    var prompt: TouchIDPrompt?
    // watch: the requests that wait, and the number of the change that made them so.
    var gen: Int64?
    var waiting: [AgentWaiting]?
    var others: [AgentOther]?
    var macs: [AgentMac]?
    var approved: [AgentApproved]?
    // notify.status: how you hear of a request. notify.test: how each test went.
    var notify: NotifyStatus?
    var sent: [NotifySent]?
    // cloud.who: which account and user AWS says an access key is. cloud.add: what was stored.
    var cloud: AgentCloud?
}

// Mirrors wire.NotifyStatus: the ways a waiting request is announced. No secret is in it.
struct NotifyStatus: Decodable, Hashable {
    var ntfy: Bool
    var telegram: Bool
    // An ntfy topic is in the policy, not in use.
    var ntfyKept: Bool?
    var phones: [NotifyPhone]?
    // The iPhones whose SecondKey app takes notifications, by name.
    var apps: [String]?
    // Whether an iPhone's app reaches this Mac through the relay too: "up", "down" (the Mac is
    // not connected to it right now) or "off". Nil when no iPhone is paired.
    var reach: String?

    var hasBackup: Bool { ntfy || telegram }
}

// One phone with the approval site on its Home Screen. Times are Unix seconds, nil for never.
struct NotifyPhone: Decodable, Hashable, Identifiable {
    var id: String
    var service: String
    var added: Int64
    var tried: Int64?
    var shown: Int64?
    // How many notifications in a row it has not said it showed.
    var missed: Int?
}

// How one test notification went. Only a phone can say it showed it.
struct NotifySent: Decodable, Hashable {
    var channel: String
    var id: String?
    var service: String?
    var accepted: Bool
    var shown: Bool?
    var afterMs: Int64?
    var gone: Bool?
    var error: String?
}

// One request that waits, as watch names it.
struct AgentWaiting: Decodable, Hashable {
    var id: String
    var key: String
    // The request is another Mac's, which Touch ID here may approve; ready: now.
    var mac: String?
    var ready: Bool?
}

// A request of another Mac that waits, which Touch ID here may approve. Mirrors AgentOther.
struct AgentOther: Decodable, Hashable, Identifiable {
    var id: String
    var mac: String
    var key: String
    var program: String?
    // The unlock is for every program on that Mac, not for one it names.
    var anyProgram: Bool? = nil
    var ready: Bool
    // What it asks for, as that Mac's broker showed it.
    var seconds: Int64?
    var servers: Int?
    var users: String?
    var reason: String?
}

// Another Mac this Mac's Touch ID approves for. Mirrors AgentMac.
struct AgentMac: Decodable, Hashable, Identifiable {
    var name: String
    // Where its approval pages are, and this Mac's name at its broker.
    var site: String?
    var agent: String?
    var remote: Bool?
    // A passkey there allowed this Mac's Touch ID; its broker answered the last time.
    var allowed: Bool
    var reached: Bool
    var keys: [AgentMacKey]?
    // What the person at that Mac called it, as its broker says. Shown with the name this Mac
    // knows it by, which is the one checked when the two were paired.
    var display: String?
    var id: String { name }
    var shown: String { display.map { $0.isEmpty ? name : $0 } ?? name }
    // The name it was paired as, when it calls itself something else.
    var pairedAs: String? { shown == name ? nil : name }
}

// A key of another Mac and its state, as that Mac's broker told it. Mirrors AgentMacKey.
// Nothing here was checked by this Mac, and nothing here unlocks.
struct AgentMacKey: Decodable, Hashable, Identifiable {
    var name: String
    var servers: [String]
    var users: [String]?
    var ready: Bool?
    var online: Bool?
    var unlocked: Bool?
    var left: Int64?
    var by: String?
    var byHere: Bool?
    var limited: [String]?
    var programs: [String]?
    var id: String { name }
    var isUnlocked: Bool { unlocked == true }
    var isGit: Bool { users == ["git"] }
    // As AgentKey.isSign, from what that Mac's broker says.
    var isSign: Bool { users == ["sign"] && Sign.places(servers) }
    var signNamespaces: [String] { isSign ? servers.map(Sign.namespace) : [] }
    var signWords: String { "signs files as " + signNamespaces.joined(separator: ", ") }
}

// An approval this Mac's Touch ID gave another Mac since its agent started. Mirrors
// AgentApproved; at is Unix seconds.
struct AgentApproved: Decodable, Hashable {
    var mac: String
    var key: String
    var program: String?
    var seconds: Int64?
    var at: Int64
}

// Touch ID on this Mac. Mirrors AgentTouchID: state is "offered" (waiting for a passkey to
// allow it on the Passkeys page), "allowed", or "approver": a passkey allowed it, and this Mac,
// which has no list of passkeys of its own, approves with it only for other Macs.
struct AgentTouchID: Decodable, Hashable {
    var state: String
    var code: String
    // The other brokers this Mac approves at. Mirrors TouchIDLink.
    var links: [TouchIDLink]?
    var allowed: Bool { state == "allowed" }
    var approver: Bool { state == "approver" }
    // A passkey allowed it, here or at another broker: it can approve another Mac's request.
    var forOthers: Bool { allowed || approver || (links ?? []).contains(where: \.allowed) }
}

struct TouchIDLink: Decodable, Hashable {
    var name: String
    var site: String
    var agent: String
    var allowed: Bool
}

// One request as the local agent has it, and what Touch ID signs to approve it. Mirrors
// TouchIDPrompt.
struct TouchIDPrompt: Decodable, Hashable, Identifiable {
    var id: String
    var key: String
    var `for`: String
    var program: String?
    var reason: String?
    var duration: String
    var servers: [String]?
    var users: String
    var intent: String
    var nonce: Data
    var blob: Data
    // The request is another Mac's, of this name.
    var mac: String?
    // For a key kept with passkeys: the box key, and the ephemeral key it exchanges with under
    // the same touch.
    var boxBlob: Data?
    var ephemeral: Data?
    // The times the window may offer, the time asked first. Picking another asks the agent for a
    // new prompt, with a new text from the broker: the app never changes a text itself.
    var times: [String]? = nil
    // Every program of that Mac may use the key, not only the one that asked.
    var anyProgram: Bool? = nil
}

enum AgentError: LocalizedError {
    case unreachable(path: String, why: String)
    case refused
    case badReply(String)

    var errorDescription: String? {
        switch self {
        case .unreachable(let path, let why):
            return "The local agent is not running, or not at \(path) (\(why)). It starts at boot; "
                + "if it was never installed, run packaging/macos/setup.sh."
        case .refused:
            return "The local agent closed the connection. Is this account in allow_users in its config.toml?"
        case .badReply(let what):
            return "The local agent sent a reply the app cannot read (\(what))."
        }
    }
}

struct AgentClient {
    static let systemSocket = "/Library/SecondKey/run/agent.sock"
    let path: String

    // Same order as ResolveSocket in internal/client/keys.go, plus a `-socket PATH` argument
    // for trying the app against a test agent.
    static func resolve() -> AgentClient {
        if let s = UserDefaults.standard.string(forKey: "socket"), !s.isEmpty { return AgentClient(path: s) }
        if let s = ProcessInfo.processInfo.environment["SECONDKEY_AGENT_SOCK"], !s.isEmpty {
            return AgentClient(path: s)
        }
        // An installed agent's folder counts even while its socket is missing, as for a moment
        // while the service restarts: the home folder's socket is only for development.
        if FileManager.default.fileExists(atPath: systemSocket)
            || FileManager.default.fileExists(atPath: (systemSocket as NSString).deletingLastPathComponent) {
            return AgentClient(path: systemSocket)
        }
        let home = ProcessInfo.processInfo.environment["SECONDKEY_HOME"]
            ?? (NSHomeDirectory() as NSString).appendingPathComponent(".secondkey")
        return AgentClient(path: (home as NSString).appendingPathComponent("agent.sock"))
    }

    // One control request: an ssh-agent extension message (type 27) named "secondkey" whose
    // contents are the JSON request; the reply is the JSON itself.
    func call(_ req: AgentRequest, timeout: Int = 30) throws -> AgentReply {
        let reply = try callRaw(req, timeout: timeout)
        do {
            return try Self.decode(reply)
        } catch {
            throw AgentError.badReply(error.localizedDescription)
        }
    }

    // The JSON as it goes on the socket and comes back, apart from the socket, so the tests in
    // test/app can hold them against the Go side's types.
    static func encode(_ req: AgentRequest) throws -> Data {
        let enc = JSONEncoder()
        enc.keyEncodingStrategy = .convertToSnakeCase
        return try enc.encode(req)
    }

    static func decode(_ reply: Data) throws -> AgentReply {
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        return try dec.decode(AgentReply.self, from: reply)
    }

    // The reply's JSON, not yet read.
    func callRaw(_ req: AgentRequest, timeout: Int = 30) throws -> Data {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentError.unreachable(path: path, why: errnoText()) }
        defer { close(fd) }
        var tv = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            throw AgentError.unreachable(path: path, why: "the path is too long for a socket")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.copyBytes(from: bytes)
            buf[bytes.count] = 0
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else { throw AgentError.unreachable(path: path, why: errnoText()) }

        let body = try Self.encode(req)
        var msg = Data([27])
        msg.append(sshString("secondkey"))
        msg.append(body)
        var frame = be32(UInt32(msg.count))
        frame.append(msg)
        try writeAll(fd, frame)

        let head = try readExact(fd, 4)
        let n = head.reduce(0) { $0 << 8 | Int($1) }
        guard n > 0, n < 16 << 20 else { throw AgentError.badReply("length \(n)") }
        let reply = try readExact(fd, n)
        switch reply.first {
        case 5: throw AgentError.badReply("the agent does not know the secondkey extension")
        case 28: throw AgentError.badReply("extension failure")
        default: break
        }
        return reply
    }

    private func sshString(_ s: String) -> Data {
        var d = be32(UInt32(s.utf8.count))
        d.append(contentsOf: s.utf8)
        return d
    }

    private func be32(_ v: UInt32) -> Data {
        Data([UInt8(v >> 24 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)])
    }

    private func writeAll(_ fd: Int32, _ data: Data) throws {
        try data.withUnsafeBytes { (buf: UnsafeRawBufferPointer) in
            var off = 0
            while off < buf.count {
                let w = write(fd, buf.baseAddress! + off, buf.count - off)
                if w < 0 && errno == EINTR { continue }
                guard w > 0 else { throw AgentError.refused }
                off += w
            }
        }
    }

    private func readExact(_ fd: Int32, _ n: Int) throws -> Data {
        var out = Data(count: n)
        var off = 0
        try out.withUnsafeMutableBytes { (buf: UnsafeMutableRawBufferPointer) in
            while off < n {
                let r = read(fd, buf.baseAddress! + off, n - off)
                if r < 0 && errno == EINTR { continue }
                if r < 0 && errno == EAGAIN { throw AgentError.badReply("no answer in time") }
                guard r > 0 else { throw AgentError.refused }
                off += r
            }
        }
        return out
    }

    private func errnoText() -> String { String(cString: strerror(errno)) }
}

// The code an approver compares when confirming a key; wire.KeyCode in Go.
func keyCode(_ fingerprint: String?) -> String? {
    guard var b64 = fingerprint?.replacingOccurrences(of: "SHA256:", with: "") else { return nil }
    while b64.count % 4 != 0 { b64 += "=" }
    // Five groups of four digits: fewer could be matched by somebody who searches for a key.
    guard let raw = Data(base64Encoded: b64), raw.count >= 10 else { return nil }
    let hash = Array(raw)
    return (0..<5).map { String(format: "%02x%02x", hash[2 * $0], hash[2 * $0 + 1]) }.joined(separator: "-")
}

// Go's time.Duration.String, as the broker sends max_ttl ("2h0m0s"), to seconds.
func parseGoDuration(_ s: String?) -> Int? {
    guard let s, !s.isEmpty else { return nil }
    var total = 0.0
    var num = ""
    var i = s.startIndex
    while i < s.endIndex {
        let ch = s[i]
        if ch.isNumber || ch == "." {
            num.append(ch)
            i = s.index(after: i)
            continue
        }
        var unit = String(ch)
        let next = s.index(after: i)
        if ch == "m" && next < s.endIndex && s[next] == "s" { unit = "ms" }
        guard let v = Double(num) else { return nil }
        switch unit {
        case "h": total += v * 3600
        case "m": total += v * 60
        case "s": total += v
        case "ms": total += v / 1000
        default: return nil
        }
        num = ""
        i = s.index(i, offsetBy: unit.count)
    }
    return num.isEmpty ? Int(total) : nil
}

enum Day {
    static let seconds = 24 * 3600
}

func formatLeft(_ seconds: Int) -> String {
    let s = max(seconds, 0)
    if s >= Day.seconds { return "\(s / Day.seconds) d \(s / 3600 % 24) h" }
    if s >= 3600 { return String(format: "%d:%02d:%02d", s / 3600, s / 60 % 60, s % 60) }
    return String(format: "%d:%02d", s / 60, s % 60)
}

func formatDuration(_ seconds: Int) -> String {
    if seconds >= 2 * Day.seconds && seconds % Day.seconds == 0 { return "\(seconds / Day.seconds) days" }
    if seconds % 3600 == 0 { return "\(seconds / 3600) h" }
    if seconds >= 3600 { return "\(seconds / 3600) h \(seconds / 60 % 60) min" }
    return "\(seconds / 60) min"
}

// What the local agent says of a key for a cloud account (internal/client/cloud.go). account is
// the one the key is declared for; the rest is this Mac's own record of the access key it
// keeps, with who it is as AWS itself said when it was added.
struct AgentCloud: Decodable, Hashable {
    var cloud: String
    var account: String
    var stored: Bool?
    var identity: String?
    var keyId: String?
    var region: String?
    var role: String?

    var isStored: Bool { stored ?? false }
}

// An account at a cloud among a key's servers: its name is aws- and the twelve digits.
func isAWSAccount(_ server: String) -> Bool {
    server.hasPrefix("aws-") && server.count == 16 && server.dropFirst(4).allSatisfy(\.isNumber)
}
func placeIcon(_ server: String) -> String { isAWSAccount(server) ? "cloud" : "server.rack" }

// What a key that signs files signs as, among a key's servers: sign- and an ssh-keygen
// namespace. The rules of internal/wire/signing.go. A name alone decides nothing: a server
// called sign-in under the user root is a server, so ask the key (isSign) where there is one.
enum Sign {
    static let user = "sign"
    static func validNamespace(_ s: String) -> Bool {
        Check.whole(s, "^[A-Za-z0-9][A-Za-z0-9._-]{0,58}$")
    }
    static func server(_ namespace: String) -> String { "sign-" + namespace }
    // The namespace a server's name stands for; "" for any other name.
    static func namespace(_ server: String) -> String {
        guard server.hasPrefix("sign-") else { return "" }
        let ns = String(server.dropFirst(5))
        return validNamespace(ns) ? ns : ""
    }
    // Whether every name is a namespace's, and there is one.
    static func places(_ servers: [String]) -> Bool {
        !servers.isEmpty && servers.allSatisfy { !namespace($0).isEmpty }
    }
    // The first namespace is the name the signer has in the file (ssh-keygen's -I).
    static func signersLine(namespaces: [String], publicKey: String) -> String {
// The key's type and the key, without whatever follows them.
        let key = publicKey.split(whereSeparator: \.isWhitespace).prefix(2).joined(separator: " ")
        return "\(namespaces.first ?? "") namespaces=\"\(namespaces.joined(separator: ","))\" \(key)"
    }
    static func verifyCommand(_ namespace: String) -> String {
        "ssh-keygen -Y verify -f SIGNERS -I \(namespace) -n \(namespace) -s FILE.sig < FILE"
    }
    // What an unlock allows, in the words of the approval pages.
    static func allows(_ namespaces: [String]) -> String {
        "Sign files as \(namespaces.joined(separator: ", ")): any file, and as many as it likes, until the time is up. "
            + "You are not shown the files. A signature cannot be taken back, also if you lock the key afterwards."
    }
}
