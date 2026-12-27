// A scripted phone for the open repository's test of this package against the signer
// (internal/signer/swift_test.go). It does what the iPhone app does, with keys in memory where
// the app's are in the Secure Enclave behind Face ID, and talks over standard input and output:
//
//   frame BASE64     a sealed call; the test answers "reply BASE64"
//   say WORDS        something for the test to check
//   wait WORD        the test does its part, then answers with any line
//
// It is a test tool and pairs with nothing real.

import CryptoKit
import Foundation
#if canImport(SecondKeyProtocol)
import SecondKeyProtocol
#endif

struct SoftSigner: SigningKey {
    let key = P256.Signing.PrivateKey()
    var publicKey: Data { key.publicKey.x963Representation }
    func signature(for message: Data) throws -> Data { try key.signature(for: message).derRepresentation }
}

struct SoftBox: BoxKey {
    let key = P256.KeyAgreement.PrivateKey()
    var publicKey: Data { key.publicKey.x963Representation }
    func sharedSecret(with ephemeral: Data) throws -> Data {
        let shared = try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephemeral))
        return shared.withUnsafeBytes { Data($0) }
    }
}

func out(_ line: String) {
    FileHandle.standardOutput.write(Data((line + "\n").utf8))
}

func fail(_ why: String) -> Never {
    out("fail " + why)
    exit(1)
}

func wait(_ what: String) {
    out("wait " + what)
    guard readLine() != nil else { fail("the test went away at " + what) }
}

struct Transport: Error {}

guard CommandLine.arguments.count == 2 else { fail("usage: phone-interop PAIRING-LINK") }
let pairing: Pairing
do { pairing = try Pairing(link: CommandLine.arguments[1]) } catch { fail("the pairing code was not read: \(error)") }
out("say pairing \(pairing.name) \(pairing.endpoint.absoluteString) \(pairing.relay?.endpoint.absoluteString ?? "no-relay")")

// A second way that is not whole and well-formed is no way: the mailbox goes into an address.
let box32 = String(repeating: "0a", count: 16)
guard RelayWay(relay: "https://relay.example.com", mailbox: box32)?.endpoint.absoluteString == "https://relay.example.com/v1/mailbox/" + box32,
      RelayWay(relay: "https://relay.example.com/", mailbox: box32) != nil,
      RelayWay(relay: "http://127.0.0.1:8787", mailbox: box32)?.endpoint.absoluteString == "http://127.0.0.1:8787/v1/mailbox/" + box32,
      RelayWay(relay: "http://relay.example.com", mailbox: box32) == nil,
      RelayWay(relay: "https://relay.example.com/v1/elsewhere", mailbox: box32) == nil,
      RelayWay(relay: "https://relay.example.com?x=1", mailbox: box32) == nil,
      RelayWay(relay: "https://user@relay.example.com", mailbox: box32) == nil,
      RelayWay(relay: "relay.example.com", mailbox: box32) == nil,
      RelayWay(relay: "", mailbox: box32) == nil,
      RelayWay(relay: "https://relay.example.com", mailbox: "../../v1/wake") == nil,
      RelayWay(relay: "https://relay.example.com", mailbox: box32.uppercased()) == nil,
      RelayWay(relay: "https://relay.example.com", mailbox: box32 + "0") == nil,
      RelayWay(relay: "https://relay.example.com", mailbox: "") == nil else { fail("a way through the relay is read wrongly") }

// A request or a key of a shape this version does not know is left out and counted: it does
// not take the rest of the answer with it.
do {
    let list = try JSONDecoder().decode(PhoneList.self, from: Data(#"{"requests":[{"request":7,"ready":true}],"have":"x","findings":2}"#.utf8))
    guard list.requests.isEmpty, list.unread == 1, list.have == "x", list.findings == 2 else { fail("a request of an unknown shape is not left out and counted") }
    let keys = try JSONDecoder().decode(PhoneKeys.self, from: Data(#"{"keys":[{"agent":"mac","name":"web","status":"ready"},{"agent":"mac","name":"new","status":"paused"},{"agent":"mac","name":7}],"have":"y"}"#.utf8))
    guard keys.keys.map(\.name) == ["web"], keys.unread == 2, keys.have == "y" else { fail("keys of an unknown shape or state are not left out and counted") }
} catch { fail("an answer with one unknown shape in it was not read: \(error)") }

let device = SoftSigner(), approval = SoftSigner(), box = SoftBox()
let phone = PhoneClient(name: pairing.name, signerKey: pairing.signerKey, device: device) { frame in
    out("frame " + frame.base64EncodedString())
    guard let line = readLine(), line.hasPrefix("reply "), let answer = Data(base64Encoded: String(line.dropFirst(6))) else {
        throw Transport()
    }
    return answer
}

/// The one request that waits.
// The shorter times the Mac's last list named.
var steps: [Int64]?

func waiting() async throws -> PhoneWaiting {
    let list = try await phone.list()
    guard list.requests.count == 1 else { fail("the phone is told of \(list.requests.count) requests, want 1") }
    steps = list.times
    return list.requests[0]
}

func decide(_ request: PhoneRequest, seconds: Int64? = nil, servers: [String]? = nil, deny: Bool = false) async throws {
    let challenge = try await phone.challenge(for: request, seconds: seconds, servers: servers, deny: deny)
    try await phone.send(try phone.decision(challenge, approval: approval, box: box), deny: deny)
}

do {
    let enrolled = try await phone.enrol(token: pairing.token, approval: approval, box: box)
    let code = phoneCode(approvalKey: approval.publicKey, boxKey: box.publicKey)
    guard code.split(separator: "-").count == 5, enrolled.fullCode == code, code.hasPrefix(enrolled.code + "-") else {
        fail("the phone's code is \(code), and the Mac says \(enrolled.fullCode ?? "nothing") and \(enrolled.code)")
    }
    out("say code \(code) \(approval.publicKey.base64EncodedString()) \(box.publicKey.base64EncodedString())")
    let first = try await phone.status()
    out("say allowed \(first.allowed) requests \(try await phone.list().requests.count) way \(first.way?.endpoint.absoluteString ?? "no-relay")")
    // Before a passkey allowed it, the phone reads no key and no Activity.
    let unreadKeys = try await phone.keys().keys.count, unreadStories = try await phone.activity().stories.count
    out("say unallowed-reads keys \(unreadKeys) activity \(unreadStories)")

    // Where Apple delivers a notification to this phone, and then that it wants none.
    let address = String(repeating: "5e", count: 32)
    try await phone.push(address: address, sandbox: false)
    out("say told \(address)")
    try await phone.push(address: nil, sandbox: false)
    out("say told-no-more")
    try await phone.push(address: address, sandbox: true)
    out("say told \(address)")

    // A key whose half the signer keeps: approve for the time asked.
    wait("allow")
    var w = try await waiting()
    let hex = w.request.hash.map { String(format: "%02x", $0) }.joined()
    out("say allowed \(try await phone.status().allowed) request \(w.request.id) \(hex) ready \(w.ready) times \(w.request.times(among: steps).map(String.init).joined(separator: ","))")
    // A Mac from before names no times: nothing above eight hours is offered as a shorter one.
    guard w.request.times(among: nil).dropFirst().allSatisfy({ $0 <= 8 * 3600 }),
          PhoneRequest.steps.allSatisfy({ w.request.seconds <= $0 || w.request.mayApprove(for: $0) }) else {
        fail("the times offered for a Mac from before: \(w.request.times(among: nil))")
    }
    try await decide(w.request)
    out("say approved \(w.request.id)")

    // The keys and the Activity, read with the device key: the key just unlocked, until when,
    // for which program and by whom, and the story of the unlock this phone approved.
    func word(_ s: String) -> String { s.replacingOccurrences(of: " ", with: "_") }
    let keys = try await phone.keys()
    guard let fleet = keys.keys.first(where: { $0.name == "fleet" }) else { fail("the phone is told of no key fleet") }
    out("say keys \(keys.keys.count) \(fleet.agent) \(fleet.status) \(fleet.kept) \(fleet.unlocked) \(fleet.ends) \(word(fleet.by)) \(word(fleet.programs.joined(separator: ","))) \(fleet.canApprove) \(fleet.hosts.joined(separator: ",")) \(keys.have)")
    let unchanged = try await phone.keys(have: keys.have, wait: 1)
    out("say keys-unchanged \(unchanged == keys)")
    let act = try await phone.activity(key: "fleet")
    guard let top = act.stories.first else { fail("the phone is told of no story of fleet") }
    out("say activity \(top.id) \(top.status) \(word(top.approver)) \(top.granted) \(top.ends) \(act.stories.allSatisfy { $0.key == "fleet" }) \(act.keys.joined(separator: ","))")
    do {
        _ = try await phone.activity(key: "../fleet")
        out("say ASKED-OF-A-KEY-THAT-IS-NOT-A-NAME")
    } catch PhoneError.notAName {
        out("say not-a-name")
    }
    // One wait serves both: the list names the keys as they are.
    out("say keys-have \(try await phone.list().keysHave)")
    // A lock with a tap: the device key signs the call, and no Face ID.
    out("say locked \(try await phone.lock(agent: fleet.agent, key: fleet.name))")
    do {
        try await phone.lock(agent: fleet.agent, key: "../fleet")
        out("say LOCKED-A-KEY-THAT-IS-NOT-A-NAME")
    } catch PhoneError.notAName {
        out("say lock-not-a-name")
    }

    // What an unlock opens is read from the signed users and server names, as internal/wire
    // reads them: a name that only looks like an account or a namespace is a server.
    var kind = w.request
    func opens(_ user: String, _ hosts: [String]) -> Opens { kind.user = user; kind.hosts = hosts; return kind.opens }
    guard w.request.opens == .servers,
          opens("aws", ["aws-123456789012"]) == .aws(["123456789012"]),
          opens("aws", ["aws-123456789012", "web1"]) == .servers,
          opens("aws", ["aws-12345678901"]) == .servers,
          opens("azure", ["azure-0a1b2c3d-1111-2222-3333-444455556666"]) == .azure(["0a1b2c3d-1111-2222-3333-444455556666"]),
          opens("azure", ["azure-0A1B2C3D-1111-2222-3333-444455556666"]) == .servers,
          opens("azure", ["azure-0a1b2c3d-1111-2222-3333-444455556666", "aws-123456789012"]) == .servers,
          opens("aws", ["azure-0a1b2c3d-1111-2222-3333-444455556666"]) == .servers,
          opens("digitalocean", ["digitalocean-0a1b2c3d-1111-2222-3333-444455556666"]) == .digitalocean(["0a1b2c3d-1111-2222-3333-444455556666"]),
          opens("digitalocean", ["digitalocean-0A1B2C3D-1111-2222-3333-444455556666"]) == .servers,
          opens("digitalocean", ["digitalocean-0a1b2c3d-1111-2222-3333-444455556666", "web1"]) == .servers,
          opens("azure", ["digitalocean-0a1b2c3d-1111-2222-3333-444455556666"]) == .servers,
          opens("sign", ["sign-release", "sign-git"]) == .sign(["release", "git"]),
          opens("sign", ["sign-"]) == .servers,
          opens("root,sign", ["sign-release"]) == .servers,
          opens("git", ["github"]) == .git,
          opens("git,root", ["github"]) == .servers else { fail("what a request opens is read wrongly") }
    kind.user = "root@web1,ubuntu@proxy,deploy@web1"
    guard kind.usersPerServer, kind.users(on: "web1") == ["root", "deploy"], kind.users(on: "proxy") == ["ubuntu"],
          !w.request.usersPerServer, w.request.users(on: "any") == w.request.user.split(separator: ",").map(String.init) else {
        fail("the users of a request are read wrongly")
    }

    // A key kept only with passkeys: approve with the answer for this phone's copy.
    wait("copy")
    w = try await waiting()
    // At a Mac from before, which cannot take it: the person is told to update the Mac, and
    // nothing that opens more is sent in its place.
    wait("older")
    do {
        try await decide(w.request)
        out("say APPROVED-AT-AN-OLDER-MAC")
    } catch PhoneError.refused(status: _, text: let text) {
        out("say older-mac \(word(text))")
    }
    wait("honest")
    try await decide(w.request)
    out("say approved \(w.request.id) ready \(w.ready)")

    wait("shorter")
    w = try await waiting()
    do {
        try await decide(w.request, seconds: w.request.seconds * 2)
        out("say ASKED-FOR-A-LONGER-TIME")
    } catch PhoneError.notATimeOffered {
        try await decide(w.request, seconds: w.request.times(among: steps).last)
        out("say approved \(w.request.id) for \(w.request.times(among: steps).last!)")
    }

    // Fewer servers. The signed text lists them in the order Go sorts them, by their bytes.
    var named = w.request
    named.hosts = ["web1", "Web1", "web-1", "web.1", "web_1", "9web", "web10", "web2"]
    guard let order = try named.fewer(["web2", "web10", "web_1", "web.1", "web-1", "Web1", "9web", "web2"]),
          try named.fewer(named.hosts.reversed()) == nil, try named.fewer([]) == nil, try named.fewer(nil) == nil,
          named.intent(only: ["9web", "web1"]).hasSuffix("\nonly\n9web,web1"), named.intent(only: nil) == named.intent()
    else { fail("fewer servers are read wrongly") }
    out("say order " + order.joined(separator: ","))

    wait("fewer")
    w = try await waiting()
    // A server the request does not name: refused before anything is asked or signed.
    for chosen in [["pve1"], [w.request.hosts[0], "pve1"], [w.request.hosts[0] + "x"]] {
        do {
            try await decide(w.request, servers: chosen)
            out("say APPROVED-A-SERVER-NOT-ASKED")
        } catch PhoneError.notServersAsked {}
    }
    do {
        try await decide(w.request, servers: [w.request.hosts[0]], deny: true)
        out("say DENIED-SOME-SERVERS")
    } catch PhoneError.notServersAsked {}
    out("say refused-servers-not-asked \(w.request.id)")
    // The test now hands over the text for all the servers when one was chosen: nothing is
    // signed.
    wait("widen")
    do {
        try await decide(w.request, servers: [w.request.hosts[0]])
        out("say SIGNED-FOR-MORE-SERVERS-THAN-CHOSEN")
    } catch PhoneError.notTheRequestShown {
        out("say signed-nothing-for-more")
    }
    // A Mac from before a phone could choose servers: the app is told to update it.
    wait("old")
    do {
        try await decide(w.request, servers: [w.request.hosts[0]])
        out("say APPROVED-FEWER-AT-AN-OLD-MAC")
    } catch PhoneError.macTooOld {
        out("say mac-too-old")
    }
    // Nor can it read the keys there: the app leads to the approval site.
    do {
        _ = try await phone.keys()
        out("say READ-KEYS-AT-AN-OLD-MAC")
    } catch PhoneError.macTooOldToRead {
        out("say keys-mac-too-old")
    }
    // Nor lock a key there: the app leads to the approval site, or to the Mac.
    do {
        try await phone.lock(agent: "ops-agent", key: "fleet")
        out("say LOCKED-AT-AN-OLD-MAC")
    } catch PhoneError.macTooOldToLock {
        out("say lock-mac-too-old")
    }
    wait("honest")
    try await decide(w.request, servers: [w.request.hosts[0]])
    out("say approved-only \(w.request.id) \(w.request.hosts[0])")
    // Activity names the one server it was given for, of the servers asked.
    let only = try await phone.activity().stories.first { $0.id == w.request.id }
    out("say activity-only \(only?.id ?? "none") \(only?.hosts.joined(separator: ",") ?? "") \(only?.limited.joined(separator: ",") ?? "")")

    wait("deny")
    w = try await waiting()
    try await decide(w.request, deny: true)
    out("say denied \(w.request.id)")

    // Beside the unlocks, three numbers of what only the approval site answers.
    wait("numbers")
    let list = try await phone.list()
    out("say numbers keys \(list.keysWaiting) site \(list.siteRequests) findings \(list.findings) requests \(list.requests.count)")

    // The test now changes the text it hands over to sign. The app must sign nothing.
    wait("tamper")
    w = try await waiting()
    do {
        try await decide(w.request)
        out("say SIGNED-A-TEXT-THAT-IS-NOT-FOR-THE-REQUEST-SHOWN")
    } catch PhoneError.notTheRequestShown {
        out("say signed-nothing")
    }
    // And what the app shows is what it hashes: one changed fact is another hash.
    var shown = w.request
    shown.reason += "."
    out("say changed-reason-changes-hash \(shown.hash != w.request.hash)")

    // The test now answers with frames the signer did not seal.
    wait("impostor")
    do {
        _ = try await phone.list()
        out("say TOOK-AN-ANSWER-THAT-IS-NOT-THE-SIGNERS")
    } catch PhoneError.notTheSigner {
        out("say took-no-answer")
    }

    wait("remove")
    try await phone.remove()
    do {
        _ = try await phone.status()
        out("say STILL-PAIRED")
    } catch PhoneError.refused(let status, _) {
        out("say removed \(status)")
    }
} catch {
    fail("\(error)")
}
