// The app and the local agent agree on what they say to each other. AgentRequest and AgentReply
// in app/macos/AgentClient.swift mirror the Go types in internal/client/agent.go; these tests
// hold one against the other through test/app/contract, a Go program that answers on a socket
// with the same ssh-agent library and the same Go types as the agent.

import Foundation

// What the local agent sends that the app does not read, on purpose, by Swift type and JSON
// name. Anything else the agent sends must have a field in the app, and every field the app
// reads must be something the agent sends.
let fieldsTheAppIgnores: [String: String] = [
    // For the command that asked: whether the unlock or request is its own. The app is not
    // the program an unlock is for.
    "AgentKey.elsewhere": "whether the asking program may use the unlock; the app asks for none",
    "AgentUnlock.here": "the same, per unlock",
    "AgentPending.here": "the same, per waiting request",
    // For `secondkey unlock` while it waits: the app reads each key's touch_id instead.
    "AgentReply.key_touch_id": "the commands' copy of the key's touch_id",
    // AWS credentials go to the program that asked, never to the app (rule 13).
    "AgentReply.credentials": "a program's AWS credentials; the app is never handed them",
    // The same for a token for Azure. The app sees a sign-in only by its name, the state.
    "AgentReply.token": "a program's Azure token; the app is never handed one",
    // Nor a cloud's answer to a call the local agent made for a program.
    "AgentReply.answer": "a cloud's answer to a program's call; the app makes no such call",
    // The agent checks the prompt's time itself; the window shows no deadline.
    "TouchIDPrompt.expires": "when the broker's nonce runs out; the agent checks it",
]

// Swift's JSONDecoder.convertFromSnakeCase, for one name.
func swiftName(_ json: String) -> String {
    let words = json.split(separator: "_").map(String.init)
    guard let first = words.first else { return json }
    return first + words.dropFirst().map { $0.prefix(1).uppercased() + $0.dropFirst().lowercased() }.joined()
}

func unwrapOptional(_ v: Any) -> Any? {
    let m = Mirror(reflecting: v)
    guard m.displayStyle == .optional else { return v }
    guard let inner = m.children.first?.value else { return nil }
    return unwrapOptional(inner)
}

// Walks JSON from the agent beside what the app decoded from it.
struct FieldWalk {
    // Every field: the JSON sets every field the agent has, so a field of the app's it lacks is
    // one the agent never sends.
    let everyField: Bool
    var problems: [String] = []
    var ignoredSeen = Set<String>()

    mutating func walk(_ json: Any, _ decoded: Any, _ path: String) {
        guard let value = unwrapOptional(decoded) else {
            problems.append("\(path): the agent sent \(json), the app read nothing")
            return
        }
        if let obj = json as? [String: Any] {
            if let dict = value as? [String: String] {
                for (k, v) in obj where dict[k] != v as? String { problems.append("\(path).\(k): the app read \(String(describing: dict[k]))") }
                return
            }
            let m = Mirror(reflecting: value)
            let type = String(describing: Swift.type(of: value))
            guard m.displayStyle == .struct else {
                problems.append("\(path): the agent sent an object, the app has \(type)")
                return
            }
            var fields: [String: Any] = [:]
            for c in m.children { if let l = c.label { fields[l] = c.value } }
            var seen = Set<String>()
            for k in obj.keys.sorted() {
                let name = swiftName(k)
                if let f = fields[name] {
                    seen.insert(name)
                    walk(obj[k]!, f, path + "." + k)
                } else if fieldsTheAppIgnores["\(type).\(k)"] != nil {
                    ignoredSeen.insert("\(type).\(k)")
                } else {
                    problems.append("\(path).\(k): the local agent sends it and \(type) has no \(name). "
                        + "Add it to \(type) in app/macos/AgentClient.swift, or to fieldsTheAppIgnores in test/app/ContractTests.swift with the reason")
                }
            }
            if everyField {
                for l in fields.keys.sorted() where !seen.contains(l) {
                    problems.append("\(path): the app reads \(type).\(l), which the local agent never sends")
                }
            }
        } else if let arr = json as? [Any] {
            let items = Mirror(reflecting: value).children.map(\.value)
            guard items.count == arr.count else {
                problems.append("\(path): the agent sent \(arr.count) items, the app read \(items.count)")
                return
            }
            for (i, (j, v)) in zip(arr, items).enumerated() { walk(j, v, "\(path)[\(i)]") }
        } else if let s = json as? String {
            if let d = value as? Data {
                if d.base64EncodedString() != s { problems.append("\(path): the agent sent \(s), the app read \(d.base64EncodedString())") }
            } else if (value as? String) != s {
                problems.append("\(path): the agent sent \(String(reflecting: s)), the app read \(String(reflecting: value))")
            }
        } else if let n = json as? NSNumber {
            let same: Bool
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                same = (value as? Bool) == n.boolValue
            } else if let i = value as? Int {
                same = i == n.intValue
            } else if let i = value as? Int64 {
                same = i == n.int64Value
            } else {
                same = false
            }
            if !same { problems.append("\(path): the agent sent \(n), the app read \(String(reflecting: value))") }
        } else {
            problems.append("\(path): the agent sent \(json), which the test does not know")
        }
    }
}

// The Go side, started for the run: test/app/run.sh builds it and names it in SK_CONTRACT.
@MainActor
final class GoAgent {
    static var shared: GoAgent?
    let client: AgentClient
    private let process: Process
    private let stdin = Pipe()
    private let dir: String

    init(program: String) throws {
        dir = try shortTempDir()
        let sock = dir + "/go.sock"
        client = AgentClient(path: sock)
        process = Process()
        process.executableURL = URL(fileURLWithPath: program)
        process.arguments = [sock]
        let out = Pipe()
        process.standardOutput = out
        process.standardInput = stdin
        try process.run()
        // It says "ready" once it listens.
        var line = Data()
        while !line.contains(10) {
            let d = out.fileHandleForReading.availableData
            if d.isEmpty { throw Stop(description: "test/app/contract stopped before it listened") }
            line.append(d)
        }
        guard String(decoding: line, as: UTF8.self).hasPrefix("ready") else {
            throw Stop(description: "test/app/contract said \(String(decoding: line, as: UTF8.self))")
        }
    }

    func stop() {
        try? stdin.fileHandleForWriting.close()
        process.waitUntilExit()
        try? FileManager.default.removeItem(atPath: dir)
    }
}

// A request with every field the app can send set.
func everyFieldRequest() -> AgentRequest {
    AgentRequest(op: "contract.every", key: "prod", name: "Office Mac", id: "0123456789ab", duration: "30m0s", reason: "restart nginx", wait: 25,
                 hosts: ["web1", "web2"], scope: "process", publicKey: Data([4, 1, 2]), blob: Data([5, 6]),
                 boxKey: Data([4, 7, 8]), boxBlob: Data([9]), intent: "secondkey unlock v1", nonce: Data([1, 2, 3]),
                 signature: Data([48, 1]), shared: Data([7, 7]), here: true, since: 41, channel: "phone",
                 accessKey: "AKIAEXAMPLE", secret: Data("made-up".utf8), region: "eu-central-1", role: "arn:aws:iam::111122223333:role/x",
                 port: 51234, tenant: "contoso.onmicrosoft.com", state: "made-up-state-0123456789", code: "made-up-code",
                 resource: "https://management.azure.com/", cloud: "digitalocean",
                 call: AgentCloudCall(method: "GET", path: "/v2/account", contentType: "application/json", body: Data([123, 125])))
}

@MainActor
func contractTests() async {
    let go = GoAgent.shared

    await Tests.run("the app reads every field the local agent sends, or is told why it does not") {
        let go = try require(go, "test/app/contract is not running (SK_CONTRACT unset); run test/app/run.sh")
        let raw = try go.client.callRaw(AgentRequest(op: "contract.sample"))
        let decoded: AgentReply
        do { decoded = try AgentClient.decode(raw) } catch {
            throw Stop(description: "the app cannot decode the agent's reply: \(error)")
        }
        let json = try JSONSerialization.jsonObject(with: raw)
        var w = FieldWalk(everyField: true)
        w.walk(json, decoded, "reply")
        for p in w.problems { expect(false, p) }
        // A field listed as ignored that the agent no longer sends is a stale line.
        for k in fieldsTheAppIgnores.keys.sorted() where !w.ignoredSeen.contains(k) {
            expect(false, "fieldsTheAppIgnores names \(k), which the local agent no longer sends")
        }
    }

    await Tests.run("the local agent reads every field of the app's request as the app wrote it") {
        let go = try require(go, "test/app/contract is not running")
        let req = everyFieldRequest()
        for c in Mirror(reflecting: req).children where unwrapOptional(c.value) == nil {
            expect(false, "everyFieldRequest leaves \(c.label ?? "?") empty: set it, so the test sends it")
        }
        let rep = try go.client.call(req)
        expectEqual(rep.error, nil, "the agent's word on the request")
        expectEqual(rep.status, "ok")
    }

    await Tests.run("the made-up state the drawings use is an AgentReply the app reads whole") {
        let path = try require(ProcessInfo.processInfo.environment["SK_FIXTURE"], "SK_FIXTURE unset; run test/app/run.sh")
        let raw = try Data(contentsOf: URL(fileURLWithPath: path))
        let decoded = try AgentClient.decode(raw)
        var w = FieldWalk(everyField: false)
        w.walk(try JSONSerialization.jsonObject(with: raw), decoded, "fixture")
        for p in w.problems { expect(false, p) }
        expect((decoded.keys ?? []).count >= 3, "the fixture has keys to draw")
    }

    await Tests.run("the app's request is JSON in snake case with empty fields left out, as Go's omitempty") {
        let data = try AgentClient.encode(AgentRequest(op: "touchid.prompt", id: "abc", duration: "15m0s"))
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        expectEqual(Set(obj.keys), ["op", "id", "duration"])
        let more = try JSONSerialization.jsonObject(with: AgentClient.encode(AgentRequest(op: "touchid.offer", publicKey: Data([1]), boxKey: Data([2]), boxBlob: Data([3])))) as! [String: Any]
        expectEqual(Set(more.keys), ["op", "public_key", "box_key", "box_blob"])
    }
}
