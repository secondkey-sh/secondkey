// A local agent for the tests: a Unix socket in a temporary folder that speaks the agent's
// framing (an ssh-agent extension message named "secondkey" holding JSON), answers each request
// from a script and keeps every request it got. The app's real client talks to it.

import Darwin
import Foundation

final class FakeAgent: @unchecked Sendable {
    enum Answer {
        case json([String: Any])
        // Bytes that are not JSON.
        case raw(Data)
        // Closes the connection without a word.
        case hangUp
    }

    let dir: String
    let path: String
    private let listener: Int32
    private let lock = NSLock()
    private var got: [[String: Any]] = []
    private var stopped = false
    private let answer: @Sendable (_ op: String, _ request: [String: Any]) -> Answer

    // answer: what to say to each request; a request it has no answer for gets {"status": "ok"}.
    init(_ answer: @escaping @Sendable (_ op: String, _ request: [String: Any]) -> Answer) throws {
        self.answer = answer
        dir = try shortTempDir()
        path = dir + "/a.sock"
        listener = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = FakeAgent.address(path)
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard ok == 0, listen(listener, 128) == 0 else { throw Stop(description: "the fake agent cannot listen at \(path)") }
        let t = Thread { [self] in serve() }
        t.start()
    }

    // Answers that are the same every time, by op.
    convenience init(_ replies: [String: [String: Any]]) throws {
        try self.init { op, _ in replies[op].map { .json($0) } ?? .json(["status": "ok"]) }
    }

    var client: AgentClient { AgentClient(path: path) }

    var requests: [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        return got
    }

    var ops: [String] { requests.map { $0["op"] as? String ?? "?" } }

    func requests(_ op: String) -> [[String: Any]] { requests.filter { $0["op"] as? String == op } }

    func stop() {
        lock.lock()
        stopped = true
        lock.unlock()
        // Wakes the accept that waits, which then sees it is stopped.
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = FakeAgent.address(path)
        _ = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        close(fd)
        try? FileManager.default.removeItem(atPath: dir)
    }

    private var isStopped: Bool {
        lock.lock(); defer { lock.unlock() }
        return stopped
    }

    private func serve() {
        while true {
            let c = accept(listener, nil, nil)
            if isStopped {
                if c >= 0 { close(c) }
                close(listener)
                return
            }
            guard c >= 0 else { continue }
            // An answer to a caller that gave up must not end the tests.
            var one: Int32 = 1
            setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            // Each connection by itself, as the local agent does: an answer that is held back
            // (an unlock that waits for an approval) holds up no other.
            Thread.detachNewThread { [self] in
                handle(c)
                close(c)
            }
        }
    }

    private func handle(_ c: Int32) {
        guard let head = readExact(c, 4) else { return }
        let n = head.reduce(0) { $0 << 8 | Int($1) }
        guard n > 0, n < 1 << 20, let msg = readExact(c, n), msg.first == 27, msg.count > 5 else { return }
        let nameLen = msg[1..<5].reduce(0) { $0 << 8 | Int($1) }
        guard msg.count >= 5 + nameLen, String(decoding: msg[5..<(5 + nameLen)], as: UTF8.self) == "secondkey" else { return }
        let body = msg[(5 + nameLen)...]
        guard let req = (try? JSONSerialization.jsonObject(with: Data(body))) as? [String: Any] else { return }
        lock.lock()
        got.append(req)
        lock.unlock()
        let reply: Data
        switch answer(req["op"] as? String ?? "", req) {
        case .json(let obj): reply = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data()
        case .raw(let d): reply = d
        case .hangUp: return
        }
        var frame = Data([UInt8(reply.count >> 24 & 0xff), UInt8(reply.count >> 16 & 0xff), UInt8(reply.count >> 8 & 0xff), UInt8(reply.count & 0xff)])
        frame.append(reply)
        frame.withUnsafeBytes { buf in
            var off = 0
            while off < buf.count {
                let w = write(c, buf.baseAddress! + off, buf.count - off)
                if w <= 0 { return }
                off += w
            }
        }
    }

    private func readExact(_ fd: Int32, _ n: Int) -> Data? {
        var out = Data(count: n)
        var off = 0
        let ok = out.withUnsafeMutableBytes { (buf: UnsafeMutableRawBufferPointer) -> Bool in
            while off < n {
                let r = read(fd, buf.baseAddress! + off, n - off)
                if r <= 0 { return false }
                off += r
            }
            return true
        }
        return ok ? out : nil
    }

    private static func address(_ path: String) -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.copyBytes(from: bytes)
            buf[bytes.count] = 0
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        return addr
    }
}

// A key as the local agent's status names it, with only what a test sets.
func agentKey(_ name: String, status: String = "ready", hosts: [String] = ["web1"], users: [String] = ["root"],
              _ extra: [String: Any] = [:]) -> [String: Any] {
    var k: [String: Any] = [
        "name": name, "public_key": "ecdsa-sha2-nistp256 AAAA", "fingerprint": "SHA256:AAAAAAAAAAAA",
        "hosts": hosts.map { ["name": $0, "address": "10.0.0.1", "port": 22] }, "users": users,
        "status": status, "max_ttl": "2h0m0s", "unlocked": false,
    ]
    for (a, b) in extra { k[a] = b }
    return k
}

// Counts, from the fake agent's thread.
final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    func next() -> Int {
        lock.lock(); defer { lock.unlock() }
        n += 1
        return n
    }
}
