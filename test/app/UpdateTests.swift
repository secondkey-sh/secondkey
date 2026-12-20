// Getting a newer SecondKey: what the app hands to root, and what it says of a package on this
// Mac. The release key here is made for the test, and nothing is installed: root's script runs as
// you, in a temporary folder, with cp in the place of the installer.

import Foundation

// A folder with a release key made for the test.
@MainActor
private final class ReleaseKey {
    let dir: URL
    let signers: String

    init() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("update-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try Self.keygen(["-q", "-t", "ed25519", "-N", "", "-f", dir.appendingPathComponent("key").path])
        signers = "secondkey-release " + (try String(contentsOf: dir.appendingPathComponent("key.pub"), encoding: .utf8))
    }

    deinit { try? FileManager.default.removeItem(at: dir) }

    static func keygen(_ args: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        p.arguments = args
        p.standardInput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        expectEqual(p.terminationStatus, 0, "ssh-keygen \(args.first ?? "")")
    }

    // Writes FILE and FILE.sig.
    func sign(_ name: String, _ data: Data) throws -> URL {
        let u = dir.appendingPathComponent(name)
        try data.write(to: u)
        try? FileManager.default.removeItem(atPath: u.path + ".sig")
        try Self.keygen(["-Y", "sign", "-f", dir.appendingPathComponent("key").path, "-n", "secondkey-release", u.path])
        return u
    }

    func release(_ version: String, _ pkg: Data) throws -> (Release.Latest, URL) {
        let file = dir.appendingPathComponent("SecondKey-\(version).pkg")
        try pkg.write(to: file)
        let m = try sign("SecondKey-\(version).json",
                         Data("{\"version\": \"\(version)\", \"pkg\": \"SecondKey-\(version).pkg\", \"sha256\": \"\(Release.digest(pkg))\"}\n".utf8))
        var l = try JSONDecoder().decode(Release.Latest.self, from: Data(contentsOf: m))
        l.manifest = try Data(contentsOf: m)
        l.sig = try Data(contentsOf: URL(fileURLWithPath: m.path + ".sig"))
        return (l, file)
    }

    // Runs what the app would have root run, as you and with cp for the installer; returns the error.
    func asRoot(_ l: Release.Latest, _ pkg: URL) throws -> String? {
        var s = try Update.rootInstall(l, pkg, signers: signers)
        guard let end = s.range(of: "\" with prompt \"SecondKey wants to install SecondKey \(l.version), ") else { throw Stop(description: "no prompt: \(s.suffix(200))") }
        expect(s.hasSuffix("\" with administrator privileges"), "asks for an administrator")
        s = String(s[..<end.lowerBound]) + "\""
        for (real, stand) in [("/var/root/", dir.path + "/"), ("installer -pkg \\\"$d/SecondKey.pkg\\\" -target /", "cp \\\"$d/SecondKey.pkg\\\" \(dir.path)/installed")] {
            expect(s.contains(real), "the script has \(real)")
            s = s.replacingOccurrences(of: real, with: stand)
        }
        var err: NSDictionary?
        NSAppleScript(source: s)?.executeAndReturnError(&err)
        return err?[NSAppleScript.errorMessage] as? String
    }

    var installed: Data? { try? Data(contentsOf: dir.appendingPathComponent("installed")) }
}

@MainActor
func updateTests() async {
    await Tests.run("root installs the package the release key signed, and leaves no copy of it") {
        let k = try ReleaseKey()
        let (l, pkg) = try k.release("9.9.9", Data("the package".utf8))
        expectEqual(try k.asRoot(l, pkg), nil)
        expectEqual(k.installed, Data("the package".utf8))
        let left = try FileManager.default.contentsOfDirectory(atPath: k.dir.path).filter { $0.hasPrefix("secondkey-install") }
        expectEqual(left, [], "root's own folder is gone")
    }

    await Tests.run("a package changed after the app checked it is not installed") {
        let k = try ReleaseKey()
        let (l, pkg) = try k.release("9.9.9", Data("the package".utf8))
        try Data("another package".utf8).write(to: pkg)
        expectContains(try k.asRoot(l, pkg), "changed after it was downloaded: nothing installed")
        expectEqual(k.installed, nil)
    }

    await Tests.run("root refuses a manifest the release key did not sign, and one for another version") {
        let k = try ReleaseKey(), other = try ReleaseKey()
        let (l, pkg) = try k.release("9.9.9", Data("the package".utf8))
        var forged = l
        forged.sig = try other.release("9.9.9", Data("the package".utf8)).0.sig
        expectContains(try k.asRoot(forged, pkg), "not signed with the SecondKey release key: nothing installed")
        let old = try k.release("1.0.0", Data("the package".utf8)).0
        var renamed = l
        renamed.manifest = old.manifest
        renamed.sig = old.sig
        expectContains(try k.asRoot(renamed, pkg), "not version 9.9.9: nothing installed")
        expectEqual(k.installed, nil)
    }

    await Tests.run("no word a shell would read gets into root's command") {
        let k = try ReleaseKey()
        let (l, _) = try k.release("9.9.9", Data("x".utf8))
        for bad in ["/tmp/a'b.pkg", "/tmp/a b.pkg", "/tmp/$(id).pkg", "/tmp/a\"b.pkg", "/tmp/a\\b.pkg"] {
            expect((try? Update.rootInstall(l, URL(fileURLWithPath: bad), signers: k.signers)) == nil, "takes \(bad)")
        }
    }

    await Tests.run("a package on this Mac is called signed only with the release key's own signature beside it") {
        let k = try ReleaseKey(), other = try ReleaseKey()
        let name = "SecondKey-9.9.9.pkg"
        let alone = k.dir.appendingPathComponent(name)
        try Data("the package".utf8).write(to: alone)
        expectEqual(await Update.check(alone, signers: k.signers), .unsigned)
        let signed = try k.sign(name, Data("the package".utf8))
        expectEqual(await Update.check(signed, signers: k.signers), .signed)
        expectEqual(await Update.check(signed, signers: other.signers), .bad, "another key's signature")
        expectEqual(await Update.check(signed, signers: nil), .unsigned, "a build with no release key checks nothing")
        try Data("another package".utf8).write(to: signed)
        expectEqual(await Update.check(signed, signers: k.signers), .bad, "the package was changed")

        let (_, byManifest) = try other.release("9.9.9", Data("the package".utf8))
        expectEqual(await Update.check(byManifest, signers: other.signers), .signed, "its signed manifest names it")
        let renamed = other.dir.appendingPathComponent("SecondKey-9.9.10.pkg")
        for (from, to) in [("", ""), (".json", ".json"), (".json.sig", ".json.sig")] {
            let a = from.isEmpty ? byManifest : other.dir.appendingPathComponent("SecondKey-9.9.9" + from)
            let b = to.isEmpty ? renamed : other.dir.appendingPathComponent("SecondKey-9.9.10" + to)
            try FileManager.default.copyItem(at: a, to: b)
        }
        expectEqual(await Update.check(renamed, signers: other.signers), .bad, "an older package under a newer name")
    }
}
