// What the app works out by itself: names it accepts, times, the servers of a request, the
// commands it would type into a terminal.

import Foundation

@MainActor
func logicTests() async {
    await Tests.run("servers make a range only for three or more numbers in a row, so a range never hides a gap") {
        func g(_ names: [String]) -> [String] { groupServers(names).map { $0.prefix + ":" + $0.parts.joined(separator: ",") } }
        expectEqual(g(["web1", "web2", "web3"]), ["web:1–3"])
        expectEqual(g(["web1", "web2"]), ["web:1,2"], "two are named, not ranged")
        expectEqual(g(["web1", "web2", "web4", "web5", "web6"]), ["web:1,2,4–6"], "the gap at 3 shows")
        expectEqual(g(["web3", "web1", "web2"]), ["web:1–3"], "in number order")
        expectEqual(g(["web09", "web10", "web11"]), ["web:09–11"], "digits as written")
        expectEqual(g((1...16).map { "web\($0)" } + ["db1", "db3"]), ["web:1–16", "db:1,3"])
    }

    await Tests.run("a name with no number, or alone with its prefix, is listed whole") {
        func g(_ names: [String]) -> [String] { groupServers(names).map { $0.prefix + ":" + $0.parts.joined(separator: ",") } }
        expectEqual(g(["bastion", "web1"]), [":bastion,web1"])
        expectEqual(g(["edge-fra", "edge-ams"]), [":edge-fra,edge-ams"])
        expectEqual(g(["42"]), [":42"], "all digits: no prefix to group by")
        expectEqual(g(["web1234567890", "web1234567891", "web1234567892"]), [":web1234567890,web1234567891,web1234567892"],
                    "more than nine digits is a name, not a number")
        expectEqual(g([]), [])
    }

    await Tests.run("digits that are not ASCII are part of the name, never a number") {
        let arabic = ["web١", "web٢", "web٣"]
        expectEqual(groupServers(arabic).map(\.prefix), [""])
        expectEqual(groupServers(arabic).first?.parts, arabic)
        let full = ["db１", "db２", "db３"]
        expectEqual(groupServers(full).first?.parts, full)
    }

    await Tests.run("Go's durations read as seconds, and anything else as nothing") {
        expectEqual(parseGoDuration("2h0m0s"), 7200)
        expectEqual(parseGoDuration("1h30m"), 5400)
        expectEqual(parseGoDuration("30m0s"), 1800)
        expectEqual(parseGoDuration("90s"), 90)
        expectEqual(parseGoDuration("1.5h"), 5400)
        expectEqual(parseGoDuration("1m500ms"), 60)
        for bad in [nil, "", "10", "5x", "h", "1h30", "-"] as [String?] {
            expectEqual(parseGoDuration(bad), nil, String(describing: bad))
        }
    }

    await Tests.run("times are written in hours and minutes, and time left as a clock") {
        expectEqual(formatDuration(3600), "1 h")
        expectEqual(formatDuration(86400), "24 h")
        expectEqual(formatDuration(5400), "1 h 30 min")
        expectEqual(formatDuration(1800), "30 min")
        expectEqual(formatDuration(60), "1 min")
        expectEqual(formatLeft(59), "0:59")
        expectEqual(formatLeft(600), "10:00")
        expectEqual(formatLeft(3661), "1:01:01")
        expectEqual(formatLeft(-5), "0:00")
    }

    await Tests.run("the code to compare is the first six bytes of the fingerprint, in three groups") {
        let raw = Data([0xde, 0xad, 0xbe, 0xef, 0x01, 0x02] + Array(repeating: 0, count: 26))
        let fp = "SHA256:" + raw.base64EncodedString().replacingOccurrences(of: "=", with: "")
        expectEqual(keyCode(fp), "dead-beef-0102")
        expectEqual(keyCode(nil), nil)
        expectEqual(keyCode("SHA256:!!"), nil)
        expectEqual(keyCode("SHA256:AAAA"), nil, "too short")
    }

    await Tests.run("names, addresses and users pass the policy's own rules and nothing else") {
        for ok in ["prod", "web-1", "a.b_c", "A1", String(repeating: "a", count: 64)] { expect(Check.name(ok), "name \(ok)") }
        for bad in ["", "-x", ".x", "a b", "a/b", "a:b", "ключ", String(repeating: "a", count: 65), "a\n"] { expect(!Check.name(bad), "name \(String(reflecting: bad))") }
        for ok in ["10.0.0.1", "host.example.com", "h"] { expect(Check.address(ok), "address \(ok)") }
        for bad in ["", "-h", "a b", "a@b", "[::1]", "a;b"] { expect(!Check.address(bad), "address \(bad)") }
        for ok in ["root", "_svc", "deploy-1", "a.b"] { expect(Check.user(ok), "user \(ok)") }
        for bad in ["", "Root", "1root", "a b", "a@b", String(repeating: "a", count: 33)] { expect(!Check.user(bad), "user \(bad)") }
        for ok in ["10.0.0.1", "255.255.255.255", "0.0.0.0"] { expect(Check.ipv4(ok), "ipv4 \(ok)") }
        for bad in ["256.0.0.1", "10.0.0", "10.0.0.1.2", "a.b.c.d", "10..0.1", "1000.0.0.1", "-1.0.0.0"] { expect(!Check.ipv4(bad), "ipv4 \(bad)") }
    }

    await Tests.run("an ssh target is user@address or address, and nothing a shell would read") {
        for ok in ["mini", "ivan@mini.local", "_x@10.0.0.2"] { expect(SSHTarget.valid(ok), ok) }
        for bad in ["", "@mini", "ivan@", "a@b@c", "ivan@mini;id", "-oProxyCommand=x", "Ivan@mini", "ivan@mini host"] {
            expect(!SSHTarget.valid(bad), bad)
        }
    }

    await Tests.run("another Mac's picture is a guess from its name") {
        expectEqual(macSymbol("Mac mini"), "macmini")
        expectEqual(macSymbol("studio"), "macstudio")
        expectEqual(macSymbol("Ivans-MacBook-Air"), "laptopcomputer")
        expectEqual(macSymbol("office"), "desktopcomputer")
        expect(["laptopcomputer", "desktopcomputer"].contains(macSymbol(nil)), "this Mac is a laptop or not")
    }

    await Tests.run("unlock time choices stay within a day, keep the key's own and offer none for the usual") {
        expectEqual(KeyTimes.maxChoices(current: 7200), KeyTimes.choices)
        expectEqual(KeyTimes.maxChoices(current: 5400), (KeyTimes.choices + [5400]).sorted())
        expectEqual(KeyTimes.maxChoices(current: 2 * 86400), KeyTimes.choices, "longer than a day is for the policy file")
        expectEqual(KeyTimes.maxChoices(current: 30), KeyTimes.choices)
        expectEqual(KeyTimes.usualChoices(max: 3600, current: 0), [0, 900, 1800, 3600])
        expectEqual(KeyTimes.usualChoices(max: 3600, current: 2700), [0, 900, 1800, 2700, 3600])
        expectEqual(KeyTimes.usualChoices(max: 3600, current: 7200), [0, 900, 1800, 3600], "never longer than the longest")
    }

    await Tests.run("a new longest time cuts a longer usual time to it") {
        let s = KeyTimesState()
        s.max = 7200
        s.usual = 3600
        s.max = 1800
        expectEqual(s.usual, 1800)
        s.max = 7200
        expectEqual(s.usual, 1800, "and does not lengthen it again")
    }

    await Tests.run("a key's state in words names one unlock's servers and program, or counts several") {
        func key(_ extra: [String: Any]) throws -> AgentKey {
            try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey("prod", extra)]])).keys?.first, "a key")
        }
        expectEqual(stateWords(try key(["unlocked": true, "grant": "g", "left": 90, "only": ["web1"], "for": "Terminal"]), left: 90),
                    "Unlocked · 1:30 left · web1 · Terminal")
        expectEqual(stateWords(try key(["unlocked": true, "grant": "g", "left": 90]), left: 90), "Unlocked · 1:30 left · all its servers · any program")
        expectEqual(stateWords(try key(["unlocks": [["grant": "a", "left": 1, "for": "x"], ["grant": "b", "left": 1, "for": "y"]], "pending": "r"]), left: 1),
                    "Unlocked for 2 programs · another asks")
        expectEqual(stateWords(try key(["pending": "r"]), left: 0), "Waiting for your phone")
        expectEqual(stateWords(try key(["status": "missing"]), left: 0), "Not made yet")
        expectEqual(stateWords(try key(["status": "mismatch"]), left: 0), "Not the broker's key")
        expectEqual(stateWords(try key(["status": "unconfirmed"]), left: 0), "Not confirmed yet")
        expectEqual(stateWords(try key(["status": ""]), left: 0), "Locked (the broker did not answer)")
        expectEqual(stateWords(try key([:]), left: 0), "Locked")
    }

    await Tests.run("a key opens a server when one of its unlocks is for all its servers or names it") {
        func key(_ extra: [String: Any]) throws -> AgentKey {
            try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey("prod", hosts: ["web1", "web2"], extra)]])).keys?.first, "a key")
        }
        let some = try key(["unlocks": [["grant": "a", "left": 1, "only": ["web1"], "for": "x"]]])
        expect(some.opens("web1") && !some.opens("web2"), "only web1")
        let all = try key(["unlocked": true, "grant": "a", "left": 1])
        expect(all.opens("web2"), "an older agent's single unlock is for all")
        expect(!(try key([:])).opens("web1"), "a locked key opens nothing")
        let users = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [[
            "name": "k", "users": ["root"], "unlocked": false,
            "hosts": [["name": "a", "address": "x", "port": 22, "users": ["ubuntu"]], ["name": "b", "address": "y", "port": 22]],
        ]]])).keys?.first, "a key")
        expectEqual(users.usersOn("a"), ["ubuntu"])
        expectEqual(users.usersOn("b"), ["root"])
        expect(users.usersDiffer, "users differ by server")
        expect(!users.isGit, "not a git key")
    }

    await Tests.run("an AWS account's server is aws- and twelve digits") {
        expect(isAWSAccount("aws-111122223333"), "twelve digits")
        for bad in ["aws-11112222333", "aws-1111222233334", "aws-11112222333x", "AWS-111122223333", "111122223333"] {
            expect(!isAWSAccount(bad), bad)
        }
    }

    await Tests.run("a release is newer only by its numbers, and a build named after a commit is older than any") {
        expect(Release.newer("0.8.15", than: "0.8.14"), "patch")
        expect(Release.newer("0.10.0", than: "0.9.9"), "numbers, not text")
        expect(!Release.newer("0.8.14", than: "0.8.14"), "same")
        expect(!Release.newer("0.8", than: "0.8.0"), "a missing part is 0")
        expect(Release.newer("0.8.14", than: "7102c0f"), "a commit build is older")
        expect(!Release.newer("7102c0f", than: "0.8.14"), "a commit is never offered")
        expect(Release.newer("1.0", than: nil), "no version installed")
    }

    await Tests.run("the terminal script quotes each word and runs the installed program") {
        let s = try Program.terminalScript([["key", "check", "prod"]], pause: true)
        expectEqual(s, "#!/bin/sh\nrm -f \"$0\"\n'\(Program.installed)' 'key' 'check' 'prod'\necho\necho 'Done. You can close this window.'\n")
        let hold = try Program.terminalScript([["ssh", "--key", "prod", "root@web1"]], pause: false, holdOnFailure: true)
        expectContains(hold, "'root@web1' || { s=$?; echo; echo \"It ended with status $s. Press Return to close this window.\"; read _; exit $s; }\n")
        let sudo = try Program.terminalScript([["admin", "key", "add", "prod"], ["key", "create", "prod"]], pause: false, sudo: true)
        expectContains(sudo, "\nsudo '\(Program.installed)' 'admin' 'key' 'add' 'prod'\nsudo '\(Program.installed)' 'key' 'create' 'prod'\n")
    }

    await Tests.run("a command for another Mac goes through ssh -t to that Mac, its program, quoted") {
        let s = try Program.terminalScript([["aws", "add"]], holdOnFailure: true, via: "ivan@mini.local")
        expectContains(s, "'/usr/bin/ssh' '-t' '--' 'ivan@mini.local' '\(Program.installed)' 'aws' 'add' ||")
        try Program.openOnOtherMac("mini", ["git", "add", "github"])
        expectContains(TestRecord.terminalScripts.last, "'/usr/bin/ssh' '-t' '--' 'mini' '\(Program.installed)' 'git' 'add' 'github'")
    }

    await Tests.run("the terminal script refuses any word a shell would read as more than a word") {
        for bad in ["a'b", "a\"b", "$(id)", "`id`", "a;b", "a|b", "a&b", "a\nb", "a\\b", "a*", "~", "a>b", "", "ключ"] {
            expect((try? Program.terminalScript([["key", "check", bad]])) == nil, "takes \(String(reflecting: bad))")
            expect((try? Program.terminalScript([["aws", "add"]], via: bad)) == nil, "takes via \(String(reflecting: bad))")
        }
        do { try Program.openOnOtherMac("mini;id", ["aws", "add"]); expect(false, "opened for a bad target") } catch {}
        do { try Program.openOnOtherMac("-oProxyCommand=id", ["aws", "add"]); expect(false, "opened for an option") } catch {}
        expectEqual(TestRecord.terminalScripts.count, 0, "no window")
    }

    await Tests.run("Connect asks for the key's usual time, cut to its longest, for that one ssh") {
        UserDefaults.standard.set(1800, forKey: "connectSeconds")
        defer { UserDefaults.standard.removeObject(forKey: "connectSeconds") }
        expectEqual(Program.connectArgs(key: "prod", server: "web1", user: "root", limit: 7200, usual: 3600),
                    ["ssh", "--key", "prod", "--scope", "process", "--for", "60m", "--reason", "ssh web1, from the SecondKey app", "root@web1"])
        expectEqual(Program.connectArgs(key: "prod", server: "web1", user: nil, limit: 600, usual: nil),
                    ["ssh", "--key", "prod", "--scope", "process", "--for", "10m", "--reason", "ssh web1, from the SecondKey app", "web1"],
                    "the app's 30 min, cut to the key's 10")
        expectEqual(Program.connectArgs(key: "prod", server: "web1", user: nil, limit: nil, usual: 5)[6], "1m", "at least a minute")
        try Program.connect(key: "prod", server: "web1", user: "root", limit: 7200, usual: 3600)
        expectContains(TestRecord.terminalScripts.last, "'--reason' 'ssh web1, from the SecondKey app' 'root@web1' || {")
    }

    await Tests.run("a server's name in the ssh config is found by its address and port, never its own name") {
        let config = """
            # mine
            Host web1-old  web1-alt
              HostName 10.0.0.11
              Port 2222
            Host web1
              HostName 10.0.0.11
              Port 2222
            Host *.example.com
              HostName 10.0.0.12
            Host db=1
            Host plain
              HostName=10.0.0.13
            Match host foo
              HostName 10.0.0.14
            """
        expectEqual(SSHConfig.alias(address: "10.0.0.11", port: 2222, not: "web1", in: config), "web1-old")
        expectEqual(SSHConfig.alias(address: "10.0.0.11", port: 2222, not: "web1-old", in: config), "web1-alt")
        expectEqual(SSHConfig.alias(address: "10.0.0.11", port: 22, not: "web1", in: config), nil, "another port")
        expectEqual(SSHConfig.alias(address: "10.0.0.12", port: 22, not: "x", in: config), nil, "a wildcard is no name")
        expectEqual(SSHConfig.alias(address: "10.0.0.13", port: 22, not: "x", in: config), "plain", "key=value")
        expectEqual(SSHConfig.alias(address: "10.0.0.14", port: 22, not: "x", in: config), nil, "a Match block names nothing")
    }

    await Tests.run("the Servers page finds by every word typed, shows what needs attention or is open, and orders as people read") {
        func server(_ name: String, _ address: String, keys: [String], users: [String], generated: Int = 1,
                    entries: [[String: Any]] = []) throws -> ServerRecord {
            try JSONDecoder().decode(ServerRecord.self, from: JSONSerialization.data(withJSONObject: [
                "name": name, "address": address, "port": 22, "keys": keys, "users": users,
                "generated": generated, "entries": entries,
            ]))
        }
        let all = [
            try server("web10", "10.0.0.10", keys: ["prod"], users: ["root"]),
            try server("web2", "10.0.0.9", keys: ["prod"], users: ["deploy"]),
            try server("voffice", "10.100.101.145", keys: ["fleet"], users: ["ubuntu"], generated: 0),
            try server("db1", "10.0.0.2", keys: ["fleet"], users: ["ubuntu"],
                       entries: [["alias": "db", "file": "/x/config", "line": 3]]),
        ]
        let keys = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [
            agentKey("prod", hosts: ["web10", "web2"], ["unlocked": true, "grant": "g", "left": 60]),
            agentKey("fleet", hosts: ["voffice", "db1"]),
        ]])).keys, "keys")
        func names(_ q: String, _ show: ServerShow = .all, _ order: ServerOrder = .name) -> [String] {
            ServerFilter.apply(all, query: q, show: show, order: order, keys: keys).map(\.name)
        }
        expectEqual(names(""), ["db1", "voffice", "web2", "web10"], "web2 before web10")
        expectEqual(names("WEB"), ["web2", "web10"], "any case")
        expectEqual(names("fleet ubuntu"), ["db1", "voffice"], "every word, in a key and a user")
        expectEqual(names("10.100"), ["voffice"], "an address")
        expectEqual(names("fleet root"), [], "every word must be found")
        expectEqual(names("", .attention), ["db1", "voffice"], "another name, and not in SecondKey's ssh_config")
        expectEqual(names("", .open), ["web2", "web10"], "a key unlocked for it")
        expectEqual(names("", .all, .key), ["db1", "voffice", "web2", "web10"], "by key, then name")
        expectEqual(names("", .all, .address), ["db1", "web2", "web10", "voffice"], "addresses in number order")
    }

    await Tests.run("a server moves to a new key named after it, or to a key for servers that lacks it") {
        expectEqual(MoveServer.proposedName("voffice", taken: ["fleet"]), "voffice")
        expectEqual(MoveServer.proposedName("voffice", taken: ["voffice"]), "voffice-key")
        expectEqual(MoveServer.proposedName("voffice", taken: ["voffice", "voffice-key", "voffice-key-2"]), "voffice-key-3")
        let keys = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [
            agentKey("fleet", hosts: ["voffice", "web1"]),
            agentKey("db", hosts: ["db1"]),
            agentKey("web", hosts: ["web1", "voffice"]),
            agentKey("gitkey", hosts: ["github"], users: ["git"]),
            agentKey("labelled", hosts: ["x1"], ["by_label": true]),
        ]])).keys, "keys")
        expectEqual(MoveServer.targets(keys, from: keys[0], server: "voffice"), ["db"])
        expect(MoveServer.offered(keys[0], "voffice", keys: keys), "a server of a key with two")
        expect(MoveServer.offered(keys[1], "db1", keys: keys), "a key's only server, to a key that exists")
        expect(MoveServer.alone(keys[1]) && !MoveServer.alone(keys[0]), "the only server is told apart")
        expect(!MoveServer.offered(keys[1], "db1", keys: [keys[1], keys[3]]), "a key's only server, with no key to take it")
        expect(!MoveServer.offered(keys[3], "github", keys: keys), "a git host")
        expect(!MoveServer.offered(keys[0], "nosuch", keys: keys), "a server the key lacks")
    }

    await Tests.run("only a key whose one user is sign and whose servers are all sign- and a namespace signs files") {
        func keys(_ list: [[String: Any]]) throws -> [AgentKey] {
            try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": list])).keys, "keys")
        }
        let k = try keys([
            agentKey("release", hosts: ["sign-secondkey-release"], users: ["sign"]),
            agentKey("two", hosts: ["sign-backups", "sign-notes"], users: ["sign"]),
            agentKey("mixed", hosts: ["sign-notes", "web1"], users: ["sign"]),
            agentKey("root", hosts: ["sign-in"], users: ["root"]),
            agentKey("both", hosts: ["sign-notes"], users: ["sign", "root"]),
            agentKey("none", hosts: [], users: ["sign"]),
            agentKey("odd", hosts: ["sign-", "sign-a b"], users: ["sign"]),
            ["name": "own", "users": ["sign"], "hosts": [["name": "sign-notes", "address": "ssh-keygen", "port": 22, "users": ["root"]]]],
        ])
        expect(k[0].isSign && k[0].noServers && !k[0].isGit && !k[0].isCloud, "one namespace")
        expectEqual(k[0].signNamespaces, ["secondkey-release"])
        expectEqual(k[0].signWords, "signs files as secondkey-release")
        expectEqual(k[1].signNamespaces, ["backups", "notes"])
        expectEqual(k[1].signWords(["sign-notes"]), "signs files as notes", "an unlock for one of them")
        expectEqual(k[1].signWords(nil), "signs files as backups, notes")
        expect(!k[2].isSign, "a key with the user sign and a real server is a key for servers")
        expect(!k[3].isSign, "a server called sign-in under root is a server")
        expect(!k[4].isSign, "a second user makes it a key for servers")
        expect(!k[5].isSign, "no namespace, nothing to sign as")
        expect(!k[6].isSign, "sign- and nothing, or a space, is no namespace")
        expect(!k[7].isSign, "a server with users of its own is one to log in to")
        for k in k.dropFirst(2) { expectEqual(k.signNamespaces, [], k.name) }
        expectEqual(Sign.namespace("sign-in"), "in", "a name alone decides nothing: the key is asked")
        for ok in ["file", "git", "secondkey-release", "a.b_c-1", String(repeating: "a", count: 59)] { expect(Sign.validNamespace(ok), ok) }
        for bad in ["", "-x", ".x", "a b", "a/b", "a,b", "a\"b", "ключ", String(repeating: "a", count: 60), "a\n"] {
            expect(!Sign.validNamespace(bad), String(reflecting: bad))
        }
        // Another Mac's key, as its broker says.
        expect(AgentMacKey(name: "r", servers: ["sign-notes"], users: ["sign"]).isSign, "another Mac's key that signs")
        expect(!AgentMacKey(name: "r", servers: ["sign-in"], users: ["root"]).isSign, "another Mac's server called sign-in")
        expect(!AgentMacKey(name: "r", servers: [], users: ["sign"]).isSign, "another Mac's key with no namespace")
    }

    await Tests.run("the line for a signers file is the first namespace, all of them, and the key without its comment") {
        let k = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [
            agentKey("two", hosts: ["sign-backups", "sign-notes"], users: ["sign"], ["public_key": "ecdsa-sha2-nistp256 AAAAkey made on this Mac\n"]),
            agentKey("prod"),
            agentKey("unmade", hosts: ["sign-notes"], users: ["sign"], ["public_key": ""]),
        ]])).keys, "keys")
        expectEqual(k[0].signersLine, "backups namespaces=\"backups,notes\" ecdsa-sha2-nistp256 AAAAkey")
        expectEqual(k[1].signersLine, nil, "a key for servers has none")
        expectEqual(k[2].signersLine, nil, "a key not made yet has none")
        expectEqual(Sign.verifyCommand("backups"), "ssh-keygen -Y verify -f SIGNERS -I backups -n backups -s FILE.sig < FILE")
    }

    await Tests.run("a key that signs as git is one git signs commits and tags with, and the lines say so") {
        let k = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [
            agentKey("commits", hosts: ["sign-git"], users: ["sign"], ["public_key": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHA= secondkey-key-commits\n"]),
            agentKey("two", hosts: ["sign-notes", "sign-git"], users: ["sign"], ["public_key": ""]),
            agentKey("release", hosts: ["sign-github"], users: ["sign"], ["public_key": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHA="]),
            agentKey("github", hosts: ["github.com"], users: ["git"], ["public_key": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHA="]),
        ]])).keys, "keys")
        expect(k[0].signsGit && k[1].signsGit, "git among what it signs as")
        expect(!k[2].signsGit, "a namespace that only starts with git is not git's")
        expect(!k[3].signsGit && k[3].gitKey == nil, "a key for a git host signs no commit")
        expectEqual(k[0].signWords, "signs files as git (commits and tags)")
        expectEqual(k[1].signWords(nil), "signs files as notes, git (commits and tags)")
        expectEqual(k[1].signWords(["sign-notes"]), "signs files as notes", "an unlock that is not for git does not name it")
        expectEqual(k[2].signWords, "signs files as github")
        expectEqual(AgentMacKey(name: "c", servers: ["sign-git"], users: ["sign"]).signWords, "signs files as git (commits and tags)")
        expectEqual(k[0].gitKey, "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHA=", "the key without its comment")
        expectEqual(k[1].gitKey, nil, "a key not made yet has none")
        expectEqual(k[2].gitKey, nil, "a key that does not sign as git has none")
        expectContains(Sign.allows(["git"]), "As git it signs commits and tags: any commit or tag, as yours.")
        expect(!Sign.allows(["notes"]).contains("commits"), "a key for files says nothing of commits")
        expectEqual(Sign.title(["git"]), "Signs commits and tags")
        expectEqual(Sign.title(["notes", "git"]), "Signs files", "with anything else beside git, files")
        expectEqual(Sign.title(["notes"]), "Signs files")
        expectEqual(Sign.longest("git"), "8 hours")
        expectEqual(Sign.longest("notes"), "30 minutes")
    }

    await Tests.run("the commands for git are the ones secondkey sign git prints, with the installed program and the key in quotes") {
        let key = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY+/x=="
        // The program is the installed one, which root owns; in a test build that is a path that is not there.
        expectEqual(Sign.gitConfig(publicKey: key + " secondkey-key-commits\n") ?? [], [
            "git config --global gpg.format ssh",
            "git config --global gpg.ssh.program \(Program.installed)",
            "git config --global user.signingkey 'key::\(key)'",
        ])
        expectEqual(Sign.gitConfig(publicKey: key, program: "/Library/SecondKey/bin/secondkey")?[1],
                    "git config --global gpg.ssh.program /Library/SecondKey/bin/secondkey")
        expectEqual(Sign.gitAlways, ["git config --global commit.gpgsign true", "git config --global tag.gpgsign true"])
        expectEqual(Sign.gitCheck(name: "commits") ?? [], [
            "secondkey sign signers commits --principal \"$(git config user.email)\" >> ~/.ssh/allowed_signers",
            "git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers",
        ])
        expectEqual(Sign.gitCheck(name: "x; rm -rf ~").map { _ in "made" }, nil, "a name that is none makes no command")
        // The key goes inside quotes in a shell command: nothing that is not a chip key's shape gets there.
        for bad in ["", "ecdsa-sha2-nistp256", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINyMMJ5n", "ecdsa-sha2-nistp256 AAAA'; rm -rf ~; echo '",
                    "ecdsa-sha2-nistp256 $(id)AAAAAAAAAAAAAAAAAAAA", "ecdsa-sha2-nistp256 AAAA", "'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHA=",
                    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHA=`id`"] {
            expectEqual(Sign.gitKey(bad), nil, String(reflecting: bad))
            expectEqual(Sign.gitConfig(publicKey: bad).map { _ in "made" }, nil, String(reflecting: bad))
        }
        // What is not protected is said, as the command says it (rules 11 and 14).
        expectEqual(Sign.gitNot.count, 4)
        expectContains(Sign.gitNot[0], "can sign any commit or tag as you, an AI agent in that app too")
        expectContains(Sign.gitNot[1], "cannot be taken back")
        expectContains(Sign.gitNot[2], "does not say anybody read the change")
        expectContains(Sign.gitNot[3], "cannot be copied or backed up")
        expectContains(Sign.gitAsks, "this Mac asks by itself to unlock it for the app git runs in, and git waits up to two minutes")
        expectContains(SignCaution.gitText, "you are not shown them")
    }

    await Tests.run("Sign files runs secondkey sign file for that one command, with each path one word whatever is in it") {
        let files = ["/Users/me/My Releases/SecondKey 0.10.pkg", "/tmp/it's here/$(id) `id`;x"]
        let s = try Program.signFilesScript(key: "release", namespace: "secondkey-release", files: files)
        expectEqual(s, "#!/bin/sh\nrm -f \"$0\"\n'\(Program.installed)' 'sign' 'file' 'release' '--as' 'secondkey-release' '--scope' 'process' "
            + "'--reason' 'sign 2 files, from the SecondKey app' '--' "
            + "'/Users/me/My Releases/SecondKey 0.10.pkg' '/tmp/it'\\''s here/$(id) `id`;x'"
            + " || { s=$?; echo; echo \"It ended with status $s. Press Return to close this window.\"; read _; exit $s; }"
            + "\necho\necho 'Done. You can close this window.'\n")
        // The shell reads them back as the two paths: checked with sh itself, which runs nothing here.
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "printf '%s\\n' " + files.map(Program.shellQuote).joined(separator: " ")]
        let out = Pipe()
        p.standardOutput = out
        try p.run()
        p.waitUntilExit()
        expectEqual(String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self), files.joined(separator: "\n") + "\n")
        // Plain names are the reason the approver reads.
        expectContains(try Program.signFilesScript(key: "release", namespace: "notes", files: ["/a/SecondKey-0.10.0.pkg", "/a/SHA256SUMS"]),
                       "'--reason' 'sign SecondKey-0.10.0.pkg, SHA256SUMS, from the SecondKey app' '--' '/a/SecondKey-0.10.0.pkg' '/a/SHA256SUMS'")
        for bad in [["relative.txt"], ["/a/b\nc"], ["/a/\u{7f}"], [String]()] {
            expect((try? Program.signFilesScript(key: "release", namespace: "notes", files: bad)) == nil, "takes \(String(reflecting: bad))")
        }
        expect((try? Program.signFilesScript(key: "re lease", namespace: "notes", files: ["/a"])) == nil, "takes a key name with a space")
        for bad in ["", "a b", "$(id)", "a'b", "-x"] {
            expect((try? Program.signFilesScript(key: "release", namespace: bad, files: ["/a"])) == nil, "takes the namespace \(String(reflecting: bad))")
        }
        try Program.signFiles(key: "release", namespace: "notes", files: ["/a/b.txt"])
        expectContains(TestRecord.terminalScripts.last, "'sign' 'file' 'release' '--as' 'notes'")
        expectEqual(TestRecord.terminalScripts.count, 1, "one window, and the refused ones opened none")
    }

    await Tests.run("a key that signs files on another Mac is added there with sign add, its name and namespace checked") {
        expectEqual(AddElsewhere.signArgs(name: "release", namespace: "secondkey-release"), ["sign", "add", "release", "--as", "secondkey-release"])
        expectEqual(AddElsewhere.signArgs(name: "re;lease", namespace: "x"), nil)
        expectEqual(AddElsewhere.signArgs(name: "release", namespace: "$(id)"), nil)
        expectEqual(AddElsewhere.signArgs(name: "", namespace: ""), nil)
        try Program.openOnOtherMac("mini", try require(AddElsewhere.signArgs(name: "release", namespace: "notes"), "args"))
        expectContains(TestRecord.terminalScripts.last, "'/usr/bin/ssh' '-t' '--' 'mini' '\(Program.installed)' 'sign' 'add' 'release' '--as' 'notes'")
    }

    await Tests.run("a key that signs files takes no servers, gives none away, and keeps its one user") {
        let keys = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [
            agentKey("fleet", hosts: ["voffice", "web1"]),
            agentKey("two", hosts: ["sign-backups", "sign-notes"], users: ["sign"]),
        ]])).keys, "keys")
        expectEqual(MoveServer.targets(keys, from: keys[0], server: "voffice"), [], "it is no key to move a server to")
        expect(!MoveServer.offered(keys[1], "sign-notes", keys: keys), "what it signs as does not move")
        expect(!RemoveServerButton.offered(keys[1]), "nor is it taken out as a server is")
        expect(!RotateKeyButton.offered(keys[1]), "and it has no server's page to rotate from")
        expectEqual(stateWords(try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [
            agentKey("two", hosts: ["sign-backups", "sign-notes"], users: ["sign"], ["unlocked": true, "grant": "g", "left": 90, "only": ["sign-notes"], "for": "Terminal"]),
        ]])).keys?.first, "a key"), left: 90), "Unlocked · 1:30 left · signs files as notes · Terminal")
    }
}
