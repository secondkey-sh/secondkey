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

    await Tests.run("a week is written in days, and a time left of more than a day in days and hours") {
        expectEqual(formatDuration(7 * 86400), "7 days")
        expectEqual(formatDuration(2 * 86400), "2 days")
        expectEqual(formatDuration(90000), "25 h")
        expectEqual(formatLeft(86400), "1 d 0 h")
        expectEqual(formatLeft(6 * 86400 + 23 * 3600 + 59 * 60), "6 d 23 h")
        expectEqual(formatLeft(86399), "23:59:59")
        expectEqual(roughLeft(3 * 86400), "3 d")
        expectEqual(roughLeft(3 * 86400 + 5 * 3600), "3 d 5 h")
    }

    await Tests.run("an unlock stays until it is locked only for a key that says so, and only past a day") {
        let stays = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey("github", users: ["git"], ["until_locked": true, "unlocked": true, "left": 2 * 86400, "grant": "g1"])]])).keys?.first, "a key")
        let plain = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey("prod")]])).keys?.first, "a key")
        expect(stays.staysUntilLocked(2 * 86400), "a long unlock of an until-locked key stays")
        expect(!stays.staysUntilLocked(3600), "an hour's unlock of it, for any program or asked short, ends by its time")
        expect(!plain.staysUntilLocked(2 * 86400), "a key that does not say so never reads as staying")
        expectEqual(leftWords(stays, 2 * 86400), "Stays unlocked")
        expectEqual(leftWords(stays, 600), "10:00 left")
        expectEqual(stateWords(stays, left: 2 * 86400, detail: false), "Stays unlocked")
    }

    await Tests.run("the code to compare is the first ten bytes of the fingerprint, in five groups") {
        let raw = Data([0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0xa3, 0x04, 0x05, 0xf6] + Array(repeating: 0, count: 22))
        let fp = "SHA256:" + raw.base64EncodedString().replacingOccurrences(of: "=", with: "")
        expectEqual(keyCode(fp), "dead-beef-0102-a304-05f6")
        expectEqual(keyCode(nil), nil)
        expectEqual(keyCode("SHA256:!!"), nil)
        expectEqual(keyCode("SHA256:AAAA"), nil, "too short")
        expectEqual(keyCode("SHA256:" + Data(repeating: 1, count: 9).base64EncodedString()), nil, "a byte too short")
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
        // A line break at the end is part of the value, not its end.
        for end in ["\n", "\r", "\r\n", "\u{85}", "\u{2028}", "\nroot"] {
            expect(!Check.name("prod" + end) && !Check.address("10.0.0.1" + end) && !Check.user("root" + end) && !Check.ipv4("10.0.0.1" + end),
                   "takes a value that ends in \(String(reflecting: end))")
            expect(!Phone.validName("iphone" + end) && !Sign.validNamespace("file" + end), "takes a name that ends in \(String(reflecting: end))")
            expect((try? Program.adminScript(["admin", "prod" + end], prompt: "ok")) == nil, "runs as root a word that ends in \(String(reflecting: end))")
            expect((try? Program.terminalScript([["key", "prod" + end]])) == nil, "writes in a script a word that ends in \(String(reflecting: end))")
        }
        // The pattern's own idea of the end does not count, whichever the system has.
        expect(!Check.whole("prod\n", "^prod(?=\n)"), "a match of a part passes for the whole")
    }

    await Tests.run("an ssh target is user@address or address, and nothing a shell would read") {
        for ok in ["mini", "ann@mini.local", "_x@10.0.0.2"] { expect(SSHTarget.valid(ok), ok) }
        for bad in ["", "@mini", "ann@", "a@b@c", "ann@mini;id", "-oProxyCommand=x", "Ann@mini", "ann@mini host"] {
            expect(!SSHTarget.valid(bad), bad)
        }
    }

    await Tests.run("another Mac's picture is a guess from its name") {
        expectEqual(macSymbol("Mac mini"), "macmini")
        expectEqual(macSymbol("studio"), "macstudio")
        expectEqual(macSymbol("Anns-MacBook-Air"), "laptopcomputer")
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
        expectEqual(stateWords(try key(["unlocked": true, "grant": "g", "left": 90]), left: 90), "Unlocked · 1:30 left · all servers · any program")
        expectEqual(stateWords(try key(["unlocks": [["grant": "a", "left": 1, "for": "x"], ["grant": "b", "left": 1, "for": "y"]], "pending": "r"]), left: 1),
                    "Unlocked for 2 programs · request waiting")
        expectEqual(stateWords(try key(["pending": "r"]), left: 0), "Waiting for approval")
        expectEqual(stateWords(try key(["status": "missing"]), left: 0), "Not created yet")
        expectEqual(stateWords(try key(["status": "mismatch"]), left: 0), "Key mismatch")
        expectEqual(stateWords(try key(["status": "unconfirmed"]), left: 0), "Not confirmed yet")
        expectEqual(stateWords(try key(["status": ""]), left: 0), "Locked (status unavailable)")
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

    await Tests.run("an Azure tenant's server is azure- and the tenant's id in small letters") {
        let tenant = "11111111-2222-3333-4444-555555555555"
        expectEqual(CloudKind.azure.account("azure-" + tenant), tenant)
        expectEqual(CloudKind.ofServer("azure-" + tenant), CloudKind.azure)
        expectEqual(CloudKind.azure.server(tenant), "azure-" + tenant)
        expect(isCloudAccount("azure-" + tenant), "a tenant is an account at a cloud")
        expect(!isAWSAccount("azure-" + tenant), "and not one at AWS")
        for bad in ["azure-" + tenant.uppercased().replacingOccurrences(of: "1", with: "A"), "azure-contoso.onmicrosoft.com", "azure-" + tenant + "0",
                    "azure-" + String(tenant.dropLast()), "Azure-" + tenant, tenant, "aws-" + tenant, "azure-111122223333"] {
            expectEqual(CloudKind.ofServer(bad), nil, bad)
        }
    }

    await Tests.run("a key or a request is for a cloud only when its one user is the cloud's and every server is an account there") {
        let tenant = "azure-11111111-2222-3333-4444-555555555555"
        expectEqual(CloudKind.of(users: ["azure"], servers: [tenant]), CloudKind.azure)
        expectEqual(CloudKind.of(users: ["aws"], servers: ["aws-111122223333", "aws-444455556666"]), CloudKind.aws)
        expectEqual(CloudKind.of(users: ["azure"], servers: ["web1"]), nil, "a user named azure on a server is a login")
        expectEqual(CloudKind.of(users: ["azure"], servers: [tenant, "web1"]), nil, "one server among the tenants")
        expectEqual(CloudKind.of(users: ["azure", "root"], servers: [tenant]), nil, "a second user")
        expectEqual(CloudKind.of(users: ["aws"], servers: [tenant]), nil, "another cloud's user")
        expectEqual(CloudKind.of(users: ["azure"], servers: ["aws-111122223333"]), nil, "another cloud's account")
        expectEqual(CloudKind.of(users: ["azure"], servers: []), nil, "no server named")
        expectEqual(CloudKind.named("azure"), CloudKind.azure)
        expectEqual(CloudKind.named("nimbus"), nil, "a cloud this version does not know")
        expectEqual(CloudKind.azure.words([tenant]), "Azure tenant 11111111-2222-3333-4444-555555555555")
        // What a cloud's account has for an address says nothing a person needs.
        expectEqual(serverAddress("login.microsoftonline.com", 443), "Azure tenant")
        expectEqual(serverAddress("sts.amazonaws.com", 443), "AWS account")
        expectEqual(serverAddress("login.microsoftonline.com", 22), "login.microsoftonline.com", "a server of that name is a server")
    }

    await Tests.run("a DigitalOcean team's server is digitalocean- and the team's id, and its key is told from an Azure key by its user") {
        let team = "66666666-7777-8888-9999-aaaaaaaaaaaa"
        let server = "digitalocean-" + team
        expectEqual(CloudKind.digitalOcean.account(server), team)
        expectEqual(CloudKind.ofServer(server), CloudKind.digitalOcean)
        expectEqual(CloudKind.digitalOcean.server(team), server)
        expect(isCloudAccount(server), "a team is an account at a cloud")
        expectEqual(CloudKind.of(users: ["digitalocean"], servers: [server]), CloudKind.digitalOcean)
        expectEqual(CloudKind.of(users: ["azure"], servers: [server]), nil, "Azure's user on a team")
        expectEqual(CloudKind.of(users: ["digitalocean"], servers: ["azure-" + team]), nil, "a tenant under DigitalOcean's user")
        expectEqual(CloudKind.of(users: ["digitalocean"], servers: ["droplet-1"]), nil, "a user named digitalocean on a server is a login")
        for bad in ["digitalocean-" + team.uppercased(), "digitalocean-12345", "digitalocean-" + team + "0", "do-" + team, "DigitalOcean-" + team, team] {
            expectEqual(CloudKind.ofServer(bad), nil, bad)
        }
        expectEqual(CloudKind.named("digitalocean"), CloudKind.digitalOcean)
        expectEqual(CloudKind.digitalOcean.words([server]), "DigitalOcean team " + team)
        expectEqual(serverAddress("api.digitalocean.com", 443), "DigitalOcean team")
        expectEqual(Set(CloudKind.all.map(\.user)).count, CloudKind.all.count, "each cloud has a user of its own")
        expectEqual(Set(CloudKind.all.map(\.prefix)).count, CloudKind.all.count, "and a name of its own for its accounts")
    }

    await Tests.run("a DigitalOcean token is one line of letters, digits and underscores, and whose it is is shown as one line") {
        expect(DigitalOcean.validToken("dop_v1_" + String(repeating: "a1", count: 32)), "a token of today")
        expect(DigitalOcean.validToken(String(repeating: "0f", count: 32)), "a token from before")
        for bad in ["", "dop_v1_short", "dop_v1_" + String(repeating: "a", count: 64) + " x", "dop_v1_" + String(repeating: "a", count: 64) + "\n",
                    "--token " + String(repeating: "a", count: 64), String(repeating: "a", count: 201), "dop_v1_" + String(repeating: "a", count: 30) + "'$(id)"] {
            expect(!DigitalOcean.validToken(bad), String(reflecting: bad))
        }
        let team = "66666666-7777-8888-9999-aaaaaaaaaaaa"
        expectEqual(DigitalOcean.shown("dana@example.com, team Web Shop", team: team), "dana@example.com, team Web Shop")
        expectEqual(DigitalOcean.shown(nil, team: team), "team " + team)
        expectEqual(DigitalOcean.shown("", team: team), "team " + team)
        expectEqual(DigitalOcean.shown("dana\nStored.", team: team), "team " + team, "a second line")
        expectEqual(DigitalOcean.shown(String(repeating: "a", count: 201), team: team), "team " + team, "too long to show")
        expectEqual(DigitalOcean.commands, ["secondkey doctl account get", "secondkey digitalocean run -- terraform plan"])
    }

    await Tests.run("what is said of a DigitalOcean key names what is not protected, in the app's words") {
        let said = [Caveat.digitalOcean, DigitalOcean.covers, DigitalOcean.scopes, DigitalOcean.record, CloudPane.notProtected(.digitalOcean),
                    TouchIDPromptView.cloudGives(.digitalOcean), TouchIDPromptView.cloudCopies(.digitalOcean)]
        expectContains(Caveat.digitalOcean, "never the token")
        expectContains(Caveat.digitalOcean, "such as a kubeconfig")
        expectContains(Caveat.digitalOcean, "works after a lock")
        expectContains(DigitalOcean.covers, "everything the token can do in the team")
        expectContains(DigitalOcean.scopes, "account:read")
        expectContains(DigitalOcean.record, "not recorded one by one")
        // One wording of each caveat, wherever it is said (rules 13 and 14).
        expectEqual(TouchIDPromptView.cloudCopies(.digitalOcean), Caveat.digitalOcean)
        expectEqual(TouchIDPromptView.cloudCopies(.aws), Caveat.aws)
        expectContains(Caveat.aws, "at least 15 minutes, even after a lock")
        expectContains(Sign.allows(["release"]), Caveat.sign)
        expectContains(Caveat.sign, "The files are not shown")
        expectContains(Caveat.sign, "cannot be taken back")
        expectContains(CloudPane.notProtected(.digitalOcean), "everything the API token can do in the team")
        expectContains(CloudPane.notProtected(.digitalOcean), "works after a lock")
        expectContains(TouchIDPromptView.cloudGives(.digitalOcean), "DigitalOcean API for this team")
        expectContains(TouchIDPromptView.cloudCopies(.digitalOcean), "works after a lock")
        for text in said {
            let words = text.lowercased().split(whereSeparator: { !$0.isLetter }).map(String.init)
            for no in ["you", "your", "broker", "relay", "agent", "policy"] {
                expect(!words.contains(no), "\(String(reflecting: text)) says \(no)")
            }
        }
    }

    await Tests.run("the Touch ID window never cuts an account's id short: a long one has a chip of its own after the cloud's name") {
        expectEqual(TouchIDPromptView.cloudChips(.aws, ["111122223333", "444455556666"]), ["AWS account 111122223333", "AWS account 444455556666"])
        expectEqual(TouchIDPromptView.cloudChips(.azure, ["11111111-2222-3333-4444-555555555555"]), ["Azure", "Tenant 11111111-2222-3333-4444-555555555555"])
        expectEqual(TouchIDPromptView.cloudChips(.digitalOcean, ["66666666-7777-8888-9999-aaaaaaaaaaaa"]),
                    ["DigitalOcean", "Team 66666666-7777-8888-9999-aaaaaaaaaaaa"])
    }

    await Tests.run("the Azure sign-in is run as secondkey azure signin --json, with a tenant only when one is named and is one") {
        expectEqual(Azure.signInArgs(tenant: ""), ["azure", "signin", "--json"])
        expectEqual(Azure.signInArgs(tenant: "  contoso.onmicrosoft.com "), ["azure", "signin", "--json", "--tenant", "contoso.onmicrosoft.com"])
        expectEqual(Azure.signInArgs(tenant: "11111111-2222-3333-4444-555555555555"),
                    ["azure", "signin", "--json", "--tenant", "11111111-2222-3333-4444-555555555555"])
        for bad in ["--json", "-x", "contoso com", "a;id", "a/b", "$(id)", "a'b", ".contoso.com", String(repeating: "a", count: 254)] {
            expectEqual(Azure.signInArgs(tenant: bad), nil, bad)
        }
    }

    await Tests.run("what the sign-in command prints is read only when the name, the tenant and who signed in each have their shape") {
        let state = "Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OQ"
        let tenant = "11111111-2222-3333-4444-555555555555"
        func line(_ state: String, _ tenant: String, _ identity: String) -> String {
            String(decoding: try! JSONSerialization.data(withJSONObject: ["state": state, "tenant": tenant, "identity": identity, "subject": "s-1"]), as: UTF8.self)
        }
        let got = Azure.read(line(state, tenant, "dana@contoso.com"))
        expectEqual(got, AzureSignedIn(state: state, tenant: tenant, identity: "dana@contoso.com", subject: "s-1"))
        expectEqual(Azure.read("\n" + line(state, tenant, "dana@contoso.com") + "\n")?.tenant, tenant, "the line among empty ones")
        expectEqual(Azure.read(#"{"state":"\#(state)","tenant":"\#(tenant)","identity":"dana@contoso.com"}"#)?.subject, nil, "no subject is no fault")
        expectEqual(Azure.read(line("short", tenant, "dana@contoso.com")), nil, "a name too short to be one")
        expectEqual(Azure.read(line(state + "/../x", tenant, "dana@contoso.com")), nil, "a name with other letters")
        expectEqual(Azure.read(line(state, "contoso.onmicrosoft.com", "dana@contoso.com")), nil, "a tenant that is no id")
        expectEqual(Azure.read(line(state, tenant.uppercased().replacingOccurrences(of: "1", with: "A"), "dana@contoso.com")), nil, "an id in capitals")
        expectEqual(Azure.read(line(state, tenant, "")), nil, "nobody signed in")
        expectEqual(Azure.read(line(state, tenant, "dana\nSigned in as root")), nil, "a second line in who signed in")
        expectEqual(Azure.read(line(state, tenant, String(repeating: "a", count: 201))), nil, "a name too long to show")
        expectEqual(Azure.read("Signed in."), nil, "no JSON")
        expectEqual(Azure.read(""), nil, "nothing")
    }

    await Tests.run("a sign-in that failed says what the command said, and an older command says to update") {
        expectEqual(Azure.failure("Opening the browser...\nsecondkey: nobody signed in within five minutes\n"), "Nobody signed in within five minutes")
        expectEqual(Azure.failure("Microsoft refused the sign-in: AADSTS50020"), "Microsoft refused the sign-in: AADSTS50020")
        expectEqual(Azure.failure(""), "The sign-in did not finish. Try again.")
        let older = "The installed SecondKey is older than this app and cannot store a sign-in. Update SecondKey."
        expectEqual(Azure.failure("secondkey: unknown command \"azure\"\nusage: secondkey COMMAND"), older)
        expectEqual(Azure.failure("usage: secondkey azure add|run|remove"), older)
    }

    await Tests.run("what is said of an Azure key names what is not protected, in the app's words") {
        let said = [Caveat.azure, Azure.covers, Azure.ends, CloudPane.notProtected(.azure),
                    TouchIDPromptView.cloudGives(.azure), TouchIDPromptView.cloudCopies(.azure)]
        expectContains(Caveat.azure, "about an hour")
        expectContains(Caveat.azure, "even after a lock")
        expectContains(Azure.covers, "everything the signed-in person can do in the tenant")
        expectContains(Azure.ends, "Sign In Again")
        expectContains(CloudPane.notProtected(.azure), "about an hour")
        expectContains(CloudPane.notProtected(.azure), "everything the signed-in person can do")
        expectContains(CloudPane.notProtected(.aws), "everything the access key can do")
        expectContains(TouchIDPromptView.cloudGives(.azure), "Azure tokens")
        expectContains(TouchIDPromptView.cloudCopies(.azure), "about an hour")
        expectContains(TouchIDPromptView.cloudGives(.aws), "the aws command")
        for text in said {
            let words = text.lowercased().split(whereSeparator: { !$0.isLetter }).map(String.init)
            for no in ["you", "your", "broker", "relay", "agent", "policy", "refresh"] {
                expect(!words.contains(no), "\(String(reflecting: text)) says \(no)")
            }
        }
        expectEqual(Azure.commands, ["secondkey az account list", "secondkey azure run -- terraform plan"])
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

    await Tests.run("a key of another Mac with no servers is read, and does not make the status unreadable") {
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        let k = try dec.decode(AgentMacKey.self, from: Data(#"{"name":"prod","servers":null,"by_here":true,"left":90}"#.utf8))
        expectEqual(k.servers, [])
        expect(k.byHere == true && k.left == 90, "the other fields are read as before")
    }

    await Tests.run("with the service installed the app talks to its socket and no other") {
        UserDefaults.standard.set("/tmp/another.sock", forKey: "socket")
        defer { UserDefaults.standard.removeObject(forKey: "socket") }
        expectEqual(AgentClient.resolve(installed: true, elsewhereCounts: false).path, AgentClient.systemSocket)
        expectEqual(AgentClient.resolve(installed: false, elsewhereCounts: true).path, "/tmp/another.sock")
    }

    await Tests.run("the terminal script quotes each word and runs the installed program") {
        let s = try Program.terminalScript([["key", "check", "prod"]], pause: true)
        expectEqual(s, "#!/bin/sh\nrm -f \"$0\"\n'\(Program.installed)' 'key' 'check' 'prod'\necho\necho 'Done. You can close this window.'\n")
        let hold = try Program.terminalScript([["ssh", "--key", "prod", "root@web1"]], pause: false, holdOnFailure: true)
        expectContains(hold, "'root@web1' || { s=$?; echo; echo \"It ended with status $s. Press Return to close this window.\"; read _; exit $s; }\n")
        let sudo = try Program.terminalScript([["admin", "key", "add", "prod"], ["key", "create", "prod"]], pause: false, sudo: true)
        expectContains(sudo, "\n/usr/bin/sudo '\(Program.installed)' 'admin' 'key' 'add' 'prod'\n/usr/bin/sudo '\(Program.installed)' 'key' 'create' 'prod'\n")
    }

    await Tests.run("a command for another Mac goes through ssh -t to that Mac, its program, quoted") {
        let s = try Program.terminalScript([["aws", "add"]], holdOnFailure: true, via: "ann@mini.local")
        expectContains(s, "'/usr/bin/ssh' '-t' '--' 'ann@mini.local' '\(Program.installed)' 'aws' 'add' ||")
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

    await Tests.run("making an iPhone ready opens secondkey phone ready as you, and a command that follows takes no odd word either") {
        try Phone.makeReady()
        expectContains(TestRecord.terminalScripts.last, "\n'\(Program.installed)' 'phone' 'ready' || {")
        expect(!(TestRecord.terminalScripts.last ?? "sudo").contains("sudo"), "nothing in it runs as root")
        expect((try? Program.terminalScript([["admin", "phone", "add", "a"]], sudo: true, then: [["phone", "$(id)"]])) == nil, "takes a bad word in what follows")
    }

    await Tests.run("pairing an iPhone opens the command as root in a terminal, and only for a name that is one") {
        try Phone.pair("anns-iphone")
        // The walk through the keys follows as you, never as root, and only once pairing went well.
        expectContains(TestRecord.terminalScripts.last, "\n/usr/bin/sudo '\(Program.installed)' 'admin' 'phone' 'add' 'anns-iphone' && '\(Program.installed)' 'phone' 'ready'\n")
        expectEqual(TestRecord.terminalScripts.count, 1, "one window")
        for bad in ["", "-x", "a b", "a;id", "$(id)", "--url=http://evil", "a/b", String(repeating: "a", count: 33), "телефон"] {
            do { try Phone.pair(bad); expect(false, "opened a terminal for \(String(reflecting: bad))") } catch {}
        }
        expectEqual(TestRecord.terminalScripts.count, 1, "and no window for the others")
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
                    entries: [[String: Any]] = [], held: String? = nil) throws -> ServerRecord {
            var json: [String: Any] = [
                "name": name, "address": address, "port": 22, "keys": keys, "users": users,
                "generated": generated, "entries": entries,
            ]
            if let held { json["held"] = held; json["held_at"] = address + ":22" }
            return try JSONDecoder().decode(ServerRecord.self, from: JSONSerialization.data(withJSONObject: json))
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
        let held = try server("nas", "203.0.113.9", keys: ["fleet"], users: ["root"], generated: 0, held: "your own ssh config has it at 192.168.1.20:22")
        expectEqual(held.held_at, "203.0.113.9:22", "the address to say yes to")
        expectEqual(ServerWritten.warning(held), "its name is already taken here", "a name left out of ssh_config says why")
        // An AWS account is in no ssh config and never will be: that is nothing to attend to.
        let account = try server("aws-111122223333", "sts.amazonaws.com", keys: ["aws-prod"], users: ["aws"], generated: 0)
        expectEqual(AddElsewhere.digitalocean.args, ["digitalocean", "add"])
        expectEqual(AddElsewhere.azure.args, ["azure", "add"])
        expect(account.isAccount, "the user aws and aws- with twelve digits is an AWS account, also from an older secondkey")
        expectEqual(ServerWritten.warning(account), nil, "an AWS account is not missing from ssh_config")
        let tenant = try server("azure-11111111-2222-3333-4444-555555555555", "login.microsoftonline.com", keys: ["azure-work"], users: ["azure"], generated: 0)
        expect(tenant.isAccount, "the user azure and azure- with a tenant's id is an Azure tenant")
        expectEqual(tenant.cloudKind, CloudKind.azure)
        expectEqual(ServerWritten.warning(tenant), nil, "an Azure tenant is not missing from ssh_config")
        let team = try server("digitalocean-66666666-7777-8888-9999-aaaaaaaaaaaa", "api.digitalocean.com", keys: ["do-shop"], users: ["digitalocean"], generated: 0)
        expect(team.isAccount, "the user digitalocean and digitalocean- with a team's id is a DigitalOcean team")
        expectEqual(team.cloudKind, CloudKind.digitalOcean)
        expectEqual(ServerWritten.warning(team), nil, "a DigitalOcean team is not missing from ssh_config")
        let named = try server("aws-111122223333", "10.0.0.7", keys: ["fleet"], users: ["root"], generated: 0)
        expectEqual(ServerWritten.warning(named), "not in SecondKey's ssh_config yet", "a server root logs in to, named like an account, is a server")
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

    await Tests.run("an approver is a passkey, this Mac's Touch ID, another Mac's or an iPhone's, by the name the broker gives it") {
        func a(_ name: String, _ code: String = "4f2a-91c7") -> Approver { Approver(AcceptedPasskey(approver: name, code: code), here: "mac") }
        expectEqual(a("owner").kind, .passkey)
        expectEqual(a("Touch ID on mac").kind, .thisMac)
        expectEqual(a("Touch ID on air").kind, .otherMac)
        expectEqual(a("Touch ID on air").name, "air")
        expectEqual(a("Face ID on anns-iphone").kind, .phone)
        expectEqual(a("Face ID on anns-iphone").name, "anns-iphone")
        // What removes each: an iPhone at the broker too, where this Mac runs it; the rest by code.
        expectEqual(a("owner").removal(service: true), ["trust", "remove", "4f2a-91c7"])
        expectEqual(a("Face ID on anns-iphone").removal(service: true), ["admin", "phone", "remove", "anns-iphone"])
        expectEqual(a("Face ID on anns-iphone").removal(service: false), ["trust", "remove", "4f2a-91c7"])
        expectEqual(a("owner", "4F2A-91C7-0B3D").removal(service: false), ["trust", "remove", "4F2A-91C7-0B3D"])
        expectEqual(a("owner", "4f2a 91c7").removal(service: true), nil)
        expectEqual(a("owner", "--help").removal(service: true), nil)
        expectEqual(a("Face ID on a;b").removal(service: true), nil)
        // Removing the only passkey says what follows.
        expectContains(removeWords(a("owner"), passkeys: 1), "Keys cannot be unlocked until another is added")
        expect(!removeWords(a("owner"), passkeys: 2).contains("only passkey"), "two passkeys")
    }

    await Tests.run("an unlock from the app is offered for no longer than the key allows or a day, and starts short") {
        expectEqual(unlockTimes(limit: 7200), [900, 1800, 3600, 7200])
        expectEqual(unlockTimes(limit: nil).last, 24 * 3600)
        expectEqual(unlockTimes(limit: 7 * 86400).last, 24 * 3600, "a long max_ttl alone: a day, and never past it")
        expectEqual(unlockTimes(limit: 7 * 86400, stays: true).suffix(2), [24 * 3600, 7 * 86400], "a key that stays unlocked: 7 days is the last choice")
        expectEqual(unlockDefault(unlockTimes(limit: 7 * 86400, stays: true), usual: 7 * 86400, preferred: 1800, stays: true), 1800, "and never picked already")
        expectEqual(unlockTimes(limit: 12 * 3600).last, 12 * 3600, "a key's longest unlock can be picked")
        expectEqual(unlockTimes(limit: 5400), [900, 1800, 3600, 5400], "also when it is none of the usual times")
        expectEqual(unlockTimes(limit: 600), [600], "a key with a shorter limit than any choice")
        expectEqual(unlockTimes(limit: 1800, usual: 300), [300, 900, 1800], "a key's own usual time is offered")
        expectEqual(unlockDefault(unlockTimes(limit: 1800, usual: 300), usual: 300, preferred: 1800), 300, "and picked")
        let times = unlockTimes(limit: nil)
        expectEqual(unlockDefault(times, usual: 7 * 86400, preferred: 1800), 86400, "a day at most by itself")
        expectEqual(unlockDefault(times, usual: 900, preferred: 1800), 900)
        // One rule with Connect: the key's own default unlock, else the time in General.
        expectEqual(unlockDefault(times, usual: 7200, preferred: 1800), 7200, "the key's own default, also when it is the longer")
        expectEqual(startSeconds(usual: 7200, preferred: 1800), 7200)
        expectEqual(startSeconds(usual: nil, preferred: 1800), 1800)
        expectEqual(unlockDefault(times, usual: nil, preferred: 3600), 3600)
        expectEqual(unlockDefault([600], usual: nil, preferred: 1800), 600)
    }

    await Tests.run("the Services and Approvers pages name the services and the relay by what they are for, never by their internal names") {
        let titles = Services.names.map { ServiceInfo(name: $0, installed: true, running: true).title }
        expectEqual(titles, ["Approval service", "Approval site", "Key service"])
        let shown = titles + Services.names.map { ServiceInfo(name: $0, installed: true, running: false) }.flatMap { [$0.role, $0.stopEffect] }
            + [Route.relay.title, Route.direct(tailscale: true).title, Route.direct(tailscale: false).title, Route.none.title]
        for text in shown {
            let low = text.lowercased()
            for no in ["signer", "front end", "local agent", "relay", "broker", "policy"] {
                expect(!low.contains(no), "\(text) says \(no)")
            }
        }
    }

    await Tests.run("a phone that stopped showing notifications is a warning with a title and one line, and none with ntfy or an iPhone app on") {
        let missed = NotifyPhone(id: "p1", service: "Apple", added: 1, tried: 9, shown: 2, missed: 3)
        let alone = try require(Notice.missed(NotifyStatus(ntfy: false, telegram: false, phones: [missed])), "a warning")
        expectEqual(alone.title, "Approval site notifications not shown on phone")
        expectEqual(alone.detail, "Last 3 missed. Requests may go unnoticed.", "rule 11")
        expect(Notice.missed(NotifyStatus(ntfy: false, telegram: false, phones: [missed], apps: ["iphone"])) == nil, "an iPhone with the app is notified")
        expect(Notice.missed(NotifyStatus(ntfy: true, telegram: false, phones: [missed])) == nil, "ntfy is on")
        expect(Notice.missed(NotifyStatus(ntfy: false, telegram: false, phones: [])) == nil, "no phone with the site")
        expect(Notice.missed(nil) == nil, "nothing known")
    }

    await Tests.run("the question before a key is deleted, replaced or taken off its servers says what it does and what stays elsewhere") {
        func key(_ k: [String: Any]) throws -> AgentKey {
            try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [k]])).keys?.first, "a key")
        }
        let prod = try key(agentKey("prod", hosts: ["web1", "db-1"]))
        expectContains(KeyActions.message(.delete, key: prod), "first removed from web1, db-1 using your own ssh")
        expectContains(KeyActions.message(.delete, key: prod), "If your own ssh cannot log in, it stops.")
        expectContains(KeyActions.message(.rotate, key: prod), "ssh access is checked first.")
        expectContains(KeyActions.message(.uninstall, key: prod), "removed from web1, db-1 using your own ssh")
        expectContains(KeyActions.message(.uninstall, key: prod), "this key stays on this Mac")
        expect(!KeyActions.message(.rotate, key: prod).contains("administrator"), "a key not in use needs no administrator")
        let used = try key(agentKey("prod", ["needs_admin": true]))
        expectContains(KeyActions.message(.rotate, key: used), AdminNote.words)
        expectContains(KeyActions.message(.delete, key: used), AdminNote.words)
        let git = try key(agentKey("github", hosts: ["github"], users: ["git"]))
        let aws = try key(agentKey("aws-prod", hosts: ["aws-111122223333"], users: ["aws"], ["cloud": ["cloud": "aws", "account": "111122223333"]]))
        let azure = try key(agentKey("azure-work", hosts: ["azure-11111111-2222-3333-4444-555555555555"], users: ["azure"],
                                     ["cloud": ["cloud": "azure", "account": "11111111-2222-3333-4444-555555555555"]]))
        let ocean = try key(agentKey("do-shop", hosts: ["digitalocean-66666666-7777-8888-9999-aaaaaaaaaaaa"], users: ["digitalocean"],
                                     ["cloud": ["cloud": "digitalocean", "account": "66666666-7777-8888-9999-aaaaaaaaaaaa"]]))
        let sign = try key(agentKey("rel", hosts: ["sign-release"], users: ["sign"]))
        // What a delete or a rotate does not undo is in its question, not in a paragraph above the buttons.
        for what in [AskState.What.delete, .rotate] {
            expectContains(KeyActions.message(what, key: git), "The git host accepts it until it is removed there")
            expectContains(KeyActions.message(what, key: aws), "still works at AWS until it is deleted in the IAM console")
            expectContains(KeyActions.message(what, key: azure), "Microsoft accepts the sign-in until it ends or is signed out")
            expectContains(KeyActions.message(what, key: ocean), "still works at DigitalOcean until it is deleted in the control panel")
            for k in [git, aws, azure, ocean] {
                expect(!KeyActions.message(what, key: k).contains("your own ssh"), "\(k.name) is on no server to log in to")
            }
        }
        expectContains(KeyActions.message(.delete, key: sign), "Existing signatures still verify")
        expectContains(KeyActions.message(.rotate, key: sign), "can sign nothing new")
        expectEqual(KeyActions.message(nil, key: prod), "")
    }

    await Tests.run("a cloud key with nothing stored is given what stores it, by its cloud") {
        func key(_ name: String, _ cloud: String, _ user: String) throws -> AgentKey {
            try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [
                agentKey(name, hosts: ["\(cloud)-1"], users: [user], ["cloud": ["cloud": cloud, "account": "1"]])]])).keys?.first, "a key")
        }
        expectEqual(UnlockButton.addWords(try key("aws-prod", "aws", "aws")), "Add Access Key…")
        expectEqual(UnlockButton.addWords(try key("azure-work", "azure", "azure")), "Sign In…")
        expectEqual(UnlockButton.addWords(try key("do-shop", "digitalocean", "digitalocean")), "Add API Token…")
    }

    await Tests.run("the sheet that moves a server opens on a new key named after it, or on a key that can take a key's only server") {
        func keys(_ k: [[String: Any]]) throws -> [AgentKey] {
            try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": k])).keys, "keys")
        }
        let all = try keys([agentKey("prod", hosts: ["web1", "db-1"]), agentKey("solo", hosts: ["web9"]), agentKey("web1", hosts: ["old"])])
        let s = MoveServerState()
        MoveServer.open(s, key: all[0], server: "web1", keys: all)
        expect(s.open, "open")
        expectEqual(s.target, "", "a new key")
        expectEqual(s.newName, "web1-key", "the server's name is a key's already")
        let one = MoveServerState()
        MoveServer.open(one, key: all[1], server: "web9", keys: all)
        expectEqual(one.target, "prod", "a key's only server goes to a key that exists")
        expect(ServerRowMenu.offered(all[0], "web1", keys: all), "a server of several has the menu")
        expect(!ServerRowMenu.offered(try keys([agentKey("alone", hosts: ["web9"])])[0], "web9", keys: []), "the only server of the only key has nothing to do")
    }

    await Tests.run("each key has the page of its kind: Git, Cloud, Signing, and Keys for a key of servers") {
        func key(_ k: [String: Any]) throws -> AgentKey {
            try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [k]])).keys?.first, "a key")
        }
        expectEqual(Pane.kind(of: try key(agentKey("github", hosts: ["github"], users: ["git"]))), Pane.git)
        expectEqual(Pane.kind(of: try key(agentKey("rel", hosts: ["sign-release"], users: ["sign"]))), Pane.signing)
        expectEqual(Pane.kind(of: try key(agentKey("aws-prod", hosts: ["aws-111122223333"], users: ["aws"], ["cloud": ["cloud": "aws", "account": "111122223333"]]))), Pane.cloud)
        let azure = try key(agentKey("azure-work", hosts: ["azure-11111111-2222-3333-4444-555555555555"], users: ["azure"],
                                     ["cloud": ["cloud": "azure", "account": "11111111-2222-3333-4444-555555555555", "stored": true, "identity": "dana@contoso.com"]]))
        expectEqual(Pane.kind(of: azure), Pane.cloud)
        expect(azure.isAzure, "the key is for Azure")
        expectEqual(azure.cloudKind, CloudKind.azure)
        expectEqual(azure.cloudWords, "Azure tenant 11111111-2222-3333-4444-555555555555")
        expectEqual(KeyPane.askWords(azure), "AI agents request an unlock through MCP. In Terminal: secondkey unlock azure-work, or secondkey az, which requests one itself.")
        let ocean = try key(agentKey("do-shop", hosts: ["digitalocean-66666666-7777-8888-9999-aaaaaaaaaaaa"], users: ["digitalocean"],
                                     ["cloud": ["cloud": "digitalocean", "account": "66666666-7777-8888-9999-aaaaaaaaaaaa", "stored": true, "identity": "dana@example.com, team Web Shop"]]))
        expectEqual(Pane.kind(of: ocean), Pane.cloud)
        expect(ocean.isDigitalOcean && !ocean.isAzure, "the key is for DigitalOcean")
        expectEqual(ocean.cloudWords, "DigitalOcean team 66666666-7777-8888-9999-aaaaaaaaaaaa")
        expectEqual(CloudPane.title(ocean), "Team 66666666-7777-8888-9999-aaaaaaaaaaaa")
        expectEqual(CloudPane.title(azure), "Tenant 11111111-2222-3333-4444-555555555555")
        expectEqual(KeyPane.askWords(ocean), "AI agents request an unlock through MCP. In Terminal: secondkey unlock do-shop, or secondkey doctl, which requests one itself.")
        expectEqual(cloudName("digitalocean"), "DigitalOcean")
        expectEqual(cloudName("aws"), "AWS")
        expectEqual(cloudName("azure"), "Azure")
        expectEqual(Pane.kind(of: try key(agentKey("prod"))), Pane.keys)
    }

    await Tests.run("search finds a server once with all its keys, takes every word typed, and finds keys, accounts and pages by name") {
        let rep = try AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [
            agentKey("prod", hosts: ["web1", "db1"]),
            agentKey("ops", hosts: ["web1"], users: ["deploy"]),
            agentKey("github", hosts: ["github"], users: ["git"]),
            agentKey("aws-prod", hosts: ["aws-111122223333"], users: ["aws"], ["cloud": ["cloud": "aws", "account": "111122223333"]]),
        ]]))
        let keys = rep.keys ?? []
        func find(_ q: String) -> [String] { Search.hits(q, keys: keys, macs: []).map { $0.kind.rawValue + " " + $0.title } }
        expectEqual(find("web1"), ["server web1"], "one result for a server under two keys")
        expectEqual(Search.hits("web1", keys: keys, macs: []).first?.detail, "10.0.0.1 · key prod, ops")
        expectEqual(Search.hits("web1", keys: keys, macs: []).first?.pane, Pane.server("web1"))
        expectEqual(find("deploy web"), ["server web1"], "by a user, and every word must be there")
        expectEqual(find("deploy db"), [], "db1 has no user deploy")
        expectEqual(find("1111"), ["cloud AWS account 111122223333"])
        expectEqual(find("github"), ["git 10.0.0.1", "key github"], "the host, as its address names it, and the key")
        expectEqual(find("PROD"), ["server db1", "server web1", "cloud AWS account 111122223333", "key prod", "key aws-prod"], "case does not count")
        expectEqual(find("notif"), ["page Notifications"])
        expectEqual(find("   "), [], "nothing typed finds nothing")
        expectEqual(Search.pages.prefix(9).map(\.title), ["Servers", "Git", "Cloud", "Signing", "Keys", "Map", "Approvers", "Activity", "Notifications"],
                    "Command-1 to 9, in the sidebar's order")
    }

    await Tests.run("Setup counts only what is needed, names the key that waits, and leaves the sidebar once hidden") {
        func key(_ name: String, _ status: String) throws -> AgentKey {
            try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey(name, status: status)]])).keys?.first, "a key")
        }
        func states(_ steps: [SetupStep]) -> [String] { steps.map { "\($0.id) \($0.state)" } }
        let quiet = NotifyStatus(ntfy: false, telegram: false)
        let empty = Setup.steps(passkeys: 0, keys: [], touchID: nil, phones: 0, notify: nil, loginItem: nil)
        expectEqual(states(empty), ["passkey todo", "key todo", "confirm todo", "touchid optional", "iphone optional"], "what is not known is not listed")
        expectEqual(Setup.left(empty), 3)
        expect(empty.first { $0.id == "confirm" }?.button == nil, "nothing to confirm before there is a key")

        let waits = Setup.steps(passkeys: 1, keys: [try key("prod", "ready"), try key("staging", "unconfirmed")], touchID: nil, phones: 0,
                                notify: quiet, loginItem: false)
        expectEqual(states(waits), ["passkey done", "key done", "confirm todo", "notify todo", "touchid optional", "iphone optional", "login optional"])
        expectEqual(waits.first { $0.id == "confirm" }?.key, "staging")
        expectEqual(waits.first { $0.id == "confirm" }?.button, "Open staging")
        expectEqual(Setup.left(waits), 2)

        let done = Setup.steps(passkeys: 2, keys: [try key("prod", "ready")], touchID: AgentTouchID(state: "allowed", code: "c"), phones: 1,
                               notify: NotifyStatus(ntfy: false, telegram: false, apps: ["iphone"]), loginItem: true)
        expect(done.allSatisfy { $0.state == .done }, "all done")
        expect(!Setup.shown(done, hidden: false), "nothing left: no row")

        let rest = Setup.steps(passkeys: 1, keys: [try key("prod", "ready")], touchID: AgentTouchID(state: "offered", code: "c"), phones: 0,
                               notify: NotifyStatus(ntfy: true, telegram: false), loginItem: true)
        expectEqual(Setup.left(rest), 0)
        expectEqual(rest.first { $0.id == "touchid" }?.detail, "Waiting for a passkey to allow it on the approval site.")
        expect(Setup.shown(rest, hidden: false), "the optional steps stay until hidden")
        expect(!Setup.shown(rest, hidden: true), "hidden")
        expect(Setup.shown(waits, hidden: true), "a step that is needed brings it back")

        // On this Mac only (the approval site on localhost) no phone is needed: notifications are
        // a choice there, and the step says where a waiting request shows.
        let here = Setup.steps(passkeys: 1, keys: [try key("prod", "ready")], touchID: nil, phones: 0, notify: quiet, loginItem: true,
                               siteOnThisMac: true)
        expectEqual(here.first { $0.id == "notify" }?.state, .optional)
        expectEqual(here.first { $0.id == "notify" }?.detail, "The menu bar shows a waiting request. No phone is notified.")
        expectEqual(Setup.left(here), 0)
        for step in here + waits + empty where step.id != "iphone" && step.id != "notify" {
            expect(!step.detail.lowercased().contains("phone"), "\(step.id) speaks of a phone: \(step.detail)")
        }
    }

    await Tests.run("a locked key's line says only which approver cannot take it yet; how a program requests an unlock is by its kind") {
        func key(_ k: [String: Any]) throws -> AgentKey {
            try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [k]])).keys?.first, "a key")
        }
        let prod = try key(agentKey("prod"))
        expectEqual(KeyPane.lockedWords(prod, touchIDOn: false), "")
        expectEqual(KeyPane.lockedWords(prod, touchIDOn: true), "")
        let next = try key(agentKey("prod", ["touch_id": "next", "phones_next": ["iphone"]]))
        expectEqual(KeyPane.lockedWords(next, touchIDOn: true),
                    "Touch ID can approve this key after its next approval with a passkey. "
                    + "iphone can approve this key after its next approval with a passkey.")
        expectEqual(KeyPane.lockedWords(next, touchIDOn: false), "iphone can approve this key after its next approval with a passkey.")
        expectEqual(KeyPane.askWords(prod), "AI agents request an unlock through MCP. Connect requests one for the Terminal window it opens.")
        expectEqual(KeyPane.askWords(try key(agentKey("github", hosts: ["github"], users: ["git"]))),
                    "AI agents request an unlock through MCP. In Terminal: secondkey unlock github. git push and pull then work in that window.")
    }

    await Tests.run("a story of the Activity says what was asked, who decided with what, and how it ended, with a word for each outcome") {
        func story(_ status: String, key: String? = "prod", hosts: [String] = ["web1", "web2"], user: String = "root",
                   _ change: (inout ActivityStory) -> Void = { _ in }) -> ActivityStory {
            var st = ActivityStory(time: 0, agent: "mac", user: user, mode: "key", hosts: hosts, status: status, key: key)
            change(&st)
            return st
        }
        let live = story("live") { $0.approver = "ann"; $0.passkey = true; $0.granted = 1800; $0.signatures = 1; $0.program = "claude"; $0.scope = "session" }
        expectEqual(ActivityWords.what(live), "web1, web2 as root")
        expectEqual(ActivityWords.asker(live), "claude")
        expectEqual(ActivityWords.detail(live), "Approved by ann with a passkey for 30 min · 1 login")
        expectEqual(ActivityWords.outcome(live).word, "Unlocked")
        let fewer = story("released", hosts: ["a", "b", "c", "d", "e"]) { $0.limited = ["a", "b"]; $0.approver = "Touch ID"; $0.passkey = true; $0.granted = 3600; $0.scope = "any" }
        expectEqual(ActivityWords.what(fewer), "a, b of 5 servers as root")
        expectEqual(ActivityWords.asker(fewer), "For any program")
        expectEqual(ActivityWords.detail(fewer), "Approved by Touch ID on this Mac for 1 h · locked at this Mac")
        expectEqual(ActivityWords.outcome(fewer).word, "Locked")
        let phone = story("revoked") { $0.approver = "Face ID on iphone"; $0.passkey = true; $0.granted = 600; $0.endedBy = "ann" }
        expectEqual(ActivityWords.detail(phone), "Approved by Face ID on iphone for 10 min · locked early by ann")
        let aws = story("ended", key: "aws-prod", hosts: ["aws-123456789012"], user: "aws") { $0.approver = "ann"; $0.passkey = true; $0.granted = 900; $0.signatures = 2 }
        expectEqual(ActivityWords.what(aws), "AWS account 123456789012")
        expectEqual(ActivityWords.detail(aws), "Approved by ann with a passkey for 15 min · ended on time · credentials issued 2 times")
        let azure = story("ended", key: "azure-work", hosts: ["azure-11111111-2222-3333-4444-555555555555"], user: "azure") { $0.approver = "ann"; $0.passkey = true; $0.granted = 900; $0.signatures = 3 }
        expectEqual(ActivityWords.what(azure), "Azure tenant 11111111-2222-3333-4444-555555555555")
        expectEqual(ActivityWords.detail(azure), "Approved by ann with a passkey for 15 min · ended on time · tokens issued 3 times")
        expectEqual(ActivityWords.what(story("ended", hosts: ["web1"], user: "azure")), "web1 as azure", "a user named azure on a server is a login")
        let ocean = story("ended", key: "do-shop", hosts: ["digitalocean-66666666-7777-8888-9999-aaaaaaaaaaaa"], user: "digitalocean") { $0.approver = "Touch ID"; $0.passkey = true; $0.granted = 1800; $0.signatures = 3 }
        expectEqual(ActivityWords.what(ocean), "DigitalOcean team 66666666-7777-8888-9999-aaaaaaaaaaaa")
        expectEqual(ActivityWords.detail(ocean), "Approved by Touch ID on this Mac for 30 min · ended on time · use reported 3 times")
        let sign = story("ended", key: "release", hosts: ["sign-secondkey-release"], user: "sign") { $0.signatures = 3 }
        expectEqual(ActivityWords.what(sign), "Signing files as secondkey-release")
        expectEqual(ActivityWords.detail(sign), "Approved · ended on time · 3 files signed")
        expectEqual(ActivityWords.what(story("ended", user: "root@web1,ubuntu@web2,root@web3")), "web1, web2 as root, ubuntu")
        let site = story("ended") { $0.opened = true }
        expectEqual(ActivityWords.asker(site), "Started on the approval site")
        let cert = story("ended", key: nil, hosts: ["vm1"]) { $0.mode = "command"; $0.certificates = 1 }
        expectEqual(ActivityWords.what(cert), "command as root on vm1")
        expectEqual(ActivityWords.outcome(story("live", key: nil)).word, "Active")
        // Every outcome has a word and a symbol of its own kind, so colour alone never says it.
        let words = ["pending": "Waiting", "ended": "Ended", "denied": "Denied", "expired": "Not answered", "cancelled": "Withdrawn", "refused": "Refused",
                     "revoked": "Locked early", "something new": "Unknown"]
        for (status, word) in words {
            let o = ActivityWords.outcome(story(status))
            expectEqual(o.word, word, status)
            expect(!o.symbol.isEmpty, "\(status) has a symbol")
        }
        expectEqual(ActivityWords.detail(story("denied") { $0.approver = "ann"; $0.passkey = true }), "Denied by ann with a passkey")
        expectEqual(ActivityWords.detail(story("refused", hosts: []) { $0.why = "the key is not confirmed" }), "Refused: the key is not confirmed")
        expectEqual(ActivityWords.what(story("refused", hosts: [])), "", "a refused request that names no server")
        // This Mac would not unlock: said before all else, in fixed words, and nobody's name for who ended it.
        let not = story("revoked") { $0.refused = "unknown"; $0.endedBy = "agent"; $0.approver = "mallory"; $0.passkey = true; $0.granted = 600 }
        expectEqual(ActivityWords.outcome(not).word, "Not unlocked")
        expectEqual(ActivityWords.detail(not), "Approved by mallory with a passkey for 10 min · locked early")
        expectEqual(ActivityWords.refused("unknown"), "The approval was signed by a passkey this Mac does not accept.")
        expectEqual(ActivityWords.refused("a code from a later version"), "The reason is not known to this version.")
        // What the record says in its own sentence is shown without the internal word.
        let own = story("revoked") { $0.endedBy = "the broker, which could not write the release to its log" }
        expectEqual(ActivityWords.detail(own), "Approved · locked early: the approval service, which could not write the release to its log")
        for text in [ActivityWords.footer, ActivityWords.about] + ["no-list", "no-proof", "unknown", "signature", "other", "more", "stale", "recipient", "memory", "password", "?"].map(ActivityWords.refused) {
            let low = text.lowercased()
            expect(!low.contains("broker") && !low.contains("relay") && !low.contains("local agent") && !low.contains("you"), "the Activity page says \(text)")
        }
    }
}
