import Foundation

/// What an unlock opens, read from the facts that are signed: the users and the names of the
/// servers, as `internal/wire` reads them (`CloudOfText`, `SignOf`, `GitKeyUsers`). The app
/// says a different sentence for each, as the approval pages do; nothing here adds a fact.
public enum Opens: Equatable {
    /// Logins on servers.
    case servers
    /// A git host: every repository the account can reach.
    case git
    /// AWS credentials, for these accounts.
    case aws([String])
    /// Azure tokens, for these tenants, by their ids: everything the person signed in on the
    /// Mac may do there with the az command. A token a program was handed works for about an
    /// hour after it was made, also after the time is up or the key is locked.
    case azure([String])
    /// DigitalOcean's API, for these teams, by their ids: everything the API token kept on the
    /// Mac may do there. The program gets no token, only the answers; an answer that holds a
    /// secret of its own (a cluster's kubeconfig, a database's password) works after a lock.
    case digitalocean([String])
    /// Signatures on files, as these namespaces.
    case sign([String])
}

extension PhoneRequest {
    public var opens: Opens {
        func all(_ pattern: String) -> [String]? {
            var out: [String] = []
            for host in hosts {
                guard let m = host.range(of: pattern, options: .regularExpression), m == host.startIndex..<host.endIndex,
                      let dash = host.firstIndex(of: "-") else { return nil }
                out.append(String(host[host.index(after: dash)...]))
            }
            return out.isEmpty ? nil : out
        }
        if user == "aws", let accounts = all("^aws-[0-9]{12}$") { return .aws(accounts) }
        if user == "azure", let tenants = all("^azure-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$") { return .azure(tenants) }
        if user == "digitalocean", let teams = all("^digitalocean-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$") { return .digitalocean(teams) }
        if user == "sign", let names = all("^sign-[A-Za-z0-9][A-Za-z0-9._-]{0,58}$") { return .sign(names) }
        if user == "git" { return .git }
        return .servers
    }

    /// Whether the signed users name a user for single servers ("root@web1,ubuntu@proxy") and
    /// not the same ones for every server ("root,ubuntu").
    public var usersPerServer: Bool { user.contains("@") }

    /// The users the unlock may log in as on one of its servers, from the signed text.
    public func users(on host: String) -> [String] {
        user.split(separator: ",").compactMap { part in
            let pair = part.split(separator: "@", maxSplits: 1)
            if pair.count == 1 { return String(pair[0]) }
            return pair[1] == host ? String(pair[0]) : nil
        }
    }
}
