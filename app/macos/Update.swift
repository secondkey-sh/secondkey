// Getting a newer SecondKey: from its releases on GitHub, where each package carries a signature by
// the release key whose public half this app carries, or from a package already on this Mac.
// A release is installed as root after the system's administrator dialog: root checks the
// signature again, on a copy only root can write, so nothing can change the package between the
// check and the installing. A package on this Mac is opened in Apple's Installer, which shows what
// goes where and asks for an administrator; the app says whether it carries the signature.

import AppKit
import CryptoKit
import SwiftUI

enum Update {
    // Where a package is likely to be: the dist folder of a build of this app, and Downloads.
    static func candidates() -> [URL] {
#if PROBE
        if probeMadeUp != nil { return [] }
#endif
        var dirs: [URL] = []
        let bundle = Bundle.main.bundleURL
        if bundle.deletingLastPathComponent().lastPathComponent == "dist" { dirs.append(bundle.deletingLastPathComponent()) }
        if let d = UserDefaults.standard.string(forKey: "packageFolder") { dirs.append(URL(fileURLWithPath: d)) }
        dirs.append(FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads"))
        var out: [URL] = []
        for d in dirs {
            let files = (try? FileManager.default.contentsOfDirectory(at: d, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
            out += files.filter { $0.lastPathComponent.hasPrefix("SecondKey-") && $0.pathExtension == "pkg" }
        }
        return out.sorted { modified($0) > modified($1) }
    }

    static func modified(_ u: URL) -> Date {
        (try? u.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
    }

    // The version in the package's name: SecondKey-VERSION.pkg.
    static func version(_ u: URL) -> String {
        String(u.deletingPathExtension().lastPathComponent.dropFirst("SecondKey-".count))
    }

    static var installedVersion: String? {
#if PROBE
        if probeMadeUp != nil { return Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String }
#endif
        return (try? String(contentsOfFile: "/Library/SecondKey/VERSION", encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func choose() -> URL? {
        let panel = NSOpenPanel()
        panel.title = "Choose a SecondKey package"
        panel.allowedContentTypes = [.init(filenameExtension: "pkg")!]
        panel.allowsMultipleSelection = false
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let u = panel.url else { return nil }
        UserDefaults.standard.set(u.deletingLastPathComponent().path, forKey: "packageFolder")
        return u
    }

    // What root does with a checked release, the same text as AS_ROOT in
    // packaging/macos/install.sh, where it is explained (a test compares them). No apostrophe in
    // it: the shell gets it between two.
    static let asRoot = #"""
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
trap "" PIPE HUP
stop() { echo "$1" >&2; exit 1; }
d=$(mktemp -d /var/root/secondkey-install.XXXXXX) || stop "could not make a folder for the package"
trap "rm -rf $d" EXIT
echo "$1" | base64 -D > "$d/signers"
echo "$2" | base64 -D > "$d/manifest"
echo "$3" | base64 -D > "$d/sig"
ssh-keygen -Y verify -f "$d/signers" -I secondkey-release -n secondkey-release -s "$d/sig" < "$d/manifest" >/dev/null 2>&1 ||
  stop "the release is not signed with the SecondKey release key: nothing installed"
[ "$(plutil -extract version raw -o - "$d/manifest")" = "$4" ] || stop "the signed release is not version $4: nothing installed"
cp "$5" "$d/SecondKey.pkg" || stop "could not copy the package: nothing installed"
[ "$(shasum -a 256 "$d/SecondKey.pkg" | cut -d" " -f1)" = "$(plutil -extract sha256 raw -o - "$d/manifest")" ] ||
  stop "the package was changed after it was downloaded: nothing installed"
installer -pkg "$d/SecondKey.pkg" -target / || stop "the installer stopped"
"""#

    // The AppleScript that asks for an administrator and runs asRoot with the release's words:
    // the release key, the manifest, its signature, the version and the downloaded package.
    static func rootInstall(_ l: Release.Latest, _ pkg: URL, signers: String) throws -> String {
        let words = [Data(signers.utf8).base64EncodedString(), l.manifest.base64EncodedString(), l.sig.base64EncodedString(), l.version, pkg.path]
        for w in words where w.range(of: "^[A-Za-z0-9+/=._-]+$", options: .regularExpression) == nil {
            throw ProvisionError.badInput("The release contains unexpected characters (\"\(w.prefix(80))\"). Nothing was installed.")
        }
        guard Release.isVersion(l.version), !asRoot.contains("'") else { throw ProvisionError.badInput("The release information is not valid. Nothing was installed.") }
        let shell = (["/bin/sh", "-c", asRoot, "sh"] + words).map { "'\($0)'" }.joined(separator: " ")
        let literal = shell.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
        return "do shell script \"\(literal)\" with prompt \"SecondKey wants to install SecondKey \(l.version), the release it downloaded and checked.\" "
            + "with administrator privileges"
    }

    // Whether a package on this Mac carries the release key's signature: its own (NAME.pkg.sig)
    // or its signed manifest's (SecondKey-VERSION.json and .sig), in the same folder.
    enum Signature: Equatable {
        case signed, unsigned, bad
        var words: String {
            switch self {
            case .signed: return "Signed with the SecondKey release key."
            case .unsigned: return "Not verified. This package has no signature, so its origin is unknown."
            case .bad: return "The signature does not match the SecondKey release key. Do not install this package."
            }
        }
    }

    static func check(_ pkg: URL, signers: String? = Release.signers) async -> Signature {
        func beside(_ name: String) -> Data? { try? Data(contentsOf: pkg.deletingLastPathComponent().appendingPathComponent(name)) }
        let manifestName = pkg.deletingPathExtension().lastPathComponent + ".json"
        guard let signers, let data = try? Data(contentsOf: pkg) else { return .unsigned }
        if let manifest = beside(manifestName), let sig = beside(manifestName + ".sig") {
            guard (try? await Release.verify(manifest, sig, signers)) == true,
                  let l = try? JSONDecoder().decode(Release.Latest.self, from: manifest),
                  l.pkg == pkg.lastPathComponent, l.sha256 == Release.digest(data) else { return .bad }
            return .signed
        }
        guard let sig = beside(pkg.lastPathComponent + ".sig") else { return .unsigned }
        return (try? await Release.verify(data, sig, signers)) == true ? .signed : .bad
    }

    static func install(_ u: URL) {
        NSWorkspace.shared.open([u], withApplicationAt: URL(fileURLWithPath: "/System/Library/CoreServices/Installer.app"),
                                configuration: NSWorkspace.OpenConfiguration())
    }
}

// The message, with a way to act on it.
struct UpdateOffer: View {
    let reason: String
    var package: URL? = nil
    @StateObject private var state = OfferState()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(reason, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange).font(.callout).fixedSize(horizontal: false, vertical: true)
            if let v = Update.installedVersion {
                Text("Installed: \(v)").font(.caption).foregroundStyle(.secondary)
            }
            SiteUpdate()
            Text("Or install a package from this Mac:").font(.caption).foregroundStyle(.secondary)
            HStack {
                if let pkg = state.found {
                    Text("\(pkg.lastPathComponent), \(Update.modified(pkg).formatted(date: .abbreviated, time: .shortened))")
                        .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                } else {
                    Text("No SecondKey package found in Downloads or the build folder.").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Choose…") { if let u = Update.choose() { state.found = u } }
                if state.found != nil {
                    // Not the prominent one: the release above is the one that is checked to the end.
                    Button("Install…") { state.confirm = true }.disabled(state.check == nil || state.check == .bad)
                }
            }
            if state.found != nil, let c = state.check {
                Label(c.words, systemImage: c == .signed ? "checkmark.seal" : "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(c == .signed ? Color.secondary : .orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        // Not on the main thread: the first look into Downloads has macOS ask whether the app
        // may, and the window must not stand still behind that question.
        .task { if state.found == nil { state.found = await state.first(package) } }
        .task(id: state.found) { await state.look() }
        .confirmationDialog("Install \(state.found.map(Update.version) ?? "this package")?", isPresented: $state.confirm,
                            titleVisibility: .visible) {
            Button("Open in Installer") { Task { await state.open() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Installer requires an administrator password. Installing restarts SecondKey, locks all unlocked keys and reopens this app. "
                + (state.check == .signed
                    ? "The package is signed with the release key. The signature does not show how old the package is, "
                        + "and a program on this Mac could change the file before Installer reads it."
                    : "This package is not verified. Install it only if its source is trusted."))
        }
    }
}

@MainActor
final class OfferState: ObservableObject {
    @Published var found: URL?
    @Published var check: Update.Signature?
    @Published var confirm = false

    // The package to offer: the one given, else the newest found, looked for off the main thread.
    func first(_ package: URL?, among candidates: @escaping () -> [URL] = Update.candidates) async -> URL? {
        if let package { return package }
        return await offPool { candidates().first }
    }

    func look() async {
        check = nil
        guard let u = found else { return }
        let c = await Update.check(u)
        if found == u { check = c }
    }

    // Looks once more just before, since the file may have changed while the window was open.
    func open() async {
        guard let u = found, let said = check else { return }
        await look()
        if check == said, said != .bad { Update.install(u) }
    }
}

// The releases on GitHub, one per version, tagged vVERSION, made by packaging/macos/release.sh:
// latest.json names the newest package, and each file has a .sig beside it. Whatever serves
// them is not trusted: the manifest's signature and the package's SHA-256 are.
enum Release {
    static var releases: String {
        UserDefaults.standard.string(forKey: "releases") ?? "https://github.com/secondkey-sh/secondkey/releases"
    }
    static var host: String { URL(string: releases)?.host ?? releases }

    struct Latest: Decodable, Equatable {
        let version: String
        let pkg: String
        let sha256: String?
        // The manifest as it was signed and its signature, for root to check again.
        var manifest = Data()
        var sig = Data()
        enum CodingKeys: String, CodingKey { case version, pkg, sha256 }
    }

    // The release key this build carries; nil in a build made without one.
    static var signers: String? {
        guard let u = Bundle.main.url(forResource: "release-signers", withExtension: nil),
              let s = try? String(contentsOf: u, encoding: .utf8), s.hasPrefix("secondkey-release ") else { return nil }
        return s
    }

    static func isVersion(_ v: String) -> Bool { v.range(of: "^[0-9]+(\\.[0-9]+)*$", options: .regularExpression) != nil }

    // Whether a is newer than b. A build named after a commit, not a number, is older than any
    // release.
    static func newer(_ a: String, than b: String?) -> Bool {
        guard isVersion(a) else { return false }
        guard let b, isVersion(b) else { return true }
        let x = a.split(separator: ".").map { Int($0) ?? 0 }, y = b.split(separator: ".").map { Int($0) ?? 0 }
        for i in 0..<max(x.count, y.count) {
            let p = i < x.count ? x[i] : 0, q = i < y.count ? y[i] : 0
            if p != q { return p > q }
        }
        return false
    }

    // The newest release, from its manifest, but only if the manifest carries the release key's
    // signature: it names the version, the file and the package's SHA-256, so an older signed
    // package cannot be offered under a newer name.
    static func latest() async throws -> Latest {
        guard let signers else { throw ProvisionError.failed("This build of the app cannot verify releases.") }
        let manifest = try await fetch("latest/download/latest.json")
        let sig = try await fetch("latest/download/latest.json.sig")
        guard try await verify(manifest, sig, signers) else {
            throw ProvisionError.failed("The latest release is not signed with the SecondKey release key.")
        }
        var l = try JSONDecoder().decode(Latest.self, from: manifest)
        l.manifest = manifest
        l.sig = sig
        guard isVersion(l.version), l.pkg == "SecondKey-\(l.version).pkg",
              let sha = l.sha256, sha.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw ProvisionError.failed("The release information is not valid. Nothing was installed.")
        }
        return l
    }

    private static func fetch(_ path: String) async throws -> Data {
#if TESTS
        throw ProvisionError.failed("The tests ask no release site.")
#endif
        guard let u = URL(string: releases + "/" + path) else { throw ProvisionError.failed("The releases address is not valid.") }
        let (data, resp) = try await URLSession.shared.data(from: u)
        if let h = resp as? HTTPURLResponse, h.statusCode != 200 {
            throw ProvisionError.failed("The latest release is missing \(u.lastPathComponent).")
        }
        return data
    }

    // ssh-keygen -Y verify, the same check install.sh makes.
    static func verify(_ data: Data, _ sig: Data, _ signers: String) async throws -> Bool {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("secondkey-verify-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("data"), sigFile = dir.appendingPathComponent("data.sig"),
            signersFile = dir.appendingPathComponent("signers")
        try data.write(to: file)
        try sig.write(to: sigFile)
        try signers.write(to: signersFile, atomically: true, encoding: .utf8)
        return await withCheckedContinuation { cont in
            DispatchQueue.global().async {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
                p.arguments = ["-Y", "verify", "-f", signersFile.path, "-I", "secondkey-release", "-n", "secondkey-release", "-s", sigFile.path]
                p.standardInput = try? FileHandle(forReadingFrom: file)
                p.standardOutput = FileHandle.nullDevice
                p.standardError = FileHandle.nullDevice
                guard (try? p.run()) != nil else { cont.resume(returning: false); return }
                p.waitUntilExit()
                cont.resume(returning: p.terminationStatus == 0)
            }
        }
    }

    static func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

    // Downloads the package the signed manifest names, and returns it only if its SHA-256 is the
    // one the manifest gives.
    static func download(_ l: Latest) async throws -> URL {
        guard let sha = l.sha256 else { throw ProvisionError.failed("The release information has no checksum.") }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("secondkey-release-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let pkg = dir.appendingPathComponent(l.pkg)
        guard let u = URL(string: releases + "/download/v\(l.version)/" + l.pkg) else { throw ProvisionError.failed("The releases address is not valid.") }
        let (tmp, resp) = try await URLSession.shared.download(from: u)
        if let h = resp as? HTTPURLResponse, h.statusCode != 200 { throw ProvisionError.failed("Could not download \(l.pkg).") }
        try FileManager.default.moveItem(at: tmp, to: pkg)
        guard digest(try Data(contentsOf: pkg, options: .alwaysMapped)) == sha else {
            try? FileManager.default.removeItem(at: dir)
            throw ProvisionError.failed("The downloaded package does not match the signed release. Nothing was installed.")
        }
        return pkg
    }
}

// The newest release, and installing it.
struct SiteUpdate: View {
    @EnvironmentObject var store: Store
    @StateObject private var state = SiteUpdateState()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                if state.checking {
                    ProgressView().controlSize(.small)
                    Text("Checking for updates…").font(.callout).foregroundStyle(.secondary)
                } else if let l = state.latest {
                    if Release.newer(l.version, than: Update.installedVersion) {
                        Text("SecondKey \(l.version) is available.").font(.callout)
                    } else {
                        Text("Up to date. The newest release is \(l.version).").font(.callout).foregroundStyle(.secondary)
                    }
                } else if let e = state.error {
                    Text(e).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("Check") { Task { await state.check() } }.disabled(state.checking || state.working)
                if let l = state.latest, Release.newer(l.version, than: Update.installedVersion) {
                    Button(state.working ? "Installing…" : "Download and Install…") { state.confirm = true }
                        .buttonStyle(.borderedProminent).disabled(state.working || Release.signers == nil)
                }
            }
            if let e = state.installError {
                Label(e, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if Release.signers == nil {
                Text("This build cannot verify downloads. Install a package from this Mac instead.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .task { await state.check() }
        .confirmationDialog("Install SecondKey \(state.latest?.version ?? "")?", isPresented: $state.confirm, titleVisibility: .visible) {
            Button("Download and Install") { Task { await state.install(store.asRoot) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The release is downloaded from \(Release.host) and its signature is verified twice: by this app, then again as administrator "
                + "before it is installed. Requires an administrator password. Installing restarts SecondKey, locks all unlocked keys "
                + "and reopens this app.")
        }
    }
}

@MainActor
final class SiteUpdateState: ObservableObject {
    @Published var latest: Release.Latest?
    @Published var error: String?
    // A failed download or check, shown apart from the version on offer.
    @Published var installError: String?
    @Published var checking = false
    @Published var working = false
    @Published var confirm = false

    func check() async {
        checking = true
        defer { checking = false }
        do {
            latest = try await Release.latest()
            error = nil
        } catch {
            latest = nil
            self.error = "Could not check for updates. \(error.localizedDescription)"
        }
    }

    // asRoot is Store.asRoot: the administrator dialog, and then this app waits. The package closes
    // this app near the end; the installing goes on without it.
    func install(_ asRoot: (_ program: String, _ appleScript: String) throws -> String) async {
        guard let l = latest, let signers = Release.signers else { return }
        working = true
        installError = nil
        defer { working = false }
        do {
            let pkg = try await Release.download(l)
            defer { try? FileManager.default.removeItem(at: pkg.deletingLastPathComponent()) }
            _ = try asRoot("/bin/sh", Update.rootInstall(l, pkg, signers: signers))
        } catch {
            installError = error.localizedDescription
        }
    }
}
