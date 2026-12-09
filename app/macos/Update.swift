// Getting a newer SecondKey: from its releases on GitHub, where each package carries a signature by
// the release key whose public half this app carries, or from a package already on this Mac.
// Either way it is opened in Apple's Installer, which shows what goes where and asks for an
// administrator; the app never installs anything by itself.

import AppKit
import CryptoKit
import SwiftUI

enum Update {
    // Where a package is likely to be: the dist folder of a build of this app, and Downloads.
    static func candidates() -> [URL] {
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
        (try? String(contentsOfFile: "/Library/SecondKey/VERSION", encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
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

    static func install(_ u: URL) {
        NSWorkspace.shared.open([u], withApplicationAt: URL(fileURLWithPath: "/System/Library/CoreServices/Installer.app"),
                                configuration: NSWorkspace.OpenConfiguration())
    }
}

// The message, with a way to act on it.
struct UpdateOffer: View {
    let reason: String
    @StateObject private var state = OfferState()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(reason, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange).font(.callout).fixedSize(horizontal: false, vertical: true)
            if let v = Update.installedVersion {
                Text("Installed: \(v)").font(.caption).foregroundStyle(.secondary)
            }
            SiteUpdate()
            Text("Or a package on this Mac:").font(.caption).foregroundStyle(.secondary)
            HStack {
                if let pkg = state.found {
                    Text("\(pkg.lastPathComponent), \(Update.modified(pkg).formatted(date: .abbreviated, time: .shortened))")
                        .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                } else {
                    Text("No SecondKey package in the build folder or Downloads.").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Choose…") { if let u = Update.choose() { state.found = u; state.confirm = true } }
                if state.found != nil {
                    Button("Install…") { state.confirm = true }.buttonStyle(.borderedProminent)
                }
            }
        }
        .onAppear { state.found = Update.candidates().first }
        .confirmationDialog("Install \(state.found.map(Update.version) ?? "this package")?", isPresented: $state.confirm,
                            titleVisibility: .visible) {
            Button("Open in Installer") { if let u = state.found { Update.install(u) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Apple's Installer shows what it puts where and asks for an administrator. Installing restarts the SecondKey "
                + "services, which locks every unlocked key, and opens the new app in place of this one. The package is not "
                + "signed: install only one you built or got from someone you trust.")
        }
    }
}

final class OfferState: ObservableObject {
    @Published var found: URL?
    @Published var confirm = false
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
        guard let signers else { throw ProvisionError.failed("This build of the app carries no release key, so it checks no release.") }
        let manifest = try await fetch("latest/download/latest.json")
        let sig = try await fetch("latest/download/latest.json.sig")
        guard try await verify(manifest, sig, signers) else {
            throw ProvisionError.failed("The latest release's latest.json is not signed with the SecondKey release key.")
        }
        let l = try JSONDecoder().decode(Latest.self, from: manifest)
        guard isVersion(l.version), l.pkg == "SecondKey-\(l.version).pkg",
              let sha = l.sha256, sha.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw ProvisionError.failed("The release manifest is not one the app can use.")
        }
        return l
    }

    private static func fetch(_ path: String) async throws -> Data {
#if TESTS
        throw ProvisionError.failed("The tests ask no release site.")
#endif
        guard let u = URL(string: releases + "/" + path) else { throw ProvisionError.failed("Bad releases address.") }
        let (data, resp) = try await URLSession.shared.data(from: u)
        if let h = resp as? HTTPURLResponse, h.statusCode != 200 {
            throw ProvisionError.failed("The latest release has no \(u.lastPathComponent).")
        }
        return data
    }

    // ssh-keygen -Y verify, the same check install.sh makes.
    private static func verify(_ data: Data, _ sig: Data, _ signers: String) async throws -> Bool {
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

    // Downloads the package the signed manifest names, and returns it only if its SHA-256 is the
    // one the manifest gives.
    static func download(_ l: Latest) async throws -> URL {
        guard let sha = l.sha256 else { throw ProvisionError.failed("The release manifest gives no SHA-256.") }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("secondkey-release-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let pkg = dir.appendingPathComponent(l.pkg)
        guard let u = URL(string: releases + "/download/v\(l.version)/" + l.pkg) else { throw ProvisionError.failed("Bad releases address.") }
        let (tmp, resp) = try await URLSession.shared.download(from: u)
        if let h = resp as? HTTPURLResponse, h.statusCode != 200 { throw ProvisionError.failed("Could not download \(l.pkg).") }
        try FileManager.default.moveItem(at: tmp, to: pkg)
        let digest = SHA256.hash(data: try Data(contentsOf: pkg, options: .alwaysMapped)).map { String(format: "%02x", $0) }.joined()
        guard digest == sha else {
            try? FileManager.default.removeItem(at: dir)
            throw ProvisionError.failed("The downloaded package is not the one the signed release names. It was not opened.")
        }
        return pkg
    }
}

// The newest release, and installing it.
struct SiteUpdate: View {
    @StateObject private var state = SiteUpdateState()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                if state.checking {
                    ProgressView().controlSize(.small)
                    Text("Asking GitHub for the newest release…").font(.caption).foregroundStyle(.secondary)
                } else if let l = state.latest {
                    if Release.newer(l.version, than: Update.installedVersion) {
                        Text("SecondKey \(l.version) is available.").font(.callout)
                    } else {
                        Text("Up to date: the newest release is \(l.version).").font(.caption).foregroundStyle(.secondary)
                    }
                } else if let e = state.error {
                    Text(e).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("Check") { Task { await state.check() } }.disabled(state.checking || state.working)
                if let l = state.latest, Release.newer(l.version, than: Update.installedVersion) {
                    Button(state.working ? "Downloading…" : "Download and install…") { state.confirm = true }
                        .buttonStyle(.borderedProminent).disabled(state.working || Release.signers == nil)
                }
            }
            if let e = state.installError {
                Label(e, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if Release.signers == nil {
                Text("This build carries no release key, so it cannot check a download; use a package on this Mac.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .task { await state.check() }
        .confirmationDialog("Install SecondKey \(state.latest?.version ?? "")?", isPresented: $state.confirm, titleVisibility: .visible) {
            Button("Download, check and open in Installer") { Task { await state.install() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The app downloads it from \(Release.host), checks it is the package the release key signed for this version, and opens "
                + "it in Apple's Installer, which asks for an administrator. Installing restarts the services, which locks every "
                + "unlocked key, and opens the new app in place of this one.")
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
            self.error = "GitHub did not answer: \(error.localizedDescription)"
        }
    }

    func install() async {
        guard let l = latest else { return }
        working = true
        installError = nil
        defer { working = false }
        do {
            Update.install(try await Release.download(l))
        } catch {
            installError = error.localizedDescription
        }
    }
}
