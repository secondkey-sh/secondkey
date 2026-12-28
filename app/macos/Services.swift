// The three services on this Mac, as launchd runs them under their hidden accounts: whether each
// runs, and starting, stopping and restarting them. Reading needs no root; changing goes through
// the administrator dialog and the root-owned set-up script.

import SwiftUI

struct ServiceInfo: Identifiable, Equatable {
    let name: String  // signer, web, agent: the launchd job is dev.secondkey.NAME
    var installed: Bool
    var running: Bool
    var pid: Int?

    var id: String { name }

    // What the page calls it. The docs, the logs and the administrator's command keep the real
    // names (signer, front end, local agent): a person at this page needs what each is for.
    var title: String {
        switch name {
        case "signer": return "Approval service"
        case "web": return "Approval site"
        default: return "Key service"
        }
    }

    var role: String {
        switch name {
        case "signer": return "Checks every approval and keeps the audit log"
        case "web": return "Serves the pages where requests are approved. Stores no secrets"
        default: return "Keeps this Mac's keys and unlocks them only after an approval"
        }
    }

    // What stopping it does, for the administrator dialog and the page.
    var stopEffect: String {
        name == "agent" ? "All unlocked keys lock. No key can be used until it starts again."
            : "Unlocks cannot be requested or approved until it starts again."
    }
}

enum Services {
    static let names = ["signer", "web", "agent"]
    static let script = "/Library/SecondKey/setup.sh"

    // Whether the installed set-up script has the service command (newer than the app's first
    // versions). Read from the file, which is readable by everyone.
    static var scriptControls: Bool {
#if PROBE
        if probeMadeUp != nil { return true }
#endif
        return (try? String(contentsOfFile: script, encoding: .utf8))?.contains("service start|stop|restart") ?? false
    }

    // launchctl print answers without root for a system job.
    static func read() async -> [ServiceInfo] {
#if PROBE
        if probeMadeUp != nil { return names.enumerated().map { ServiceInfo(name: $1, installed: true, running: true, pid: 411 + $0) } }
#endif
        return await withCheckedContinuation { cont in
            DispatchQueue.global().async {
                let out = names.map { name -> ServiceInfo in
                    let plist = "/Library/LaunchDaemons/dev.secondkey.\(name).plist"
                    guard FileManager.default.fileExists(atPath: plist) else {
                        return ServiceInfo(name: name, installed: false, running: false)
                    }
                    let p = Process()
                    p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
                    p.arguments = ["print", "system/dev.secondkey.\(name)"]
                    let pipe = Pipe()
                    p.standardOutput = pipe
                    p.standardError = FileHandle.nullDevice
                    guard (try? p.run()) != nil else { return ServiceInfo(name: name, installed: true, running: false) }
                    let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                    p.waitUntilExit()
                    var running = false
                    var pid: Int?
                    for line in text.split(separator: "\n") {
                        let l = line.trimmingCharacters(in: .whitespaces)
                        if l == "state = running" { running = true }
                        if l.hasPrefix("pid = ") { pid = Int(l.dropFirst(6)) }
                    }
                    return ServiceInfo(name: name, installed: true, running: running, pid: running ? pid : nil)
                }
                cont.resume(returning: out)
            }
        }
    }
}

extension Store {
    func readServices() async {
        guard isLive else { return }
        services = await Services.read()
    }

    // `sudo setup.sh service ACT WHICH`, through the administrator dialog.
    func serviceAction(_ act: String, _ which: String) {
        guard ["start", "stop", "restart"].contains(act), (Services.names + ["all"]).contains(which) else { return }
        let what = which == "all" ? "the SecondKey services" : "the " + (services.first { $0.name == which }?.title.lowercased() ?? which)
        var prompt = "SecondKey wants to \(act) \(what) on this Mac."
        if act != "start", which == "agent" || which == "all" { prompt += " All unlocked keys will lock." }
        do {
            try runAsAdmin(["service", act, which], prompt: prompt, program: Services.script)
            serviceNote = nil
        } catch {
            serviceNote = error.localizedDescription
        }
        Task {
            try? await Task.sleep(for: .seconds(1))
            await readServices()
            await refresh()
        }
    }
}

// Whether the three cards show while all is well. An object, not @State (see LoginItemState).
final class ServicesShown: ObservableObject {
    // A check that draws the page opens them, to look at the cards.
    static var openAtFirst = false
    @Published var open = ServicesShown.openAtFirst
}

// One line that says whether all is well, and under it the services as three cards side by
// side: shown when one is stopped, or when asked for. Restart is the button; Stop is behind the
// menu, since stopping the local agent locks every key.
struct ServicesPanel: View {
    @EnvironmentObject var store: Store
    @StateObject private var shown = ServicesShown()

    private var installed: [ServiceInfo] { store.services.filter(\.installed) }
    private var stopped: [ServiceInfo] { installed.filter { !$0.running } }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if installed.isEmpty {
                Panel(title: "Services on this Mac") {
                    Text("No SecondKey services are installed on this Mac. They run on another machine, or SecondKey is not set up here.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            } else {
                HStack(spacing: 10) {
                    Image(systemName: stopped.isEmpty ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .font(.title2).foregroundStyle(stopped.isEmpty ? .green : .orange).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(stopped.isEmpty ? "All services are running" : stopped.map(\.title).joined(separator: ", ") + (stopped.count == 1 ? " is stopped" : " are stopped"))
                            .font(.headline)
                        if let effect = stopped.first?.stopEffect {
                            Text(effect).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer(minLength: 8)
                    if stopped.isEmpty {
                        Button(shown.open ? "Hide Services" : "Show Services") { shown.open.toggle() }
                    }
                    if Services.scriptControls {
                        Button { store.serviceAction("restart", "all") } label: { Label("Restart All", systemImage: "arrow.clockwise") }
                            .help("All unlocked keys lock. " + AdminNote.words)
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .card(tint: stopped.isEmpty ? .green : .orange)
                if !stopped.isEmpty || shown.open {
                    HStack(alignment: .top, spacing: 10) {
                        ForEach(store.services) { s in ServiceCard(service: s) }
                    }
                }
                if Services.scriptControls {
                    AdminNote(text: "Starting, stopping and restarting require an administrator password.").padding(.leading, Look.inset)
                }
                if !Services.scriptControls {
                    UpdateOffer(reason: "Update SecondKey to start and stop services from here.")
                }
                if let n = store.serviceNote {
                    Label(n, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange)
                }
            }
        }
        .task { await store.readServices() }
    }
}

struct ServiceCard: View {
    @EnvironmentObject var store: Store
    let service: ServiceInfo

    private var icon: String {
        switch service.name {
        case "signer": return "signature"
        case "web": return "globe"
        default: return "cpu"
        }
    }

    private var tint: Color { !service.installed ? .secondary : service.running ? .green : .red }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Image(systemName: icon).font(.system(size: 18, weight: .medium)).foregroundStyle(Color.accentColor)
                    .frame(width: 38, height: 38)
                    .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 9))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text(service.title).font(.headline).lineLimit(1)
                    HStack(spacing: 5) {
                        Circle().fill(tint).frame(width: 8, height: 8).accessibilityHidden(true)
                        Text(!service.installed ? "Not on this Mac" : service.running ? "Running" : "Stopped")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Text(service.role).font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .topLeading)
            if service.installed && Services.scriptControls {
                HStack(spacing: 6) {
                    if service.running {
                        Button { store.serviceAction("restart", service.name) } label: { Text("Restart").frame(maxWidth: .infinity) }
                        Menu {
                            Button("Stop", role: .destructive) { store.serviceAction("stop", service.name) }
                            if let pid = service.pid { Text("Process \(pid)") }
                        } label: { Image(systemName: "ellipsis") }
                            .menuIndicator(.hidden).fixedSize()
                            .help(service.stopEffect)
                            .accessibilityLabel("Actions for \(service.title)")
                    } else {
                        Button { store.serviceAction("start", service.name) } label: { Text("Start").frame(maxWidth: .infinity) }
                            .buttonStyle(.borderedProminent)
                    }
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }
}
