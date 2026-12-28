// The Setup page: what this Mac needs before a program can use a key, and what is optional, in
// one list. It only reads what the app already knows and opens the page or sheet where a step
// is done: it adds no approver, confirms no key and approves nothing itself.

import ServiceManagement
import SwiftUI

struct SetupStep: Identifiable, Equatable {
    enum State { case done, todo, optional }
    let id: String
    let title: String
    let detail: String
    let state: State
    // The button that leads to where the step is done; nil when there is nothing to do yet.
    var button: String?
    // For "confirm": the key its button opens.
    var key: String?
}

enum Setup {
    static let hiddenPref = "setupHidden"

    // notify nil: not read yet, so nothing is said of it. loginItem nil: not known (a drawing).
    // siteOnThisMac: the approval site is on localhost, where no phone is needed: the menu bar
    // shows a waiting request, so notifications are a choice there and nothing left to do.
    static func steps(passkeys: Int, keys: [AgentKey], touchID: AgentTouchID?, phones: Int, notify: NotifyStatus?,
                      loginItem: Bool?, siteOnThisMac: Bool = false) -> [SetupStep] {
        var out: [SetupStep] = []
        out.append(passkeys > 0
            ? SetupStep(id: "passkey", title: "Passkey", detail: passkeys == 1 ? "1 passkey approves requests from this Mac." : "\(passkeys) passkeys approve requests from this Mac.", state: .done)
            : SetupStep(id: "passkey", title: "Passkey", detail: "Approves every request. Added in Terminal, where a code is compared.",
                        state: .todo, button: "Add Passkey…"))
        out.append(keys.isEmpty
            ? SetupStep(id: "key", title: "First key", detail: "For servers, a git host, a cloud account or signing files. Created in this Mac's Secure Enclave.",
                        state: .todo, button: "Add Servers…")
            : SetupStep(id: "key", title: "First key", detail: keys.count == 1 ? "1 key on this Mac." : "\(keys.count) keys on this Mac.", state: .done))
        let open = keys.filter { ["unconfirmed", "missing", "mismatch"].contains($0.status ?? "") }
        if keys.isEmpty {
            out.append(SetupStep(id: "confirm", title: "Keys confirmed", detail: "A new key works only after a passkey confirms it.", state: .todo))
        } else if let first = open.first {
            let names = open.map(\.name).joined(separator: ", ")
            out.append(SetupStep(id: "confirm", title: "Keys confirmed",
                                 detail: "\(names) cannot be used yet. A new key works only after a passkey confirms it.",
                                 state: .todo, button: "Open \(first.name)", key: first.name))
        } else {
            out.append(SetupStep(id: "confirm", title: "Keys confirmed", detail: "Every key is confirmed.", state: .done))
        }
        if let n = notify {
            let ways = (n.apps ?? []).count + (n.phones ?? []).count + (n.ntfy ? 1 : 0) + (n.telegram ? 1 : 0)
            out.append(ways > 0
                ? SetupStep(id: "notify", title: "Notifications", detail: "A waiting request is announced on a phone.", state: .done)
                : siteOnThisMac
                ? SetupStep(id: "notify", title: "Notifications", detail: "The menu bar shows a waiting request. No phone is notified.",
                            state: .optional, button: "Open Notifications")
                : SetupStep(id: "notify", title: "Notifications", detail: "No phone is notified of a waiting request.",
                            state: .todo, button: "Open Notifications"))
        }
        if touchID?.allowed == true {
            out.append(SetupStep(id: "touchid", title: "Touch ID", detail: "Approves requests at this Mac.", state: .done))
        } else if touchID != nil && touchID?.approver != true {
            out.append(SetupStep(id: "touchid", title: "Touch ID", detail: "Waiting for a passkey to allow it on the approval site.",
                                 state: .optional, button: "Open Approvers"))
        } else if touchID == nil {
            out.append(SetupStep(id: "touchid", title: "Touch ID", detail: "Approves requests at this Mac with a fingerprint.",
                                 state: .optional, button: "Open Approvers"))
        }
        out.append(phones > 0
            ? SetupStep(id: "iphone", title: "iPhone app", detail: phones == 1 ? "1 iPhone approves with Face ID." : "\(phones) iPhones approve with Face ID.", state: .done)
            : SetupStep(id: "iphone", title: "iPhone app", detail: "Approves requests with Face ID and gets its own notifications.",
                        state: .optional, button: "Add iPhone…"))
        if let on = loginItem {
            out.append(on
                ? SetupStep(id: "login", title: "Open at login", detail: "The app starts with the Mac.", state: .done)
                : SetupStep(id: "login", title: "Open at login", detail: "Touch ID approvals and notifications need this app running.",
                            state: .optional, button: "Open General"))
        }
        return out
    }

    // How many steps are still needed; the optional ones do not count.
    static func left(_ steps: [SetupStep]) -> Int { steps.filter { $0.state == .todo }.count }

    // Whether the sidebar has the row: while a step is needed, and after that until it is
    // hidden or nothing optional is left.
    static func shown(_ steps: [SetupStep], hidden: Bool) -> Bool {
        left(steps) > 0 || (!hidden && steps.contains { $0.state == .optional })
    }
}

extension Store {
    var setupSteps: [SetupStep] {
#if PROBE
        let login: Bool? = nil
#else
        let login: Bool? = SMAppService.mainApp.status == .enabled
#endif
        return Setup.steps(passkeys: approvers.filter { $0.kind == .passkey }.count, keys: keys, touchID: touchID,
                           phones: approvers.filter { $0.kind == .phone }.count, notify: notify, loginItem: login, siteOnThisMac: siteOnThisMac)
    }

    var setupLeft: Int { Setup.left(setupSteps) }
    var setupShown: Bool { loaded && problem == nil && Setup.shown(setupSteps, hidden: setupHidden) }

    func hideSetup() {
        setupHidden = true
        UserDefaults.standard.set(true, forKey: Setup.hiddenPref)
        if selection == Pane.setup { selection = Pane.keys }
    }

    // Where a step's button leads. Each is a page or a sheet the window already has.
    func doSetup(_ step: SetupStep) {
        switch step.id {
        case "passkey": showAddPasskey = true
        case "key": addServers()
        case "confirm": if let k = step.key { selection = k }
        case "notify": selection = Pane.notifications
        case "touchid": selection = Pane.passkeys
        case "iphone": showAddPhone = true
        case "login": selection = Pane.settings
        default: break
        }
    }
}

struct SetupPane: View {
    @EnvironmentObject var store: Store

    var body: some View {
        let steps = store.setupSteps
        let left = Setup.left(steps)
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Setup", about: left == 0 ? "Everything needed is set up. The rest is optional."
                       : left == 1 ? "1 step left before a program can use a key."
                       : "\(left) steps left before a program can use a key.") {
                if left == 0 { Button("Hide Setup") { store.hideSetup() }.help("Removes Setup from the sidebar") }
            }
            RowList {
                ForEach(Array(steps.enumerated()), id: \.element.id) { i, step in
                    if i > 0 { Divider().padding(.leading, Look.inset) }
                    SetupRow(step: step)
                }
            }
            if steps.first(where: { $0.id == "key" })?.state == .todo {
                Footnote("Other kinds of key (GitHub or GitLab, a cloud account, signing files) are under Add in the toolbar.")
            }
        }
    }
}

struct SetupRow: View {
    @EnvironmentObject var store: Store
    let step: SetupStep

    private var symbol: String {
        switch step.state {
        case .done: return "checkmark.circle.fill"
        case .todo: return "circle"
        case .optional: return "circle.dashed"
        }
    }
    private var word: String {
        switch step.state {
        case .done: return "Done"
        case .todo: return "To do"
        case .optional: return "Optional"
        }
    }

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: symbol).font(.title3)
                .foregroundStyle(step.state == .done ? Color.green : step.state == .todo ? Color.accentColor : Color.secondary)
                .frame(width: 24).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(step.title).fontWeight(.medium)
                    if step.state == .optional { Pill("Optional") }
                }
                Text(step.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("\(step.title), \(word). \(step.detail)")
            Spacer(minLength: 12)
            if let b = step.button {
                if step.state == .todo {
                    Button(b) { store.doSetup(step) }.buttonStyle(.borderedProminent)
                } else {
                    Button(b) { store.doSetup(step) }
                }
            }
        }
        .padding(.horizontal, Look.inset).padding(.vertical, 10)
    }
}
