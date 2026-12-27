// How long a key may be unlocked, for how long when nobody asks for a time, and whether an
// unlock stays until the key is locked: lines of the policy, changed as root through the
// system's administrator dialog, as `secondkey key times` and `key until-locked` do with sudo.
// They are one line and one sheet, since a person looks for "longer than a day" where the
// longest unlock is set. None unlocks anything: every unlock is still approved on the phone or
// with Touch ID, which shows its time and can shorten it.

import SwiftUI

enum KeyTimes {
    // In seconds. Longer than a day is for the policy file, by hand.
    static let choices = [15, 30, 60, 120, 240, 480, 720, 1440].map { $0 * 60 }
    static let longest = 24 * 3600
    // The last choice of the longest unlock, for a key that may stay unlocked: no time at all.
    static let stays = -1

    // The choices for the longest unlock, with the key's own if it is none of them.
    static func maxChoices(current: Int) -> [Int] {
        (choices + [current]).filter { $0 >= 60 && $0 <= longest }.uniqueSorted()
    }

    // The choices for the usual unlock: none, or any no longer than the longest.
    static func usualChoices(max: Int, current: Int) -> [Int] {
        [0] + (choices + [current]).filter { $0 >= 60 && $0 <= max }.uniqueSorted()
    }
}

private extension Array where Element == Int {
    func uniqueSorted() -> [Int] { Array(Set(self)).sorted() }
}

@MainActor
final class KeyTimesState: ObservableObject {
    @Published var open = false
    @Published var max = 7200 {
        // A usual time longer than the new longest one is cut to it.
        didSet { if usual > max { usual = max } }
    }
    @Published var usual = 0
    // Stay unlocked until locked, up to 7 days, picked in place of a longest time.
    @Published var stay = false

    // The sheet opens on the key as it is. A key that stays may have times longer than a day
    // in the policy: the sheet offers a day at most, and no default it cannot show.
    func start(_ key: AgentKey) {
        max = min(parseGoDuration(key.maxTtl) ?? 3600, KeyTimes.longest)
        let u = parseGoDuration(key.defaultTtl) ?? 0
        usual = u > max ? 0 : u
        stay = key.untilLocked == true
    }
}

// "up to 8 h, usually 1 h", or "until locked, up to 7 days", with the button that changes it.
struct KeyTimesLine: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var s = KeyTimesState()

    var body: some View {
        if let m = parseGoDuration(key.maxTtl) ?? (key.untilLocked == true ? KeyTimes.longest : nil) {
            KeyFact(label: "Unlock time", value: text(m),
                    help: "How long an unlock can last, the default when a program requests no time, and whether an unlock stays until the key is locked") {
                s.start(key)
                s.open = true
            }
            .disabled(store.busy.contains(key.name))
            .sheet(isPresented: $s.open) { KeyTimesSheet(key: key, s: s) }
        }
    }

    private func text(_ max: Int) -> String {
        if key.untilLocked == true { return "until locked, up to 7 days" }
        guard let u = parseGoDuration(key.defaultTtl), u > 0 else { return "up to \(formatDuration(max))" }
        return "up to \(formatDuration(max)), default \(formatDuration(u))"
    }
}

struct KeyTimesSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let key: AgentKey
    @ObservedObject var s: KeyTimesState

    private var was: Bool { key.untilLocked == true }
    // A key that signs files never stays unlocked: an unlock of it is for a time (rule 14).
    private var canStay: Bool { !key.isSign }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Unlock time for \(key.name)").font(.title2.weight(.semibold))
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Longest unlock").gridColumnAlignment(.trailing)
                    Picker("Longest unlock", selection: Binding(get: { s.stay ? KeyTimes.stays : s.max }, set: { v in
                        if v == KeyTimes.stays { s.stay = true } else { (s.stay, s.max) = (false, v) }
                    })) {
                        ForEach(KeyTimes.maxChoices(current: s.max), id: \.self) { Text(formatDuration($0)).tag($0) }
                        if canStay {
                            Divider()
                            Text("Until locked, up to 7 days").tag(KeyTimes.stays)
                        }
                    }
                    .labelsHidden().fixedSize()
                }
                if !s.stay {
                    GridRow {
                        Text("Default unlock")
                        Picker("Default unlock", selection: $s.usual) {
                            ForEach(KeyTimes.usualChoices(max: s.max, current: s.usual), id: \.self) {
                                Text($0 == 0 ? "Set by the program" : formatDuration($0)).tag($0)
                            }
                        }
                        .labelsHidden().fixedSize()
                    }
                }
            }
            if s.stay {
                Label("After one approval, anything running in that app or terminal can use the key with no further approval, "
                    + "until the key is locked or the app quits, for up to 7 days.",
                      systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            } else {
                Text("Used when a program requests no time, as git, aws, az and doctl do.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            HStack {
                AdminNote()
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Change") {
                    dismiss()
                    store.setKeyUnlock(key.name, max: s.max, usual: s.usual, stay: s.stay && canStay, was: was)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(s.stay && was)
            }
        }
        .padding(20)
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)  // as tall as what it holds
    }
}

extension Store {
    // What the sheet's Change does: the key stays unlocked until locked, or gets its times, and
    // when it stayed until now, both behind the one administrator dialog.
    func setKeyUnlock(_ name: String, max: Int, usual: Int, stay: Bool, was: Bool) {
        if stay {
            if !was { setUntilLocked(name, true) }
            return
        }
        guard was else {
            setKeyTimes(name, max: max, usual: usual)
            return
        }
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            guard max >= 60, max <= KeyTimes.longest, usual == 0 || (usual >= 60 && usual <= max) else {
                throw ProvisionError.badInput("The default cannot be longer than the longest unlock, and the longest is at most a day.")
            }
            try runAsAdmin(steps: [["admin", "key", "until-locked", name, "off"],
                                   ["admin", "key", "times", name, "--max-ttl", "\(max / 60)m", "--default-ttl", "\(usual / 60)m"]],
                           prompt: "SecondKey wants to make each unlock of the key \(name) end after its time, and change how long it may be unlocked.")
        } catch ProvisionError.cancelled {
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            Task { await refresh() }
            return
        }
        note(name, "Each unlock now ends after the approved time, up to \(formatDuration(max)).", .done)
        Task { await refresh() }
    }

    // `secondkey admin key times NAME`, as an administrator.
    func setKeyTimes(_ name: String, max: Int, usual: Int) {
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            guard max >= 60, max <= KeyTimes.longest, usual == 0 || (usual >= 60 && usual <= max) else {
                throw ProvisionError.badInput("The default cannot be longer than the longest unlock, and the longest is at most a day.")
            }
            try runAsAdmin(["admin", "key", "times", name, "--max-ttl", "\(max / 60)m", "--default-ttl", "\(usual / 60)m"],
                           prompt: "SecondKey wants to change how long the key \(name) may be unlocked.")
        } catch ProvisionError.cancelled {
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            return
        }
        note(name, usual > 0 ? "Unlocks for up to \(formatDuration(max)), default \(formatDuration(usual))."
                             : "Unlocks for up to \(formatDuration(max)).", .done)
        Task { await refresh() }
    }
}
