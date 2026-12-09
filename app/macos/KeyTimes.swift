// How long a key may be unlocked, and for how long when nobody asks for a time: two lines of
// the policy, changed as root through the system's administrator dialog, as
// `secondkey key times` does with sudo. Neither unlocks anything: every unlock is still
// approved on the phone or with Touch ID, which shows its time and can shorten it.

import SwiftUI

enum KeyTimes {
    // In seconds. Longer than a day is for the policy file, by hand.
    static let choices = [15, 30, 60, 120, 240, 480, 720, 1440].map { $0 * 60 }
    static let longest = 24 * 3600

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
}

// "up to 8 h, usually 1 h", with the button that changes it.
struct KeyTimesLine: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var s = KeyTimesState()

    var body: some View {
        if let m = parseGoDuration(key.maxTtl) {
            HStack(spacing: 6) {
                Label(text(m), systemImage: "timer")
                    .help("The longest one unlock may last, and how long one lasts when the program that asks names no time")
                Button("Change…") {
                    s.max = m
                    s.usual = parseGoDuration(key.defaultTtl) ?? 0
                    s.open = true
                }
                .buttonStyle(.link).controlSize(.small).foregroundStyle(Color.accentColor)
                .disabled(store.busy.contains(key.name))
            }
            .sheet(isPresented: $s.open) { KeyTimesSheet(key: key.name, s: s) }
        }
    }

    private func text(_ max: Int) -> String {
        guard let u = parseGoDuration(key.defaultTtl), u > 0 else { return "up to \(formatDuration(max))" }
        return "up to \(formatDuration(max)), usually \(formatDuration(u))"
    }
}

struct KeyTimesSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let key: String
    @ObservedObject var s: KeyTimesState

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Unlock times of \(key)").font(.title2.weight(.semibold))
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Longest unlock").gridColumnAlignment(.trailing)
                    Picker("", selection: $s.max) {
                        ForEach(KeyTimes.maxChoices(current: s.max), id: \.self) { Text(formatDuration($0)).tag($0) }
                    }
                    .labelsHidden().fixedSize()
                }
                GridRow {
                    Text("When no time is asked")
                    Picker("", selection: $s.usual) {
                        ForEach(KeyTimes.usualChoices(max: s.max, current: s.usual), id: \.self) {
                            Text($0 == 0 ? "the program decides" : formatDuration($0)).tag($0)
                        }
                    }
                    .labelsHidden().fixedSize()
                }
            }
            Text("An unlock may last no longer than the longest time. When the program that asks names no time, "
                + "as when git or aws asks by itself, the unlock is for the usual time. "
                + "Every unlock is still approved on your phone or with Touch ID, which shows its time and can make it shorter.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Text("The times are in the policy, so changing them asks for an administrator.")
                .font(.caption).foregroundStyle(.secondary)
            Spacer(minLength: 0)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Change") {
                    dismiss()
                    store.setKeyTimes(key, max: s.max, usual: s.usual)
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 440, height: 300)
    }
}

extension Store {
    // `secondkey admin key times NAME`, as an administrator.
    func setKeyTimes(_ name: String, max: Int, usual: Int) {
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            guard max >= 60, max <= KeyTimes.longest, usual == 0 || (usual >= 60 && usual <= max) else {
                throw ProvisionError.badInput("The usual time must be no longer than the longest, and the longest at most a day.")
            }
            try runAsAdmin(["admin", "key", "times", name, "--max-ttl", "\(max / 60)m", "--default-ttl", "\(usual / 60)m"],
                           prompt: "SecondKey wants to change how long the key \(name) may be unlocked.")
        } catch ProvisionError.cancelled {
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            return
        }
        note(name, usual > 0 ? "Unlocks for up to \(formatDuration(max)), usually \(formatDuration(usual))."
                             : "Unlocks for up to \(formatDuration(max)).", .done)
        Task { await refresh() }
    }
}
