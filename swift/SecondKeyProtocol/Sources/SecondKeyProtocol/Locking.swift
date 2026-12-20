import Foundation

/// Locking a key from the phone: a tap, signed by the device key, with no Face ID. The owner
/// chose that, as the Mac's console takes access away with no passkey: a lock only ends access,
/// so the worst a person holding the unlocked phone can do with it is stop work.
///
/// A lock is the broker's word, as from the approval site: the Mac locks the key when it next
/// asks the broker, within seconds. A broker that was taken over could hold a lock back until
/// the unlock's own time is up; `secondkey lock NAME` at the Mac is sure. Say so where the app
/// offers the button.
extension PhoneClient {
    struct LockAsk: Encodable {
        var agent: String
        var key: String
    }

    struct Locked: Decodable {
        var ended: Int
    }

    /// Ends every unlock of `key` on the Mac called `agent` (`PhoneKey.agent` and
    /// `PhoneKey.name`), the one started on the approval site and not taken up yet included, and
    /// no other key's. Returns how many it ended: 0 for a key that was locked already, which is
    /// no error. Requests that wait are not touched: deny those with Face ID.
    ///
    /// Throws `notAName` for a name of the wrong shape, before anything is asked;
    /// `macTooOldToLock` for a Mac from before this call; `refused(status: 403, ...)` when no
    /// passkey has allowed this phone; `refused(status: 404, ...)` for a key that Mac does not
    /// have. Nothing to show the person but the signer's words in the last two.
    @discardableResult
    public func lock(agent: String, key: String) async throws -> Int {
        guard Shape.name(agent), Shape.name(key) else { throw PhoneError.notAName }
        do {
            return try await call("lock", LockAsk(agent: agent, key: key), as: Locked.self).ended
        } catch PhoneError.refused(status: 404, text: let text) where text == "a phone cannot ask for that" {
            throw PhoneError.macTooOldToLock
        }
    }
}
