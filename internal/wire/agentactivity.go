package wire

// What a Mac reads of its own history: GET /v1/activity, for `secondkey activity` and the
// Activity page of the menu bar app. The stories are the approval site's, in the form a phone
// is told them (PhoneStory: no certificate serials, no fingerprint, the last few logins), and
// only those of the Mac that asks: a Mac is told nothing of another Mac's requests.
//
// Reading only. Nothing here is part of an approval, and the call changes nothing, so it is
// not written to the audit log. It is the broker's word: a taken-over broker can tell a Mac a
// wrong history, as it can on the pages. The Mac shows it and acts on none of it.

// MaxAgentActivity is how long the stories a Mac is sent may be, as JSON.
const MaxAgentActivity = 256 * 1024

// AgentActivity answers GET /v1/activity: the asking Mac's stories, newest first, as many whole
// ones as fit in MaxAgentActivity, of one key when the call names it (?key=NAME). More: older
// stories were left out, which the approval site shows. Keys: every key the Mac's history
// names, to filter by.
type AgentActivity struct {
	Stories []PhoneStory `json:"stories"`
	More    bool         `json:"more,omitempty"`
	Keys    []string     `json:"keys"`
}

// StoryStatuses is every way a story can stand, as Story.Status and PhoneStory.Status say it.
var StoryStatuses = []string{"pending", "live", "ended", "released", "revoked", "denied", "expired", "cancelled", "refused"}
