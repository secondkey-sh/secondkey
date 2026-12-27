package wire

import "testing"

func TestOfItsActivityAMacIsToldAPhonesStoriesAndTheKeysToFilterBy(t *testing.T) {
	// The stories are PhoneStory, whose fields a test of its own holds: no serial, no fingerprint.
	if got := fieldsOf(AgentActivity{}); got != "Stories []wire.PhoneStory, More bool, Keys []string" {
		t.Fatalf("a Mac's Activity is %q: change this test on purpose", got)
	}
}
