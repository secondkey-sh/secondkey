package wire

import (
	"slices"
	"testing"
	"time"
)

func TestAMacOffersAnotherMacsRequestOnlyTheShorterTimesItsBrokerTakes(t *testing.T) {
	h := time.Hour
	week := 7 * 24 * h
	// A broker that says its steps: the three longest below the time asked, as on its own pages.
	if got := ShorterTimesAmong(week, ShorterSteps()); !slices.Equal(got, []time.Duration{week, 24 * h, 12 * h, 8 * h}) {
		t.Errorf("with every step taken: %v", got)
	}
	if got := ShorterTimesAmong(week, ShorterSteps()); !slices.Equal(got, ShorterTimes(week)) {
		t.Errorf("not what the broker itself offers: %v", got)
	}
	// One from before it said any takes at most eight hours: half a day and a day are not offered.
	if got := ShorterTimesAmong(week, nil); !slices.Equal(got, []time.Duration{week, 8 * h, 4 * h, 2 * h}) {
		t.Errorf("with a broker that says no steps: %v", got)
	}
	if MayApproveForAmong(week, 24*h, nil) || MayApproveForAmong(week, 12*h, nil) {
		t.Error("a time an older broker refuses counts as one to ask for")
	}
	if !MayApproveForAmong(week, 8*h, nil) || !MayApproveForAmong(week, week, nil) || !MayApproveForAmong(week, 24*h, ShorterSteps()) {
		t.Error("a time the broker takes does not count")
	}
	// What a broker names that is no step of this version is offered by nobody, and a longer
	// time than asked never is.
	if got := ShorterTimesAmong(2*h, []int64{600, 3600, 99999999}); !slices.Equal(got, []time.Duration{2 * h, h}) {
		t.Errorf("with steps that are none of this version's: %v", got)
	}
	if MayApproveForAmong(h, 2*h, ShorterSteps()) || MayApproveForAmong(h, 0, ShorterSteps()) {
		t.Error("a longer time, or none, counts")
	}
	// Every step from before is one of now, so an older broker is never offered less than it had.
	for _, d := range TakenSteps(nil) {
		if d > 8*h || !MayApproveFor(week, d) {
			t.Errorf("the steps of a broker from before hold %s", d)
		}
	}
}
