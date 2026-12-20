package wire

import (
	"strings"
	"testing"
)

func TestAPlansErrorsSayWhereAndNeverWhatTheFileHolds(t *testing.T) {
	const secret = "hunter2"
	good := `{"name": "web", "users": ["root"], "servers": [{"name": "web1", "address": "10.0.0.1", "port": 22}]}`
	if p, err := ParseImportPlan([]byte(`{"keys": [` + good + `]}`)); err != nil || p.Keys[0].Servers[0].Name != "web1" {
		t.Fatalf("%+v, %v", p, err)
	}
	for text, want := range map[string]string{
		secret:                 "not a plan",
		`"` + secret + `"`:     "not a plan",
		`{"keys": "hunter2"}`:  "not a plan",
		`{"token": "hunter2"}`: "no keys",
		`{"keys": [` + good + `, {"name": "a hunter2", "users": ["root"], "servers": [{}]}]}`: "key 2 of the plan: its name",
		`{"keys": [{"name": "hunter2"}]}`:                                                                                             "needs users and servers",
		`{"keys": [{"name": "web", "users": ["a hunter2"], "servers": [{}]}]}`:                                                        "one of its users",
		`{"keys": [{"name": "web", "users": ["root"], "max_ttl": "hunter2", "servers": [{}]}]}`:                                       "max_ttl",
		`{"keys": [{"name": "web", "users": ["root"], "servers": [{"name": "a hunter2"}]}]}`:                                          "the name of its server 1",
		`{"keys": [{"name": "web", "users": ["root"], "servers": [{"name": "hunter2", "address": "a hunter2"}]}]}`:                    "address of its server 1",
		`{"keys": [{"name": "web", "users": ["root"], "servers": [{"name": "hunter2", "address": "hunter2"}]}]}`:                      "port of its server 1",
		`{"keys": [{"name": "web", "users": ["root"], "servers": [{"name": "w", "address": "w", "port": 22, "user": "a hunter2"}]}]}`: "user of its server 1",
		`{"keys": [` + strings.ReplaceAll(good+","+good, "web1", secret) + `]}`:                                                       "key 2 of the plan: its server 1 is in the plan twice",
	} {
		_, err := ParseImportPlan([]byte(text))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("the error repeats the file: %v", err)
		}
	}
}
