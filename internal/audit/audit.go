// Package audit is the append-only, hash-chained log. Only the signer writes it.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// A line is {"prev": <hash of previous line>, "hash": sha256(prev || entry), "entry": {...}}.
// The entry is hashed as the exact bytes written, so verification never re-encodes it.
type line struct {
	Prev  string          `json:"prev"`
	Hash  string          `json:"hash"`
	Entry json.RawMessage `json:"entry"`
}

type entry struct {
	Seq   uint64         `json:"seq"`
	Time  time.Time      `json:"time"`
	Event string         `json:"event"`
	Data  map[string]any `json:"data,omitempty"`
}

type Log struct {
	mu   sync.Mutex
	f    *os.File
	prev string
	seq  uint64
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

func chain(prev string, e []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(e)
	return hex.EncodeToString(h.Sum(nil))
}

// Open verifies the existing log and positions the writer at its end.
func Open(path string) (*Log, error) {
	n, last, err := Verify(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if os.IsNotExist(err) {
		last = genesis
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{f: f, prev: last, seq: n}, nil
}

func (l *Log) Append(event string, data map[string]any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, err := json.Marshal(entry{Seq: l.seq + 1, Time: time.Now().UTC(), Event: event, Data: data})
	if err != nil {
		return err
	}
	h := chain(l.prev, e)
	b, err := json.Marshal(line{Prev: l.prev, Hash: h, Entry: e})
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.prev, l.seq = h, l.seq+1
	return nil
}

func (l *Log) Close() error { return l.f.Close() }

// Verify walks the chain and returns the number of entries and the last hash.
func Verify(path string) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	prev := genesis
	var n uint64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		n++
		var ln line
		if err := json.Unmarshal(sc.Bytes(), &ln); err != nil {
			return 0, "", fmt.Errorf("audit log line %d: %v", n, err)
		}
		if ln.Prev != prev {
			return 0, "", fmt.Errorf("audit log line %d: chain broken (previous hash does not match)", n)
		}
		if chain(prev, ln.Entry) != ln.Hash {
			return 0, "", fmt.Errorf("audit log line %d: entry was altered", n)
		}
		var e entry
		if err := json.Unmarshal(ln.Entry, &e); err != nil || e.Seq != n {
			return 0, "", fmt.Errorf("audit log line %d: bad sequence number", n)
		}
		prev = ln.Hash
	}
	if err := sc.Err(); err != nil {
		return 0, "", err
	}
	return n, prev, nil
}

// Record is one verified entry, for building views of the log.
type Record struct {
	Seq   uint64
	Time  time.Time
	Event string
	Data  map[string]any
}

// Read returns every entry without re-checking the chain.
func Read(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var ln line
		var e entry
		if json.Unmarshal(sc.Bytes(), &ln) != nil || json.Unmarshal(ln.Entry, &e) != nil {
			continue
		}
		out = append(out, Record{Seq: e.Seq, Time: e.Time, Event: e.Event, Data: e.Data})
	}
	return out, sc.Err()
}
