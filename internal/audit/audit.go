// Package audit is the append-only, hash-chained log. Only the signer writes it.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	// size is where the last whole entry ends. torn: a piece of a later one may lie behind it,
	// and has to go before anything is written again.
	size int64
	torn bool
	// aside: the file an unfinished last line was moved to when the log was opened.
	aside string
}

// SetAside is the file Open moved an unfinished last line to, or "".
func (l *Log) SetAside() string { return l.aside }

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

func chain(prev string, e []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(e)
	return hex.EncodeToString(h.Sum(nil))
}

// Open verifies the existing log and positions the writer at its end.
//
// A log whose last line was never finished, because the machine lost power or the signer was
// killed in the middle of it, is taken up again: the piece is moved to a file beside the log,
// and the log says so in its next entry. That is only for a last line with no end that cannot
// be read. Anything else wrong with the log is refused: it was altered.
func Open(path string) (*Log, error) {
	v, err := walk(path)
	var piece *unfinished
	if err != nil && !os.IsNotExist(err) && !errors.As(err, &piece) {
		return nil, err
	}
	if os.IsNotExist(err) {
		v.last = genesis
	}
	aside := ""
	if piece != nil {
		if aside, err = setAside(path, v.size); err != nil {
			return nil, fmt.Errorf("the audit log ends in an unfinished line, which could not be moved out of it: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Log{f: f, prev: v.last, seq: v.n, size: v.size, aside: aside}
	if v.noEnd {
		// The last entry is whole and only its line end is missing. The next one would be joined
		// to it.
		if _, err = f.Write([]byte{'\n'}); err == nil {
			err = f.Sync()
		}
		l.size++
	}
	if piece != nil && err == nil {
		err = l.Append("unfinished_line_set_aside", map[string]any{
			"after": v.n, "bytes": piece.bytes, "sha256": hex.EncodeToString(piece.sum[:]), "file": filepath.Base(aside),
		})
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

// setAside copies what follows size in the log to a file of its own beside it, and then cuts
// the log there.
func setAside(path string, size int64) (string, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.Seek(size, io.SeekStart); err != nil {
		return "", err
	}
	aside := path + ".unfinished-" + time.Now().UTC().Format("20060102T150405.000Z")
	out, err := os.OpenFile(aside, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, f)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if err := f.Truncate(size); err != nil {
		return "", err
	}
	return aside, f.Sync()
}

// Append writes one entry. When it returns an error the entry is not in the log: what was
// written of it is cut off again, so that the next one starts on a line of its own.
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
	b = append(b, '\n')
	if l.torn {
		if err := l.cutLocked(); err != nil {
			return fmt.Errorf("a piece of an earlier entry could not be taken out of the log: %w", err)
		}
	}
	_, err = l.f.Write(b)
	if err == nil {
		err = l.f.Sync()
	}
	if err != nil {
		l.torn = true
		_ = l.cutLocked() // or before the next entry
		return err
	}
	l.prev, l.seq, l.size = h, l.seq+1, l.size+int64(len(b))
	return nil
}

// cutLocked takes away what follows the last whole entry.
func (l *Log) cutLocked() error {
	if err := l.f.Truncate(l.size); err != nil {
		return err
	}
	l.torn = false
	return nil
}

func (l *Log) Close() error { return l.f.Close() }

// Verify walks the chain and returns the number of entries and the last hash.
func Verify(path string) (uint64, string, error) {
	v, err := walk(path)
	if err != nil {
		return 0, "", err
	}
	return v.n, v.last, nil
}

// walked is how far the log holds together.
type walked struct {
	n     uint64
	last  string
	size  int64 // where the last good entry ends
	noEnd bool  // the last good entry has no line end
}

// unfinished is the error for a last line that has no end and cannot be read.
type unfinished struct {
	after uint64
	bytes int
	sum   [sha256.Size]byte
}

func (u *unfinished) Error() string {
	return fmt.Sprintf("the audit log's last line was never finished: %d bytes after entry %d. It was being written when the signer stopped, or is being written now. The entries before it are intact. The signer moves it to a file beside the log when it starts", u.bytes, u.after)
}

func walk(path string) (walked, error) {
	v := walked{last: genesis}
	f, err := os.Open(path)
	if err != nil {
		return v, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64*1024)
	for {
		b, err := r.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return v, err
		}
		if len(b) == 0 {
			return v, nil
		}
		whole := err == nil
		var ln line
		if err := json.Unmarshal(b, &ln); err != nil {
			if !whole {
				return v, &unfinished{after: v.n, bytes: len(b), sum: sha256.Sum256(b)}
			}
			return v, fmt.Errorf("audit log line %d: %v", v.n+1, err)
		}
		if ln.Prev != v.last {
			return v, fmt.Errorf("audit log line %d: chain broken (previous hash does not match)", v.n+1)
		}
		if chain(v.last, ln.Entry) != ln.Hash {
			return v, fmt.Errorf("audit log line %d: entry was altered", v.n+1)
		}
		var e entry
		if err := json.Unmarshal(ln.Entry, &e); err != nil || e.Seq != v.n+1 {
			return v, fmt.Errorf("audit log line %d: bad sequence number", v.n+1)
		}
		v.n, v.last, v.size, v.noEnd = v.n+1, ln.Hash, v.size+int64(len(b)), !whole
	}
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
	r := bufio.NewReaderSize(f, 64*1024)
	for {
		b, err := r.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return out, err
		}
		var ln line
		var e entry
		if json.Unmarshal(b, &ln) == nil && json.Unmarshal(ln.Entry, &e) == nil {
			out = append(out, Record{Seq: e.Seq, Time: e.Time, Event: e.Event, Data: e.Data})
		}
		if err == io.EOF {
			return out, nil
		}
	}
}
