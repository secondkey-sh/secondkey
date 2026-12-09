// Command sink stands in for an ntfy server in the end-to-end test: it records every
// notification it receives, one JSON line each, to the file given as its argument.
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync"
)

func main() {
	f, err := os.OpenFile(os.Args[1], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		panic(err)
	}
	var mu sync.Mutex
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		line, _ := json.Marshal(map[string]string{
			"path": r.URL.Path, "title": r.Header.Get("Title"), "click": r.Header.Get("Click"), "body": string(body),
		})
		mu.Lock()
		f.Write(append(line, '\n'))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})
	panic(http.ListenAndServe(":8080", nil))
}
