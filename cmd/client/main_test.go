package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestWSConnSerializesConcurrentWrites runs many concurrent writers through
// the mutexed wrapper against a live websocket server. gorilla/websocket
// v1.5.3 panics ("concurrent write to websocket connection", conn.go:617)
// or corrupts frames when two writes overlap, so the server must receive
// every result intact.
func TestWSConnSerializesConcurrentWrites(t *testing.T) {
	const writers = 32
	const pad = 1024 // widen each write to make interleaving observable

	up := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var mu sync.Mutex
	got := map[int]bool{}
	done := make(chan error, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		for {
			var m struct {
				I int `json:"i"`
			}
			if err := conn.ReadJSON(&m); err != nil {
				if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseAbnormalClosure, websocket.CloseNoStatusReceived) {
					err = nil
				}
				done <- err
				return
			}
			mu.Lock()
			got[m.I] = true
			mu.Unlock()
		}
	}))
	defer srv.Close()

	c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	w := &wsConn{c: c} // the production write path under test

	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			msg := map[string]any{"i": i, "pad": strings.Repeat("x", pad)}
			if err := w.writeJSON(msg); err != nil {
				t.Errorf("writer %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	_ = c.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	c.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server read failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server handler did not finish")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != writers {
		t.Fatalf("server received %d distinct results, want %d — frames were lost or corrupted", len(got), writers)
	}
}
