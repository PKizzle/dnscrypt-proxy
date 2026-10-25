package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// A client that pings stays connected, and one that goes silent is closed.
func TestWebSocketReadTimeout(t *testing.T) {
	ui := NewMonitoringUI(&Proxy{monitoringUI: MonitoringUIConfig{Enabled: true}})
	if ui == nil {
		t.Fatal("Failed to create monitoring UI")
	}
	ui.wsReadTimeout = 300 * time.Millisecond

	server := httptest.NewServer(http.HandlerFunc(ui.handleWebSocket))
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial websocket: %v", err)
	}
	defer conn.Close()

	// Keep reading so that control frames, including the close, are processed.
	closed := make(chan error, 1)
	go func() {
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				closed <- err
				return
			}
		}
	}()

	for range 4 {
		time.Sleep(150 * time.Millisecond)
		if err := conn.WriteJSON(map[string]string{"type": "ping"}); err != nil {
			t.Fatalf("a pinging client was disconnected: %v", err)
		}
		select {
		case err := <-closed:
			t.Fatalf("a pinging client was disconnected: %v", err)
		default:
		}
	}

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("a silent client was not disconnected")
	}
}
