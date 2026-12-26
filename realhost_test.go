package main

import (
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
)

// Regression tests for what the first runs against a real host in CI turned up
// (EVIDENCE.md, section 6).

// After an ACL change, Tailscale 1.100 and later enforce the new filter while
// debug-packet-filter-matches can still return the old one. The tool read that
// endpoint, so it could go on calling a port blocked after the very fix it had
// advised, and call a port open whose access had been taken away.
func TestRealHostFilterIsTheOneBeingEnforced(t *testing.T) {
	rule := func(port string) string {
		return `[{"IPProto":[6],"Srcs":["100.64.0.2/32"],"SrcCaps":null,"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":` + port + `,"Last":` + port + `}}],"Caps":[]}]`
	}
	answer := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.FormValue("action") != "current-netmap" {
				t.Errorf("tailscaled was asked for %q", r.URL)
			}
			w.WriteHeader(code)
			io.WriteString(w, body)
		}
	}
	// In every case the old endpoint has a rule for port 22 only.
	cases := []struct {
		name             string
		debug            http.HandlerFunc
		port22, port9000 State
	}{
		{"1.98 and later: the netmap counts, not the old endpoint", answer(200, `{"SelfNode":{},"PacketFilter":`+rule("9000")+`,"PacketFilterRules":[]}`), StateBlocked, StateOpen},
		{"before 1.98: the request is not known, the old endpoint is current", answer(400, "unknown action \"current-netmap\"\n"), StateOpen, StateBlocked},
		{"refused", answer(403, "debug access denied\n"), StateUnknown, StateUnknown},
		{"another error", answer(400, "no netmap\n"), StateUnknown, StateUnknown},
		{"a netmap without a filter", answer(200, `{"SelfNode":{}}`), StateUnknown, StateUnknown},
		{"a null filter", answer(200, `{"PacketFilter":null}`), StateUnknown, StateUnknown},
		{"not a netmap", answer(200, `[]`), StateUnknown, StateUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "s.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Skipf("Unix sockets are not available here: %v", err)
			}
			mux := http.NewServeMux()
			mux.HandleFunc("POST /localapi/v0/debug", c.debug)
			mux.HandleFunc("GET /localapi/v0/debug-packet-filter-matches", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, rule("22")) })
			srv := &http.Server{Handler: mux}
			go srv.Serve(ln)
			defer srv.Close()

			in := tsGood(t)
			in.Matches = readFilter(sock)
			wantState(t, evalFilter(in, ask(22), hostV4), c.port22)
			wantState(t, evalFilter(in, ask(9000), hostV4), c.port9000)
		})
	}
}
