package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestHandshakeDiscoverAndList(t *testing.T) {
	var out bytes.Buffer
	srv := &stdioServer{out: &out, client: &splitClient{}}
	srv.handleLine([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	srv.handleLine([]byte(`{"jsonrpc":"2.0","id":2,"method":"server/discover"}`))
	srv.handleLine([]byte(`{"jsonrpc":"2.0","id":3,"method":"notifications/initialized"}`))
	srv.handleLine([]byte(`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`))

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d: %s", len(lines), out.String())
	}
	var r1, r2, r4 rpcResponse
	_ = json.Unmarshal([]byte(lines[0]), &r1)
	_ = json.Unmarshal([]byte(lines[1]), &r2)
	_ = json.Unmarshal([]byte(lines[2]), &r4)
	if r1.Error != nil {
		t.Fatalf("initialize error: %+v", r1.Error)
	}
	if r2.Error == nil || r2.Error.Code != -32601 {
		t.Fatalf("expected -32601 for server/discover, got %+v", r2)
	}
	if r4.Error != nil {
		t.Fatalf("tools/list error: %+v", r4.Error)
	}
}

func TestToolsValidationAndExecution(t *testing.T) {
	rtDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(rtDir, "runtime-state.json"), []byte(`{"sleep":{"phase":"awake"},"traces":{"demo":{"state":"connected"}},"errors":{},"conflicts":{}}`), 0o644)

	var lastBin string
	var lastArgs []string
	c := &splitClient{
		cliBin:     "/usr/local/bin/splitvpn",
		ctlBin:     "/usr/local/bin/splitvpn-ctl",
		runtimeDir: rtDir,
		usePkexec:  true,
		run: func(_ context.Context, _ time.Duration, bin string, args ...string) cmdResult {
			lastBin = bin
			lastArgs = args
			return cmdResult{Stdout: `{"ok": true}`, ExitCode: 0}
		},
	}

	// get_connection_trace reads runtime-state.json directly (no fork)
	txt, isErr := c.callTool("get_connection_trace", map[string]any{"profile": "demo"})
	if isErr || !strings.Contains(txt, `"connected"`) {
		t.Fatalf("unexpected trace response: err=%v txt=%s", isErr, txt)
	}

	// Reject injection target
	_, isErr = c.callTool("tunnel_control", map[string]any{"action": "up", "target": "../bad;id"})
	if !isErr {
		t.Fatal("expected error for invalid target")
	}

	// Valid tunnel_control uses pkexec + splitvpn-ctl
	_, isErr = c.callTool("tunnel_control", map[string]any{"action": "up", "target": "demo"})
	if isErr {
		t.Fatalf("unexpected tunnel_control error")
	}
	if lastBin != "pkexec" || !reflect.DeepEqual(lastArgs, []string{"/usr/local/bin/splitvpn-ctl", "up", "demo"}) {
		t.Fatalf("unexpected command: %s %v", lastBin, lastArgs)
	}

	// toggle_cross_route
	_, isErr = c.callTool("toggle_cross_route", map[string]any{"profile": "demo", "cross_id": "x-peer", "enabled": true})
	if isErr {
		t.Fatalf("unexpected toggle_cross_route error")
	}
	if lastBin != "pkexec" || !reflect.DeepEqual(lastArgs, []string{"/usr/local/bin/splitvpn-ctl", "set-cross", "demo", "x-peer", "1"}) {
		t.Fatalf("unexpected cross command: %s %v", lastBin, lastArgs)
	}

	// configure_profile requires confirmed=true
	_, isErr = c.callTool("configure_profile", map[string]any{"profile": "demo", "subnets": "198.51.100.0/24"})
	if !isErr {
		t.Fatal("expected confirmed=true gate")
	}

	// list_profiles returns compact summary with description
	c.run = func(_ context.Context, _ time.Duration, _ string, _ ...string) cmdResult {
		return cmdResult{Stdout: `{"active_count":1,"total_profiles":1,"profiles":{"demo":{"label":"Demo","description":"Use when demo subnet fails","protocol":"l2tp","server":"198.51.100.1","iface":"ppp10","enabled":true,"connected":true,"local_ip":"198.51.100.2","primary_subnets":["198.51.100.0/24"],"extra_subnets":[],"subnets":["198.51.100.0/24"],"last_error":null}}}`, ExitCode: 0}
	}
	txt, isErr = c.callTool("list_profiles", nil)
	if isErr || !strings.Contains(txt, "Use when demo subnet fails") {
		t.Fatalf("unexpected list_profiles response: err=%v txt=%s", isErr, txt)
	}

	// Read-only mode blocks mutations
	c.readOnly = true
	_, isErr = c.callTool("tunnel_control", map[string]any{"action": "down", "target": "all"})
	if !isErr {
		t.Fatal("expected read-only block")
	}
}
