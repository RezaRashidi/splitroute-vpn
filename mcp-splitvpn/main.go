// Standalone Go MCP server for SplitRoute VPN (CLI/Polkit + runtime trace telemetry).
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	serverName      = "splitvpn"
	serverVersion   = "1.0.0"
	protocolVersion = "2024-11-05"
	maxTextBytes    = 180 * 1024
)

var (
	identRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	cidrRe  = regexp.MustCompile(`^[0-9./:, ]+$`)
	markRe  = regexp.MustCompile(`^(0x[0-9a-fA-F]+|[0-9]+)$`)
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type cmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

type runnerFunc func(ctx context.Context, timeout time.Duration, bin string, args ...string) cmdResult

type splitClient struct {
	cliBin     string
	ctlBin     string
	runtimeDir string
	readOnly   bool
	usePkexec  bool
	run        runnerFunc
}

func defaultRunner(ctx context.Context, timeout time.Duration, bin string, args ...string) cmdResult {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	rc := 0
	if cmd.ProcessState != nil {
		rc = cmd.ProcessState.ExitCode()
	}
	return cmdResult{
		Stdout:   strings.TrimSpace(outBuf.String()),
		Stderr:   strings.TrimSpace(errBuf.String()),
		ExitCode: rc,
		Err:      err,
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func newSplitClientFromEnv() *splitClient {
	ro := strings.TrimSpace(os.Getenv("SPLITVPN_READ_ONLY"))
	readOnly := strings.EqualFold(ro, "true") || ro == "1"
	usePkexec := os.Geteuid() != 0
	if v := strings.TrimSpace(os.Getenv("SPLITVPN_USE_PKEXEC")); v != "" {
		usePkexec = !(strings.EqualFold(v, "false") || v == "0")
	}
	return &splitClient{
		cliBin:     envOrDefault("SPLITVPN_CLI", "/usr/local/bin/splitvpn"),
		ctlBin:     envOrDefault("SPLITVPN_CTL", "/usr/local/bin/splitvpn-ctl"),
		runtimeDir: envOrDefault("SPLITVPN_RUNTIME_DIR", "/run/splitvpn"),
		readOnly:   readOnly,
		usePkexec:  usePkexec,
		run:        defaultRunner,
	}
}

func argString(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func argBool(args map[string]any, key string, def bool) bool {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true") || t == "1" || strings.EqualFold(t, "on") || strings.EqualFold(t, "yes")
	default:
		return def
	}
}

func argInt(args map[string]any, key string, def, minVal, maxVal int) int {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	n := def
	switch t := v.(type) {
	case float64:
		n = int(t)
	case int:
		n = t
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			n = parsed
		}
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func validateIdent(raw string, allowAll bool) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if allowAll && s == "all" {
		return "all", nil
	}
	if !identRe.MatchString(s) {
		return "", fmt.Errorf("invalid identifier %q (expected lowercase a-z, 0-9, -, _)", raw)
	}
	return s, nil
}

func capText(s string) string {
	if len(s) <= maxTextBytes {
		return s
	}
	return s[:maxTextBytes] + "\n...[truncated]"
}

func formatCmdError(res cmdResult) string {
	parts := []string{}
	if res.Stderr != "" {
		parts = append(parts, res.Stderr)
	}
	if res.Stdout != "" {
		parts = append(parts, res.Stdout)
	}
	if len(parts) == 0 && res.Err != nil {
		parts = append(parts, res.Err.Error())
	}
	msg := strings.Join(parts, "\n")
	if strings.Contains(strings.ToLower(msg), "not authorized") || strings.Contains(strings.ToLower(msg), "dismissed") {
		msg += "\n(Hint: Polkit denied or dismissed authorization for this command.)"
	}
	return capText(msg)
}

func (c *splitClient) runCtl(ctx context.Context, timeout time.Duration, args ...string) cmdResult {
	if c.usePkexec {
		full := append([]string{c.ctlBin}, args...)
		return c.run(ctx, timeout, "pkexec", full...)
	}
	return c.run(ctx, timeout, c.ctlBin, args...)
}

func (c *splitClient) readRuntimeJSON() (map[string]any, error) {
	path := filepath.Join(c.runtimeDir, "runtime-state.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func (c *splitClient) readRecentEvents(limit int) []map[string]any {
	path := filepath.Join(c.runtimeDir, "events.jsonl")
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	out := make([]map[string]any, 0, len(lines))
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(ln), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

func marshalPretty(v any) (string, bool) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("%v", v), false
	}
	return capText(string(b)), false
}

func (c *splitClient) callTool(name string, args map[string]any) (string, bool) {
	if args == nil {
		args = map[string]any{}
	}
	ctx := context.Background()

	switch name {
	case "list_profiles":
		res := c.run(ctx, 15*time.Second, c.cliBin, "status", "--json", "--light")
		if res.Err != nil {
			return formatCmdError(res), true
		}
		var st map[string]any
		if err := json.Unmarshal([]byte(res.Stdout), &st); err != nil {
			return fmt.Sprintf("Failed to parse status JSON: %v", err), true
		}
		rawProfs, _ := st["profiles"].(map[string]any)
		items := make([]map[string]any, 0, len(rawProfs))
		for pname, val := range rawProfs {
			pm, _ := val.(map[string]any)
			items = append(items, map[string]any{
				"name":            pname,
				"label":           pm["label"],
				"description":     pm["description"],
				"protocol":        pm["protocol"],
				"server":          pm["server"],
				"iface":           pm["iface"],
				"enabled":         pm["enabled"],
				"connected":       pm["connected"],
				"local_ip":        pm["local_ip"],
				"primary_subnets": pm["primary_subnets"],
				"extra_subnets":   pm["extra_subnets"],
				"subnets":         pm["subnets"],
				"last_error":      pm["last_error"],
			})
		}
		return marshalPretty(map[string]any{
			"active_count":   st["active_count"],
			"total_profiles": st["total_profiles"],
			"profiles":       items,
		})

	case "get_status":
		cliArgs := []string{"status", "--json"}
		if argBool(args, "light", false) {
			cliArgs = append(cliArgs, "--light")
		}
		res := c.run(ctx, 15*time.Second, c.cliBin, cliArgs...)
		if res.Err != nil {
			return formatCmdError(res), true
		}
		return capText(res.Stdout), false

	case "verify_routing":
		res := c.run(ctx, 20*time.Second, c.cliBin, "verify", "--json")
		if res.Stdout != "" {
			return capText(res.Stdout), res.ExitCode != 0 && !strings.HasPrefix(strings.TrimSpace(res.Stdout), "{")
		}
		if res.Err != nil {
			return formatCmdError(res), true
		}
		return "{}", false

	case "get_connection_trace":
		rstate, err := c.readRuntimeJSON()
		if err != nil {
			return fmt.Sprintf("Failed to read runtime-state.json: %v", err), true
		}
		profFilter := argString(args, "profile")
		if profFilter != "" {
			p, perr := validateIdent(profFilter, false)
			if perr != nil {
				return perr.Error(), true
			}
			traces, _ := rstate["traces"].(map[string]any)
			return marshalPretty(map[string]any{
				"profile":   p,
				"trace":     traces[p],
				"sleep":     rstate["sleep"],
				"errors":    rstate["errors"],
				"conflicts": rstate["conflicts"],
			})
		}
		return marshalPretty(rstate)

	case "get_config":
		res := c.run(ctx, 10*time.Second, c.cliBin, "config", "show")
		if res.Err != nil {
			return formatCmdError(res), true
		}
		return capText(res.Stdout), false

	case "get_logs":
		lines := argInt(args, "lines", 50, 1, 500)
		cliArgs := []string{"logs", "-n", strconv.Itoa(lines)}
		if argBool(args, "errors_only", false) {
			cliArgs = append(cliArgs, "--errors")
		}
		if p := argString(args, "profile"); p != "" {
			validP, err := validateIdent(p, false)
			if err != nil {
				return err.Error(), true
			}
			cliArgs = append(cliArgs, "--profile", validP)
		}
		res := c.run(ctx, 15*time.Second, c.cliBin, cliArgs...)
		if res.Err != nil {
			return formatCmdError(res), true
		}
		if res.Stdout == "" {
			return "(no matching log entries)", false
		}
		return capText(res.Stdout), false

	case "check_deps":
		res := c.run(ctx, 10*time.Second, c.cliBin, "deps", "check")
		if res.Err != nil {
			return formatCmdError(res), true
		}
		return capText(res.Stdout), false

	case "get_watchdog_status":
		jLines := argInt(args, "journal_lines", 20, 1, 100)
		svcRes := c.run(ctx, 10*time.Second, "systemctl", "status", "splitvpn-watchdog", "--no-pager", "-n", "5")
		jRes := c.run(ctx, 10*time.Second, "journalctl", "-u", "splitvpn-watchdog", "--no-pager", "-n", strconv.Itoa(jLines))
		rstate, _ := c.readRuntimeJSON()
		payload := map[string]any{
			"service_status": svcRes.Stdout,
			"service_exit":   svcRes.ExitCode,
			"journal":        jRes.Stdout,
			"sleep":          rstate["sleep"],
			"recent_events":  c.readRecentEvents(15),
		}
		return marshalPretty(payload)

	case "tunnel_control":
		if c.readOnly {
			return "Blocked: SPLITVPN_READ_ONLY is enabled", true
		}
		action := strings.ToLower(argString(args, "action"))
		if action != "up" && action != "down" && action != "toggle" {
			return fmt.Sprintf("Invalid action %q (expected up, down, or toggle)", action), true
		}
		target, err := validateIdent(argString(args, "target"), true)
		if err != nil {
			return err.Error(), true
		}
		res := c.runCtl(ctx, 60*time.Second, action, target)
		if res.Stdout != "" && strings.HasPrefix(strings.TrimSpace(res.Stdout), "{") {
			return capText(res.Stdout), res.ExitCode != 0
		}
		if res.Err != nil {
			return formatCmdError(res), true
		}
		return capText(res.Stdout), false

	case "toggle_cross_route":
		if c.readOnly {
			return "Blocked: SPLITVPN_READ_ONLY is enabled", true
		}
		prof, err := validateIdent(argString(args, "profile"), false)
		if err != nil {
			return err.Error(), true
		}
		crossID, err := validateIdent(argString(args, "cross_id"), false)
		if err != nil {
			return err.Error(), true
		}
		if _, has := args["enabled"]; !has {
			return "Missing required boolean parameter: enabled", true
		}
		flag := "0"
		if argBool(args, "enabled", false) {
			flag = "1"
		}
		res := c.runCtl(ctx, 30*time.Second, "set-cross", prof, crossID, flag)
		if res.Err != nil {
			return formatCmdError(res), true
		}
		return capText(res.Stdout), false

	case "sync_routes":
		if c.readOnly {
			return "Blocked: SPLITVPN_READ_ONLY is enabled", true
		}
		res := c.runCtl(ctx, 30*time.Second, "sync-routes")
		if res.Err != nil {
			return formatCmdError(res), true
		}
		return capText(res.Stdout), false

	case "configure_profile":
		return c.handleConfigureProfile(ctx, args)

	case "configure_cross_route":
		return c.handleConfigureCrossRoute(ctx, args)

	default:
		return fmt.Sprintf("Unknown tool: %s", name), true
	}
}

func (c *splitClient) handleConfigureProfile(ctx context.Context, args map[string]any) (string, bool) {
	if c.readOnly {
		return "Blocked: SPLITVPN_READ_ONLY is enabled", true
	}
	if !argBool(args, "confirmed", false) {
		return "Refused: configure_profile requires confirmed=true (triggers splitvpn-admin Polkit auth).", true
	}
	prof, err := validateIdent(argString(args, "profile"), false)
	if err != nil {
		return err.Error(), true
	}
	cliArgs := []string{"config", "set", prof}
	if v := argString(args, "label"); v != "" {
		cliArgs = append(cliArgs, "--label", v)
	}
	if _, has := args["description"]; has {
		cliArgs = append(cliArgs, "--description", argString(args, "description"))
	}
	if v := strings.ToLower(argString(args, "protocol")); v != "" {
		if v != "l2tp" && v != "wireguard" && v != "openvpn" && v != "pptp" {
			return fmt.Sprintf("Invalid protocol %q", v), true
		}
		cliArgs = append(cliArgs, "--protocol", v)
	}
	if v := argString(args, "server"); v != "" {
		cliArgs = append(cliArgs, "--server", v)
	}
	if v := argString(args, "subnets"); v != "" {
		if !cidrRe.MatchString(v) {
			return "Invalid subnets format", true
		}
		cliArgs = append(cliArgs, "--subnets", v)
	}
	if v := argString(args, "extra_subnets"); v != "" {
		if !cidrRe.MatchString(v) {
			return "Invalid extra_subnets format", true
		}
		cliArgs = append(cliArgs, "--extra-subnets", v)
	}
	for _, pair := range [][2]string{
		{"enabled", "--enabled"},
		{"default_connect", "--default-connect"},
		{"ipsec", "--ipsec"},
		{"l2tp_random_sport", "--l2tp-random-sport"},
		{"nat_enabled", "--nat-enabled"},
		{"nat_masq", "--nat-masq"},
	} {
		if _, has := args[pair[0]]; has {
			val := "off"
			if argBool(args, pair[0], false) {
				val = "on"
			}
			cliArgs = append(cliArgs, pair[1], val)
		}
	}
	if v := argString(args, "nat_from"); v != "" {
		if !cidrRe.MatchString(v) {
			return "Invalid nat_from CIDR", true
		}
		cliArgs = append(cliArgs, "--nat-from", v)
	}
	if v := argString(args, "nat_to"); v != "" {
		if !cidrRe.MatchString(v) {
			return "Invalid nat_to CIDR", true
		}
		cliArgs = append(cliArgs, "--nat-to", v)
	}
	if v := argString(args, "nat_mark"); v != "" {
		if !markRe.MatchString(v) {
			return "Invalid nat_mark", true
		}
		cliArgs = append(cliArgs, "--nat-mark", v)
	}
	if _, has := args["nat_table"]; has {
		cliArgs = append(cliArgs, "--nat-table", strconv.Itoa(argInt(args, "nat_table", 1110, 100, 32700)))
	}
	if argBool(args, "clear_nat", false) {
		cliArgs = append(cliArgs, "--clear-nat")
	}
	res := c.run(ctx, 60*time.Second, c.cliBin, cliArgs...)
	if res.Err != nil {
		return formatCmdError(res), true
	}
	out := res.Stdout
	if out == "" {
		out = fmt.Sprintf(`{"ok": true, "profile": %q}`, prof)
	}
	return capText(out), false
}

func (c *splitClient) handleConfigureCrossRoute(ctx context.Context, args map[string]any) (string, bool) {
	if c.readOnly {
		return "Blocked: SPLITVPN_READ_ONLY is enabled", true
	}
	if !argBool(args, "confirmed", false) {
		return "Refused: configure_cross_route requires confirmed=true (triggers splitvpn-admin Polkit auth).", true
	}
	action := strings.ToLower(argString(args, "action"))
	prof, err := validateIdent(argString(args, "profile"), false)
	if err != nil {
		return err.Error(), true
	}
	var cliArgs []string
	switch action {
	case "add":
		cliArgs = []string{"config", "cross", "add", prof}
		if cid := argString(args, "cross_id"); cid != "" {
			validCID, cerr := validateIdent(cid, false)
			if cerr != nil {
				return cerr.Error(), true
			}
			cliArgs = append(cliArgs, "--id", validCID)
		}
		if tp := argString(args, "target_profile"); tp != "" {
			validTP, terr := validateIdent(tp, false)
			if terr != nil {
				return terr.Error(), true
			}
			cliArgs = append(cliArgs, "--target", validTP)
		}
		if subs := argString(args, "subnets"); subs != "" {
			if !cidrRe.MatchString(subs) {
				return "Invalid subnets format", true
			}
			cliArgs = append(cliArgs, "--subnets", subs)
		}
		if lbl := argString(args, "label"); lbl != "" {
			cliArgs = append(cliArgs, "--label", lbl)
		}
		if _, has := args["metric"]; has {
			cliArgs = append(cliArgs, "--metric", strconv.Itoa(argInt(args, "metric", 200, 1, 65535)))
		}
		if _, has := args["quick_toggle"]; has {
			q := "off"
			if argBool(args, "quick_toggle", true) {
				q = "on"
			}
			cliArgs = append(cliArgs, "--quick-toggle", q)
		}
	case "remove":
		crossID, cerr := validateIdent(argString(args, "cross_id"), false)
		if cerr != nil {
			return cerr.Error(), true
		}
		cliArgs = []string{"config", "cross", "remove", prof, crossID}
	default:
		return fmt.Sprintf("Invalid action %q (expected add or remove)", action), true
	}
	res := c.run(ctx, 60*time.Second, c.cliBin, cliArgs...)
	if res.Err != nil {
		return formatCmdError(res), true
	}
	out := res.Stdout
	if out == "" {
		out = fmt.Sprintf(`{"ok": true, "action": %q, "profile": %q}`, action, prof)
	}
	return capText(out), false
}

var toolsList = []map[string]any{
	{"name": "list_profiles", "description": "List all configured VPN profiles with name, label, description (AI/team notes), protocol, server, subnets, enabled, and live connected status.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	{"name": "get_status", "description": "Get live SplitRoute VPN status JSON: uplink, local LANs, proxy overlays, rule priorities, tunnels, cross-routes, NAT state, sleep/wake state, and connection traces.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"light": map[string]any{"type": "boolean", "default": false, "description": "Skip per-interface route table and dependency probes for lower overhead."}}}},
	{"name": "verify_routing", "description": "Run live kernel `ip -4 route get` checks for server bypasses, tunnel subnets, 1:1 NAT fwmarks, and local LAN preservation.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	{"name": "get_connection_trace", "description": "Read /run/splitvpn/runtime-state.json directly (zero-fork) for per-profile stage pipeline progress, retry history, stage commands/logs/errors, conflicts, and sleep/wake state.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"profile": map[string]any{"type": "string", "description": "Optional profile name filter."}}}},
	{"name": "get_config", "description": "Show non-secret SplitRoute VPN configuration (/etc/splitvpn/config.json). Never exposes credentials or private keys.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	{"name": "get_logs", "description": "Read redacted SplitRoute VPN logs (commands, errors, watchdog/sleep events).", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"lines": map[string]any{"type": "integer", "default": 50, "description": "Number of log lines (1-500)."}, "errors_only": map[string]any{"type": "boolean", "default": false, "description": "Show only WARN/ERROR entries."}, "profile": map[string]any{"type": "string", "description": "Optional profile name filter."}}}},
	{"name": "check_deps", "description": "Check OS info and installed/missing protocol binaries (ip, iptables, ipsec, xl2tpd, pppd, wg, openvpn, pptp).", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	{"name": "get_watchdog_status", "description": "Inspect splitvpn-watchdog systemd service status, recent journal entries, sleep/wake phase, and recent events.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"journal_lines": map[string]any{"type": "integer", "default": 20, "description": "Journal lines to fetch (1-100)."}}}},
	{"name": "tunnel_control", "description": "Connect, disconnect, or toggle a VPN profile (or 'all') via Polkit-authorized splitvpn-ctl.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"action": map[string]any{"type": "string", "enum": []string{"up", "down", "toggle"}}, "target": map[string]any{"type": "string", "description": "Profile name or 'all'."}}, "required": []string{"action", "target"}}},
	{"name": "toggle_cross_route", "description": "Enable or disable a cross-route rule on a profile live via splitvpn-ctl.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"profile": map[string]any{"type": "string"}, "cross_id": map[string]any{"type": "string"}, "enabled": map[string]any{"type": "boolean"}}, "required": []string{"profile", "cross_id", "enabled"}}},
	{"name": "sync_routes", "description": "Reconcile kernel bypass routes, tunnel subnets, auto cross-routes, 1:1 NAT, and mangle rules via splitvpn-ctl.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	{"name": "configure_profile", "description": "Create or modify non-secret VPN profile settings (description, subnets, protocol, server, NAT map, plain-L2TP random sport). Requires confirmed=true and Polkit admin auth.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"profile": map[string]any{"type": "string"}, "label": map[string]any{"type": "string"}, "description": map[string]any{"type": "string", "description": "Notes describing which subnets/services use this VPN and when to connect."}, "protocol": map[string]any{"type": "string", "enum": []string{"l2tp", "wireguard", "openvpn", "pptp"}}, "server": map[string]any{"type": "string"}, "subnets": map[string]any{"type": "string", "description": "Comma-separated primary CIDRs."}, "extra_subnets": map[string]any{"type": "string", "description": "Comma-separated extra CIDRs."}, "enabled": map[string]any{"type": "boolean"}, "default_connect": map[string]any{"type": "boolean"}, "ipsec": map[string]any{"type": "boolean"}, "l2tp_random_sport": map[string]any{"type": "boolean"}, "nat_enabled": map[string]any{"type": "boolean"}, "nat_from": map[string]any{"type": "string"}, "nat_to": map[string]any{"type": "string"}, "nat_mark": map[string]any{"type": "string"}, "nat_table": map[string]any{"type": "integer"}, "nat_masq": map[string]any{"type": "boolean"}, "clear_nat": map[string]any{"type": "boolean"}, "confirmed": map[string]any{"type": "boolean", "default": false}}, "required": []string{"profile"}}},
	{"name": "configure_cross_route", "description": "Add or remove a cross-route entry on a profile. Requires confirmed=true and Polkit admin auth.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"action": map[string]any{"type": "string", "enum": []string{"add", "remove"}}, "profile": map[string]any{"type": "string"}, "cross_id": map[string]any{"type": "string"}, "target_profile": map[string]any{"type": "string"}, "subnets": map[string]any{"type": "string", "description": "Comma-separated CIDRs."}, "label": map[string]any{"type": "string"}, "metric": map[string]any{"type": "integer"}, "quick_toggle": map[string]any{"type": "boolean"}, "confirmed": map[string]any{"type": "boolean", "default": false}}, "required": []string{"action", "profile"}}},
}

type stdioServer struct {
	mu     sync.Mutex
	out    io.Writer
	client *splitClient
}

func (s *stdioServer) send(resp rpcResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.out.Write(append(b, '\n'))
}

func (s *stdioServer) handleLine(line []byte) {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		s.send(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "Parse error"}})
		return
	}
	switch req.Method {
	case "notifications/initialized", "notifications/cancelled":
		return
	case "server/discover":
		s.send(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "Method not found"}})
	case "initialize":
		s.send(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": serverName, "version": serverVersion},
		}})
	case "ping":
		s.send(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
	case "resources/list":
		s.send(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"resources": []any{}}})
	case "prompts/list":
		s.send(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"prompts": []any{}}})
	case "tools/list":
		s.send(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": toolsList}})
	case "tools/call":
		var p toolCallParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			s.send(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "Invalid params"}})
			return
		}
		txt, isErr := s.client.callTool(p.Name, p.Arguments)
		s.send(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": txt}},
			"isError": isErr,
		}})
	default:
		if len(req.ID) > 0 && string(req.ID) != "null" {
			s.send(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "Method not found: " + req.Method}})
		}
	}
}

func main() {
	srv := &stdioServer{out: os.Stdout, client: newSplitClientFromEnv()}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		srv.handleLine(line)
	}
}
