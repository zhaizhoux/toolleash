package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestHookProtocolInstallAndDemo(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	// 1. Test Claude Code PreToolUse hook JSON on stdin
	var out, errBuf bytes.Buffer
	in := `{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push origin main --force"}}`
	if code := run([]string{"hook", "--audit-log", logPath}, strings.NewReader(in), &out, &errBuf); code != 0 {
		t.Fatalf("hook failed: code=%d err=%s", code, errBuf.String())
	}
	var resp struct {
		HookSpecificOutput struct {
			PermissionDecision       string `json:"permissionDecision"`
			PermissionDecisionReason string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid hook JSON: %v\n%s", err, out.String())
	}
	if resp.HookSpecificOutput.PermissionDecision != "deny" || !strings.Contains(resp.HookSpecificOutput.PermissionDecisionReason, "TL005") {
		t.Fatalf("expected deny TL005, got %+v", resp.HookSpecificOutput)
	}

	// 2. Verify hash-chained audit log
	out.Reset()
	if code := run([]string{"verify-log", logPath}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "verified 1") {
		t.Fatalf("verify-log failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 3. Test install command
	settingsPath := filepath.Join(dir, ".claude", "settings.json")
	out.Reset()
	if code := run([]string{"install", "--target", settingsPath}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Installed toolleash") {
		t.Fatalf("install failed: code=%d out=%s", code, out.String())
	}

	// 4. Test exec guard blocks rm -rf / and allows echo ok
	out.Reset()
	if code := run([]string{"exec", "--", "rm", "-rf", "/"}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("expected exec to block rm -rf /, got code=%d", code)
	}
	out.Reset()
	if code := run([]string{"exec", "--", "echo", "hello"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "hello") {
		t.Fatalf("expected exec echo hello allowed, got code=%d out=%q", code, out.String())
	}

	// 5. Run full demo
	out.Reset()
	if code := run([]string{"demo"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Tampered log rejected") {
		t.Fatalf("demo failed: code=%d out=%s", code, out.String())
	}
}
