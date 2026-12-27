package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zhaizhoux/toolleash/internal/policy"
)

func TestHashChainAndTamperDetection(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	if _, err := Append(p, policy.HookInput{SessionID: "s1", ToolName: "Bash"}, policy.Decision{Action: policy.ActionAllow, Effective: policy.ActionAllow, Reason: "ok"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Append(p, policy.HookInput{SessionID: "s1", ToolName: "Bash"}, policy.Decision{Action: policy.ActionDeny, Effective: policy.ActionDeny, RuleID: "TL001", Reason: "blocked rm"}); err != nil {
		t.Fatal(err)
	}

	n, err := Verify(p)
	if err != nil || n != 2 {
		t.Fatalf("expected 2 verified entries, got n=%d err=%v", n, err)
	}

	// Tamper with the log file and confirm Verify catches it immediately!
	raw, _ := os.ReadFile(p)
	tampered := strings.Replace(string(raw), "blocked rm", "allowed rm", 1)
	if err := os.WriteFile(p, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(p); err == nil || !strings.Contains(err.Error(), "TAMPER") {
		t.Fatalf("expected tamper detection error, got %v", err)
	}
}
