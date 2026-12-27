package auditlog

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zhaizhoux/toolleash/internal/policy"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is one hash-chained audit record stored in JSONL format.
type Entry struct {
	Seq       int           `json:"seq"`
	Timestamp string        `json:"timestamp"`
	SessionID string        `json:"session_id,omitempty"`
	Event     string        `json:"event"`
	ToolName  string        `json:"tool_name"`
	Action    policy.Action `json:"action"`
	Effective policy.Action `json:"effective"`
	RuleID    string        `json:"rule_id,omitempty"`
	Reason    string        `json:"reason"`
	PrevHash  string        `json:"prev_hash"`
	Hash      string        `json:"hash"`
}

// ComputeHash deterministically hashes all immutable fields of an audit Entry.
func (e Entry) ComputeHash() string {
	payload := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		e.Seq, e.Timestamp, e.SessionID, e.Event, e.ToolName, e.Action, e.Effective, e.RuleID, e.Reason, e.PrevHash)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// Append writes a new hash-chained audit entry to path.
func Append(path string, in policy.HookInput, dec policy.Decision) (Entry, error) {
	prevHash := genesisHash
	seq := 1

	if data, err := os.ReadFile(path); err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			line := strings.TrimSpace(lines[i])
			if line == "" {
				continue
			}
			var last Entry
			if json.Unmarshal([]byte(line), &last) == nil && last.Hash != "" {
				prevHash = last.Hash
				seq = last.Seq + 1
				break
			}
		}
	}

	ev := in.HookEventName
	if ev == "" {
		ev = "PreToolUse"
	}
	entry := Entry{
		Seq:       seq,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		SessionID: in.SessionID,
		Event:     ev,
		ToolName:  in.ToolName,
		Action:    dec.Action,
		Effective: dec.Effective,
		RuleID:    dec.RuleID,
		Reason:    dec.Reason,
		PrevHash:  prevHash,
	}
	entry.Hash = entry.ComputeHash()

	line, err := json.Marshal(entry)
	if err != nil {
		return entry, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return entry, err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return entry, err
	}
	return entry, nil
}

// Verify checks that every entry in the JSONL audit log forms an unbroken SHA-256 chain.
func Verify(path string) (count int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	expectedPrev := genesisHash
	lineNo := 0

	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if uerr := json.Unmarshal([]byte(line), &e); uerr != nil {
			return count, fmt.Errorf("line %d: invalid JSON: %w", lineNo, uerr)
		}
		if e.PrevHash != expectedPrev {
			return count, fmt.Errorf("line %d (seq #%d): broken hash chain (prev_hash mismatch)", lineNo, e.Seq)
		}
		want := e.ComputeHash()
		if e.Hash != want {
			return count, fmt.Errorf("line %d (seq #%d): TAMPER DETECTED (hash mismatch)", lineNo, e.Seq)
		}
		expectedPrev = e.Hash
		count++
	}
	return count, sc.Err()
}
