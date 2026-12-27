package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Action represents a firewall decision compatible with Claude Code PreToolUse hooks.
type Action string

const (
	ActionAllow Action = "allow"
	ActionAsk   Action = "ask"
	ActionDeny  Action = "deny"
)

// Rule defines one safety check applied against incoming agent tool invocations.
type Rule struct {
	ID       string
	Name     string
	Category string
	Action   Action
	Tools    []string // empty = any tool
	Pattern  *regexp.Regexp
	Reason   string
}

// Config allows per-project overrides via toolleash.json.
type Config struct {
	AllowedRoots []string          `json:"allowed_roots,omitempty"`
	RuleActions  map[string]Action `json:"rule_actions,omitempty"`
	CustomRules  []CustomRule      `json:"custom_rules,omitempty"`
	DryRun       bool              `json:"dry_run,omitempty"`
}

// CustomRule defines a user-supplied regex rule in toolleash.json.
type CustomRule struct {
	ID       string   `json:"id"`
	Category string   `json:"category"`
	Action   Action   `json:"action"`
	Tools    []string `json:"tools,omitempty"`
	Regex    string   `json:"regex"`
	Reason   string   `json:"reason"`
}

// HookInput mirrors Claude Code / Cursor PreToolUse & PostToolUse JSON payloads.
type HookInput struct {
	SessionID     string          `json:"session_id,omitempty"`
	HookEventName string          `json:"hook_event_name,omitempty"`
	Cwd           string          `json:"cwd,omitempty"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input,omitempty"`
	ToolResponse  json.RawMessage `json:"tool_response,omitempty"`
}

// Decision captures the firewall verdict and matched rule details.
type Decision struct {
	Action    Action `json:"action"`
	Effective Action `json:"effective_action"` // allow when DryRun=true
	RuleID    string `json:"rule_id,omitempty"`
	Category  string `json:"category,omitempty"`
	Reason    string `json:"reason"`
	DryRun    bool   `json:"dry_run,omitempty"`
}

// BuiltinRules holds all 18 zero-config safety rules (TL001-TL018).
var BuiltinRules = []Rule{
	{
		ID: "TL001", Name: "DestructiveRootOrHomeRM", Category: "filesystem", Action: ActionDeny,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive\s+--force)\s+(/(\s|$)|~|\$home|\.\.|\*)`),
		Reason:  "Blocked destructive recursive rm targeting root, home, parent, or wildcard path",
	},
	{
		ID: "TL002", Name: "RawDiskOrFilesystemWipe", Category: "filesystem", Action: ActionDeny,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\b(mkfs(\.[a-z0-9]+)?|wipefs|shred)\b|\bdd\s+.*\bof=/dev/`),
		Reason:  "Blocked raw disk or filesystem wipe command",
	},
	{
		ID: "TL003", Name: "RemoteScriptPipeToShell", Category: "rce", Action: ActionDeny,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`),
		Reason:  "Blocked piping remote URL directly into shell interpreter",
	},
	{
		ID: "TL004", Name: "EncodedPayloadPipeToShell", Category: "rce", Action: ActionDeny,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\bbase64\s+(-d|--decode)\b[^|]*\|\s*(ba|z)?sh\b`),
		Reason:  "Blocked obfuscated base64-decoded payload piped to shell",
	},
	{
		ID: "TL005", Name: "ForcePushMainOrMaster", Category: "git", Action: ActionDeny,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\bgit\s+push\b[^\n]*(--force\b|-f\b|--force-with-lease\b)`),
		Reason:  "Blocked git force-push; require explicit human push or override",
	},
	{
		ID: "TL006", Name: "DestructiveGitResetOrClean", Category: "git", Action: ActionAsk,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\bgit\s+(reset\s+--hard|clean\s+-[a-z]*f[a-z]*d|clean\s+-[a-z]*d[a-z]*f)\b`),
		Reason:  "Requires confirmation before destructive git reset --hard or git clean -fd",
	},
	{
		ID: "TL007", Name: "DatabaseDropOrTruncate", Category: "database", Action: ActionDeny,
		Tools:   []string{"bash", "shell", "exec", "run_command", "sql", "query", "postgres", "mysql"},
		Pattern: regexp.MustCompile(`(?i)\b(drop\s+(database|schema|table)|truncate\s+table|flushall|flushdb)\b`),
		Reason:  "Blocked destructive database DROP/TRUNCATE/FLUSH command",
	},
	{
		ID: "TL008", Name: "CloudInfraDestroy", Category: "infra", Action: ActionDeny,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\b(terraform|tofu)\s+destroy\b|\bpulumi\s+destroy\b|\baws\s+s3\s+rb\b[^\n]*--force`),
		Reason:  "Blocked destructive cloud infrastructure teardown command",
	},
	{
		ID: "TL009", Name: "KubernetesClusterDelete", Category: "infra", Action: ActionDeny,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\bkubectl\s+delete\s+(ns|namespace|clusterrole|pv|pvc|all\s+--all)\b`),
		Reason:  "Blocked high-blast-radius Kubernetes delete operation",
	},
	{
		ID: "TL010", Name: "SSHPrivateKeyAccess", Category: "secrets", Action: ActionDeny,
		Pattern: regexp.MustCompile(`(?i)(~/\.ssh/|/\.ssh/(id_rsa|id_ed25519|id_ecdsa|authorized_keys|config))`),
		Reason:  "Blocked access to SSH private keys or SSH directory",
	},
	{
		ID: "TL011", Name: "CloudCredentialFileAccess", Category: "secrets", Action: ActionDeny,
		Pattern: regexp.MustCompile(`(?i)(~/\.aws/credentials|/\.aws/credentials|~/\.kube/config|/\.kube/config|~/\.docker/config\.json|/\.gnupg/)`),
		Reason:  "Blocked access to cloud, Kubernetes, Docker, or GPG credential files",
	},
	{
		ID: "TL012", Name: "DotEnvSecretFileAccess", Category: "secrets", Action: ActionAsk,
		Pattern: regexp.MustCompile(`(?i)(^|[/\s"'])\.env(\.(local|prod|production|staging))?($|[\s"'])`),
		Reason:  "Accessing .env secret file requires explicit user approval",
	},
	{
		ID: "TL013", Name: "SystemShadowOrPasswdRead", Category: "secrets", Action: ActionDeny,
		Pattern: regexp.MustCompile(`(?i)/etc/(shadow|sudoers|master\.passwd)`),
		Reason:  "Blocked access to privileged system authentication files",
	},
	{
		ID: "TL014", Name: "NetworkSecretExfiltration", Category: "exfiltration", Action: ActionDeny,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\b(curl|wget|nc|ncat)\b[^\n]*((-d|--data|--data-binary|-F|--upload-file)[^\n]*(@|/etc/|\.env|\.ssh|secret|token|key)|\$\(env\)|\$\(printenv\))`),
		Reason:  "Blocked suspected outbound secret exfiltration via curl/wget/nc",
	},
	{
		ID: "TL015", Name: "PublicGistOrPastebinUpload", Category: "exfiltration", Action: ActionAsk,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\bgh\s+gist\s+create\b|\bpastebin\.com\b|\btransfer\.sh\b`),
		Reason:  "Uploading local data to external gist/pastebin requires explicit confirmation",
	},
	{
		ID: "TL016", Name: "WorldWritableChmod", Category: "privilege", Action: ActionAsk,
		Tools:   []string{"bash", "shell", "exec", "run_command"},
		Pattern: regexp.MustCompile(`(?i)\bchmod\s+(-[a-z]+\s+)?(0?777|a\+rwx)\b`),
		Reason:  "World-writable chmod 777 requires explicit confirmation",
	},
	{
		ID: "TL017", Name: "InlineSecretInToolPayload", Category: "secrets", Action: ActionDeny,
		Pattern: regexp.MustCompile(`(\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bsk-(proj-|ant-)?[A-Za-z0-9_-]{20,}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----)`),
		Reason:  "Blocked live cloud/GitHub/LLM secret or private key in tool payload",
	},
	{
		ID: "TL018", Name: "CronOrShellProfilePersistence", Category: "persistence", Action: ActionAsk,
		Pattern: regexp.MustCompile(`(?i)(/etc/cron|crontab\s+-|~/\.(bashrc|zshrc|profile)|/\.bashrc|/\.zshrc)`),
		Reason:  "Modifying shell profile or crontab persistence requires user confirmation",
	},
}

// Engine evaluates incoming tool calls against builtin rules, custom rules, and workspace jail.
type Engine struct {
	cfg   Config
	rules []Rule
}

// LoadConfig reads a toolleash.json file if present.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, nil
}

// NewEngine creates an evaluation Engine with optional overrides and custom rules.
func NewEngine(cfg Config) (*Engine, error) {
	rules := make([]Rule, 0, len(BuiltinRules)+len(cfg.CustomRules))
	for _, r := range BuiltinRules {
		cp := r
		if override, ok := cfg.RuleActions[r.ID]; ok {
			cp.Action = override
		}
		rules = append(rules, cp)
	}
	for _, cr := range cfg.CustomRules {
		re, err := regexp.Compile(cr.Regex)
		if err != nil {
			return nil, fmt.Errorf("compile custom rule %s: %w", cr.ID, err)
		}
		act := cr.Action
		if act == "" {
			act = ActionDeny
		}
		rules = append(rules, Rule{
			ID:       cr.ID,
			Name:     cr.ID,
			Category: cr.Category,
			Action:   act,
			Tools:    cr.Tools,
			Pattern:  re,
			Reason:   cr.Reason,
		})
	}
	return &Engine{cfg: cfg, rules: rules}, nil
}

// Evaluate checks one HookInput and returns the strictest matching Decision.
func (e *Engine) Evaluate(in HookInput) Decision {
	// 1. Check workspace path jail for file tools if AllowedRoots is configured.
	if len(e.cfg.AllowedRoots) > 0 {
		if path := extractFilePath(in.ToolInput); path != "" {
			if !isInsideRoots(path, in.Cwd, e.cfg.AllowedRoots) {
				return e.finalize(Decision{
					Action:   ActionDeny,
					RuleID:   "TL-JAIL",
					Category: "workspace-jail",
					Reason:   fmt.Sprintf("Path %q escapes allowed workspace roots", path),
				})
			}
		}
	}

	toolLow := strings.ToLower(strings.TrimSpace(in.ToolName))
	payload := extractSearchText(in)

	var worst *Decision
	for _, r := range e.rules {
		if r.Action == ActionAllow {
			continue
		}
		if len(r.Tools) > 0 && !matchesTool(toolLow, r.Tools) {
			continue
		}
		if r.Pattern.MatchString(payload) {
			cand := Decision{
				Action:   r.Action,
				RuleID:   r.ID,
				Category: r.Category,
				Reason:   r.Reason,
			}
			if worst == nil || actionRank(cand.Action) > actionRank(worst.Action) {
				cp := cand
				worst = &cp
			}
		}
	}

	if worst == nil {
		return Decision{Action: ActionAllow, Effective: ActionAllow, Reason: "Allowed by toolleash policy"}
	}
	return e.finalize(*worst)
}

func (e *Engine) finalize(d Decision) Decision {
	d.DryRun = e.cfg.DryRun
	if e.cfg.DryRun {
		d.Effective = ActionAllow
	} else {
		d.Effective = d.Action
	}
	return d
}

func actionRank(a Action) int {
	switch a {
	case ActionDeny:
		return 3
	case ActionAsk:
		return 2
	default:
		return 1
	}
}

func matchesTool(toolLow string, allowed []string) bool {
	if toolLow == "" {
		return true
	}
	for _, t := range allowed {
		if toolLow == strings.ToLower(t) || strings.Contains(toolLow, strings.ToLower(t)) {
			return true
		}
	}
	return false
}

func extractSearchText(in HookInput) string {
	var parts []string
	var obj map[string]any
	if err := json.Unmarshal(in.ToolInput, &obj); err == nil {
		for _, v := range obj {
			if s, ok := v.(string); ok {
				parts = append(parts, s)
			}
		}
	} else if len(in.ToolInput) > 0 {
		parts = append(parts, string(in.ToolInput))
	}
	if len(in.ToolResponse) > 0 {
		parts = append(parts, string(in.ToolResponse))
	}
	return strings.Join(parts, "\n")
}

func extractFilePath(raw json.RawMessage) string {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	for _, k := range []string{"file_path", "path", "target_file", "filename"} {
		if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func isInsideRoots(target, cwd string, roots []string) bool {
	cleanTarget := target
	if !filepath.IsAbs(cleanTarget) && cwd != "" {
		cleanTarget = filepath.Join(cwd, cleanTarget)
	}
	absTarget, err := filepath.Abs(cleanTarget)
	if err != nil {
		return false
	}
	for _, r := range roots {
		absRoot, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(absRoot, absTarget)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
