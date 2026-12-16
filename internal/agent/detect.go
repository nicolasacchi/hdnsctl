// Package agent detects whether hdnsctl runs inside an AI coding agent.
//
// In agent mode output is always a JSON envelope. Unlike namectl, agent mode
// never implies --yes: destructive operations still need an explicit --yes.
package agent

import "os"

// EnvVar maps an environment variable to the agent it identifies.
type EnvVar struct {
	Env  string
	Name string
}

// EnvVars lists the environment variables that enable agent mode.
// CLAUDECODE=1 is what Claude Code actually exports; CLAUDE_CODE is kept for
// compatibility with namectl.
var EnvVars = []EnvVar{
	{"CLAUDECODE", "claude-code"},
	{"CLAUDE_CODE", "claude-code"},
	{"CURSOR_AGENT", "cursor"},
	{"CURSOR", "cursor"},
	{"CODEX", "codex"},
	{"OPENAI_CODEX", "codex"},
	{"AIDER", "aider"},
	{"GITHUB_COPILOT", "github-copilot"},
	{"COPILOT_AGENT", "github-copilot"},
	{"CONTINUE_AGENT", "continue"},
	{"AMAZON_Q", "amazon-q"},
	{"FORCE_AGENT_MODE", "agent"},
	{"HDNSCTL_AGENT_MODE", "agent"},
}

// DetectWith checks the given lookup function for agent env vars and returns
// the agent name, or "" when none is set.
func DetectWith(getenv func(string) string) string {
	for _, a := range EnvVars {
		switch getenv(a.Env) {
		case "1", "true", "TRUE", "True":
			return a.Name
		}
	}
	return ""
}

// Detect checks the process environment.
func Detect() string { return DetectWith(os.Getenv) }

// IsAgentMode reports whether an AI coding agent is detected.
func IsAgentMode() bool { return Detect() != "" }
