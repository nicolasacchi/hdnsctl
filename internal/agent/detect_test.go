package agent

import "testing"

func clearEnv(t *testing.T) {
	t.Helper()
	for _, e := range EnvVars {
		t.Setenv(e.Env, "")
	}
}

func TestDetect(t *testing.T) {
	tests := []struct {
		env, value, want string
	}{
		{"CLAUDECODE", "1", "claude-code"},
		{"CLAUDE_CODE", "1", "claude-code"},
		{"CURSOR", "1", "cursor"},
		{"CURSOR_AGENT", "true", "cursor"},
		{"CODEX", "TRUE", "codex"},
		{"AIDER", "1", "aider"},
		{"GITHUB_COPILOT", "1", "github-copilot"},
		{"CONTINUE_AGENT", "1", "continue"},
		{"AMAZON_Q", "1", "amazon-q"},
		{"FORCE_AGENT_MODE", "1", "agent"},
		{"HDNSCTL_AGENT_MODE", "true", "agent"},
	}
	for _, tt := range tests {
		t.Run(tt.env, func(t *testing.T) {
			clearEnv(t)
			t.Setenv(tt.env, tt.value)
			if got := Detect(); got != tt.want {
				t.Errorf("Detect() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDetectNotTriggered(t *testing.T) {
	for _, v := range []string{"", "0", "false", "yes"} {
		clearEnv(t)
		t.Setenv("CLAUDECODE", v)
		if got := Detect(); got != "" {
			t.Errorf("CLAUDECODE=%q: Detect() = %q, want empty", v, got)
		}
	}
}

func TestIsAgentMode(t *testing.T) {
	clearEnv(t)
	if IsAgentMode() {
		t.Fatal("IsAgentMode() = true with no env vars")
	}
	t.Setenv("CLAUDECODE", "1")
	if !IsAgentMode() {
		t.Fatal("IsAgentMode() = false with CLAUDECODE=1")
	}
}
