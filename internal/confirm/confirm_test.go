package confirm

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestAsk(t *testing.T) {
	var out bytes.Buffer
	cases := []struct {
		name string
		o    Options
		ok   bool
		need bool
	}{
		{"yes flag", Options{Yes: true}, true, false},
		{"yes flag in agent mode", Options{Yes: true, AgentMode: true}, true, false},
		{"agent mode without yes refuses", Options{AgentMode: true, Interactive: true, In: strings.NewReader("y\n"), Out: &out}, false, true},
		{"non-interactive refuses", Options{Interactive: false, In: strings.NewReader("y\n"), Out: &out}, false, true},
		{"interactive y", Options{Interactive: true, In: strings.NewReader("y\n"), Out: &out}, true, false},
		{"interactive YES", Options{Interactive: true, In: strings.NewReader("YES\n"), Out: &out}, true, false},
		{"interactive n", Options{Interactive: true, In: strings.NewReader("n\n"), Out: &out}, false, false},
		{"interactive empty", Options{Interactive: true, In: strings.NewReader("\n"), Out: &out}, false, false},
		{"interactive EOF", Options{Interactive: true, In: strings.NewReader(""), Out: &out}, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Ask("delete zone", "Delete?", c.o)
			if (err == nil) != c.ok {
				t.Fatalf("err = %v", err)
			}
			var ny *NeedYesError
			if errors.As(err, &ny) != c.need {
				t.Fatalf("NeedYesError = %v, want %v (%v)", !c.need, c.need, err)
			}
			if !c.ok && !c.need && !errors.Is(err, ErrAborted) {
				t.Fatalf("want ErrAborted, got %v", err)
			}
		})
	}
}

// The agent-mode refusal hint used to suggest re-running with --yes without
// asking the user first.
func TestAgentHintAsksForApproval(t *testing.T) {
	var ny *NeedYesError
	errors.As(Ask("delete zone", "", Options{AgentMode: true}), &ny)
	if ny == nil || !strings.Contains(ny.Hint(), "to the user") || !strings.Contains(ny.Hint(), "only after they approve") {
		t.Fatalf("agent hint = %v", ny)
	}
	errors.As(Ask("delete zone", "", Options{}), &ny)
	if strings.Contains(ny.Hint(), "approve") {
		t.Fatalf("non-agent hint = %q", ny.Hint())
	}
}
