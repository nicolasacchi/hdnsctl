// Package confirm asks for y/N confirmation of destructive operations.
//
// Unlike namectl, agent mode does NOT imply --yes: in agent mode or without
// an interactive terminal, destructive operations are refused unless --yes
// was given.
package confirm

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrAborted is returned when the user answers anything but y/yes.
var ErrAborted = errors.New("aborted by user")

// NeedYesError is returned when confirmation is required but nobody can be
// asked (agent mode or no terminal).
type NeedYesError struct {
	Action string
	Reason string
	Agent  bool // refused because of agent mode
}

func (e *NeedYesError) Error() string {
	return fmt.Sprintf("refusing to %s without --yes (%s)", e.Action, e.Reason)
}

// Hint is the suggestion shown with NeedYesError. In agent mode it tells
// the agent to get the user's approval instead of adding --yes itself.
func (e *NeedYesError) Hint() string {
	if e.Agent {
		return "show the --dry-run (or 'hdnsctl plan') output to the user and re-run with --yes only after they approve"
	}
	return "review the operation (e.g. with --dry-run or 'hdnsctl plan'), then re-run with --yes"
}

// Options describe how confirmation can be obtained.
type Options struct {
	Yes         bool // --yes given
	AgentMode   bool
	Interactive bool // stdin and stderr are terminals
	In          io.Reader
	Out         io.Writer
}

// Ask returns nil if the action may proceed.
func Ask(action, prompt string, o Options) error {
	if o.Yes {
		return nil
	}
	if o.AgentMode {
		return &NeedYesError{Action: action, Reason: "agent mode never implies --yes", Agent: true}
	}
	if !o.Interactive || o.In == nil {
		return &NeedYesError{Action: action, Reason: "no interactive terminal to confirm"}
	}
	fmt.Fprintf(o.Out, "%s [y/N]: ", prompt)
	sc := bufio.NewScanner(o.In)
	if sc.Scan() {
		a := strings.ToLower(strings.TrimSpace(sc.Text()))
		if a == "y" || a == "yes" {
			return nil
		}
	}
	return ErrAborted
}
