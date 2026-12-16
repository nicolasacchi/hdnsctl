// Package output renders command results as table, JSON or YAML, and wraps
// them in the agent-mode envelope {success, data, error, hint, command}.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/fatih/color"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// Format is the output format.
type Format int

// Formats.
const (
	FormatTable Format = iota
	FormatJSON
	FormatYAML
)

// ParseFormat parses a format name.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "table", "text":
		return FormatTable, nil
	case "json":
		return FormatJSON, nil
	case "yaml", "yml":
		return FormatYAML, nil
	}
	return FormatTable, fmt.Errorf("unknown output format %q (valid: json, table, yaml)", s)
}

// Column is a table column over a JSON field of each row.
type Column struct {
	Name   string
	Field  string
	Format func(any) string
}

// Tabler lets a value render its own human-readable table.
type Tabler interface {
	Table(w io.Writer) error
}

// Printer writes results.
type Printer struct {
	out, errOut io.Writer
	format      Format
	agentMode   bool
	command     string
}

// NewPrinter creates a Printer.
func NewPrinter(out, errOut io.Writer, format Format, agentMode, noColor bool) *Printer {
	if noColor || agentMode || !IsTTY(out) {
		color.NoColor = true
	}
	return &Printer{out: out, errOut: errOut, format: format, agentMode: agentMode}
}

// Format returns the active format.
func (p *Printer) Format() Format { return p.format }

// AgentMode reports whether the agent envelope is used.
func (p *Printer) AgentMode() bool { return p.agentMode }

// SetCommand sets the command path reported in the envelope.
func (p *Printer) SetCommand(cmd string) { p.command = cmd }

// Out returns the stdout writer.
func (p *Printer) Out() io.Writer { return p.out }

// Envelope is the agent-mode JSON envelope.
type Envelope struct {
	Success bool    `json:"success"`
	Data    any     `json:"data,omitempty"`
	Error   *string `json:"error,omitempty"`
	Hint    *string `json:"hint,omitempty"`
	Command string  `json:"command,omitempty"`
}

// Print renders data. columns drive the table format for lists; values
// implementing Tabler render themselves.
func (p *Printer) Print(data any, columns []Column) error {
	return p.PrintWithHint(data, columns, "")
}

// PrintWithHint renders data and, in agent mode, a hint.
func (p *Printer) PrintWithHint(data any, columns []Column, hint string) error {
	if p.agentMode {
		env := Envelope{Success: true, Data: data, Command: p.command}
		if hint != "" {
			env.Hint = &hint
		}
		return p.printJSON(env)
	}
	return p.render(data, columns)
}

// PrintText prints text verbatim in table format, data otherwise.
func (p *Printer) PrintText(text string, data any) error {
	if !p.agentMode && p.format == FormatTable {
		_, err := io.WriteString(p.out, text)
		return err
	}
	return p.Print(data, nil)
}

// PrintFailure reports a result that is itself a failure (e.g. verify
// mismatches): in agent mode one envelope with success=false and the data;
// otherwise the data on stdout and the error on stderr.
func (p *Printer) PrintFailure(data any, columns []Column, err error, hint string) error {
	if p.agentMode {
		msg := err.Error()
		env := Envelope{Success: false, Data: data, Error: &msg, Command: p.command}
		if hint != "" {
			env.Hint = &hint
		}
		return p.printJSON(env)
	}
	if rerr := p.render(data, columns); rerr != nil {
		return rerr
	}
	return p.PrintError(err, hint)
}

// PrintError reports an error (envelope on stdout in agent mode, stderr
// otherwise).
func (p *Printer) PrintError(err error, hint string) error {
	if p.agentMode {
		msg := err.Error()
		env := Envelope{Success: false, Error: &msg, Command: p.command}
		if hint != "" {
			env.Hint = &hint
		}
		return p.printJSON(env)
	}
	red := color.New(color.FgRed, color.Bold)
	fmt.Fprintf(p.errOut, "%s %s\n", red.Sprint("Error:"), err.Error())
	if hint != "" {
		fmt.Fprintf(p.errOut, "%s %s\n", color.New(color.FgYellow).Sprint("Hint:"), hint)
	}
	return nil
}

// Info prints a progress message to stderr (suppressed in agent mode).
func (p *Printer) Info(format string, args ...any) {
	if !p.agentMode {
		fmt.Fprintf(p.errOut, format+"\n", args...)
	}
}

// Success prints a success message to stderr (suppressed in agent mode).
func (p *Printer) Success(format string, args ...any) {
	if !p.agentMode {
		fmt.Fprintf(p.errOut, "%s %s\n", color.New(color.FgGreen).Sprint("ok"), fmt.Sprintf(format, args...))
	}
}

// Warn prints a warning to stderr in every mode (stdout stays parseable).
func (p *Printer) Warn(format string, args ...any) {
	fmt.Fprintf(p.errOut, "%s %s\n", color.New(color.FgYellow).Sprint("Warning:"), fmt.Sprintf(format, args...))
}

func (p *Printer) render(data any, columns []Column) error {
	switch p.format {
	case FormatJSON:
		return p.printJSON(data)
	case FormatYAML:
		return p.printYAML(data)
	}
	if t, ok := data.(Tabler); ok {
		return t.Table(p.out)
	}
	if columns == nil {
		return p.printYAML(data)
	}
	return p.printTable(data, columns)
}

func (p *Printer) printJSON(v any) error {
	enc := json.NewEncoder(p.out)
	enc.SetEscapeHTML(false)
	if IsTTY(p.out) && !p.agentMode {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(v)
}

func (p *Printer) printYAML(v any) error {
	// Round-trip through JSON so json tags drive the field names.
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var generic any
	if err := json.Unmarshal(b, &generic); err != nil {
		return err
	}
	enc := yaml.NewEncoder(p.out)
	enc.SetIndent(2)
	defer enc.Close()
	return enc.Encode(generic)
}

func (p *Printer) printTable(data any, columns []Column) error {
	rows, err := toRows(data)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		fmt.Fprintln(p.errOut, "No results found.")
		return nil
	}
	w := tabwriter.NewWriter(p.out, 0, 0, 2, ' ', 0)
	headers := make([]string, len(columns))
	for i, c := range columns {
		headers[i] = c.Name
	}
	fmt.Fprintln(w, strings.Join(headers, "\t"))
	for _, row := range rows {
		vals := make([]string, len(columns))
		for i, c := range columns {
			v := getField(row, c.Field)
			if c.Format != nil {
				vals[i] = c.Format(v)
			} else {
				vals[i] = FormatValue(v)
			}
		}
		fmt.Fprintln(w, strings.Join(vals, "\t"))
	}
	return w.Flush()
}

func toRows(data any) ([]map[string]any, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	var arr []map[string]any
	if json.Unmarshal(b, &arr) == nil {
		return arr, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err != nil {
		return nil, fmt.Errorf("table output: %w", err)
	}
	return []map[string]any{obj}, nil
}

func getField(row map[string]any, field string) any {
	var cur any = row
	for _, part := range strings.Split(field, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

// FormatValue renders a JSON-decoded value for a table cell.
func FormatValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "-"
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x))
		}
		return fmt.Sprintf("%g", x)
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = FormatValue(e)
		}
		return strings.Join(parts, ", ")
	case string:
		if x == "" {
			return "-"
		}
		return x
	}
	return fmt.Sprintf("%v", v)
}

// IsTTY reports whether w is a terminal.
func IsTTY(w any) bool {
	if u, ok := w.(interface{ Unwrap() io.Writer }); ok {
		return IsTTY(u.Unwrap())
	}
	if f, ok := w.(*os.File); ok {
		return term.IsTerminal(int(f.Fd()))
	}
	return false
}
