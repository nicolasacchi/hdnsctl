package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

type row struct {
	Name string   `json:"name"`
	TTL  *int     `json:"ttl"`
	Vals []string `json:"values"`
}

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]Format{"json": FormatJSON, "YAML": FormatYAML, "table": FormatTable} {
		got, err := ParseFormat(in)
		if err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("xml must fail")
	}
}

func TestTable(t *testing.T) {
	var out, errOut bytes.Buffer
	p := NewPrinter(&out, &errOut, FormatTable, false, true)
	ttl := 300
	err := p.Print([]row{{"www", &ttl, []string{"a", "b"}}, {"@", nil, nil}}, []Column{{Name: "NAME", Field: "name"}, {Name: "TTL", Field: "ttl"}, {Name: "VALUES", Field: "values"}})
	if err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "NAME") || !strings.Contains(s, "www   300  a, b") || !strings.Contains(s, "@     -    -") {
		t.Fatalf("table:\n%s", s)
	}
}

func TestJSONAndYAML(t *testing.T) {
	var out bytes.Buffer
	NewPrinter(&out, io.Discard, FormatJSON, false, true).Print(row{Name: "www"}, nil)
	if !strings.Contains(out.String(), `"name":"www"`) {
		t.Fatalf("json: %s", out.String())
	}
	out.Reset()
	NewPrinter(&out, io.Discard, FormatYAML, false, true).Print(row{Name: "www"}, nil)
	if !strings.Contains(out.String(), "name: www") {
		t.Fatalf("yaml: %s", out.String())
	}
}

func TestAgentEnvelope(t *testing.T) {
	var out bytes.Buffer
	p := NewPrinter(&out, io.Discard, FormatTable, true, false)
	p.SetCommand("hdnsctl zones list")
	p.PrintWithHint([]row{{Name: "x"}}, nil, "next step")
	var env Envelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if !env.Success || env.Command != "hdnsctl zones list" || env.Hint == nil || *env.Hint != "next step" {
		t.Fatalf("envelope = %+v", env)
	}
	out.Reset()
	p.PrintFailure(map[string]int{"failed": 2}, nil, errors.New("2 mismatches"), "fix it")
	var fail map[string]any
	json.Unmarshal(out.Bytes(), &fail)
	if fail["success"] != false || fail["error"] != "2 mismatches" || fail["data"] == nil {
		t.Fatalf("failure envelope = %s", out.String())
	}
	out.Reset()
	p.PrintError(errors.New("boom"), "")
	if !strings.Contains(out.String(), `"success":false`) || !strings.Contains(out.String(), `"error":"boom"`) {
		t.Fatalf("error envelope = %s", out.String())
	}
}

func TestPrintText(t *testing.T) {
	var out bytes.Buffer
	NewPrinter(&out, io.Discard, FormatTable, false, true).PrintText("$ORIGIN example.com.\n", map[string]string{"zonefile": "x"})
	if out.String() != "$ORIGIN example.com.\n" {
		t.Fatalf("text = %q", out.String())
	}
	out.Reset()
	NewPrinter(&out, io.Discard, FormatJSON, false, true).PrintText("ignored", map[string]string{"zonefile": "x"})
	if !strings.Contains(out.String(), `"zonefile":"x"`) {
		t.Fatalf("json = %q", out.String())
	}
}
