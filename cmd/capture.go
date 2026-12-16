package cmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nicolasacchi/hdnsctl/internal/dnsq"
	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

func readNamesFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("names file: %w", err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line != "" {
			out = append(out, strings.Fields(line)...)
		}
	}
	return out, sc.Err()
}

func splitList(vals []string) []string {
	var out []string
	for _, v := range vals {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

type captureSummary struct {
	File     string   `json:"file"`
	RRSets   int      `json:"rrsets"`
	Queries  int      `json:"queries"`
	Errors   []string `json:"errors,omitempty"`
	Wildcard bool     `json:"wildcard_detected"`
}

func (c captureSummary) Table(w io.Writer) error {
	_, err := fmt.Fprintf(w, "%s: %d RRSets from %d queries (%d errors). Check it against the provider panel: capture cannot enumerate a zone.\n", c.File, c.RRSets, c.Queries, len(c.Errors))
	return err
}

func newCaptureCmd(app *App) *cobra.Command {
	var (
		server    string
		names     []string
		namesFile string
		onlyNames bool
		types     []string
		file      string
		timeout   time.Duration
	)
	c := &cobra.Command{
		Use:   "capture <domain> --server <ns> [--names a,b] [--names-file f] [--types A,MX]",
		Short: "Best-effort snapshot of a zone as a BIND file, by querying known names",
		Long: `Query a list of names x types directly at an authoritative server (RD=0)
and write what it answers as a BIND zone file. For providers without an
API or AXFR. Nothing is followed: CNAMEs are recorded as CNAMEs.

capture CANNOT enumerate a zone: records under names that are not queried
are missed. The output starts with a header saying so; always check it
against the provider's control panel before using it with plan/apply.

Default names: ` + strings.Join(dnsq.DefaultCaptureNames, ", ") + `
Default types: ` + strings.Join(dnsq.DefaultCaptureTypes, ", ") + `

--names / --names-file ADD names to the defaults (relative names or FQDNs;
the file has one or more names per line, '#' starts a comment);
--only-names drops the defaults.`,
		Example: `  dig +short NS example.com
  hdnsctl capture example.com --server ns1.example.net --names shop,app,_acme-challenge -f example.com.zone`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain := zonefile.NormalizeZone(args[0])
			if server == "" {
				return fmt.Errorf("--server is required (an authoritative nameserver of %s; see 'dig NS %s')", domain, domain)
			}
			extra := splitList(names)
			if namesFile != "" {
				fromFile, err := readNamesFile(namesFile)
				if err != nil {
					return err
				}
				extra = append(extra, fromFile...)
			}
			list := extra
			if !onlyNames {
				list = append(append([]string(nil), dnsq.DefaultCaptureNames...), extra...)
			}
			if len(list) == 0 {
				return fmt.Errorf("no names to query")
			}
			res, err := app.DNS(timeout, "").Capture(cmd.Context(), domain, server, list, splitList(types))
			if err != nil {
				return err
			}
			for _, e := range res.Errors {
				app.Output.Warn("%s", e)
			}
			if res.Wildcard {
				app.Output.Warn("a wildcard record answers for non-existent names; check the captured records")
			}
			if file != "" {
				if err := os.WriteFile(file, []byte(res.Zonefile), 0o644); err != nil {
					return fmt.Errorf("write %s: %w", file, err)
				}
				sum := captureSummary{File: file, RRSets: len(res.RRSets), Queries: res.Queries, Errors: res.Errors, Wildcard: res.Wildcard}
				return app.Output.PrintWithHint(sum, nil, "capture cannot enumerate the zone: compare the file with the provider panel")
			}
			return app.Output.PrintText(res.Zonefile, res)
		},
	}
	c.Flags().StringVar(&server, "server", "", "Authoritative nameserver to query, host[:port] (required)")
	c.Flags().StringSliceVar(&names, "names", nil, "Extra names to query (comma separated, repeatable)")
	c.Flags().StringVar(&namesFile, "names-file", "", "File with extra names to query")
	c.Flags().BoolVar(&onlyNames, "only-names", false, "Query only --names/--names-file, not the built-in list")
	c.Flags().StringSliceVar(&types, "types", nil, "Types to query (default "+strings.Join(dnsq.DefaultCaptureTypes, ",")+")")
	c.Flags().StringVarP(&file, "file", "f", "", "Write the zone file here instead of stdout")
	c.Flags().DurationVar(&timeout, "timeout", 4*time.Second, "Timeout per DNS query")
	return c
}
