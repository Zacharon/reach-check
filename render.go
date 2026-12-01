package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Text output, for people. --json prints the same Report as data.

var layerHeading = map[string]string{
	LayerListener: "Listener",
	LayerDocker:   "Docker publishing",
	LayerUfw:      "ufw",
	LayerFilter:   "Tailscale filter",
}

var stateWord = map[State]string{
	StateOpen:          "OPEN",
	StateBlocked:       "BLOCKED",
	StateUnknown:       "UNKNOWN",
	StateNotApplicable: "N/A",
}

var dialWord = map[string]string{
	DialConnected: "CONNECTED",
	DialRefused:   "REFUSED",
	DialTimeout:   "TIMEOUT",
	DialError:     "ERROR",
	DialMismatch:  "NOT COUNTED",
	DialNotRun:    "NOT RUN",
}

var resultWord = map[string]string{
	ResultReachable:       "REACHABLE",
	ResultBlocked:         "BLOCKED",
	ResultUndetermined:    "NOT DETERMINED",
	ResultOpenUnconfirmed: "OPEN, NOT CONFIRMED",
	ResultDisagreement:    "DISAGREEMENT",
}

func renderJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

func renderText(out io.Writer, r Report) error {
	w := &bytes.Buffer{}
	where := "this host"
	if r.Mode == "check" {
		where = r.Target
	}
	if r.Host.DialTarget != "" {
		where += " (" + r.Host.DialTarget + ")"
	}
	asked := "no peer named"
	if r.From != "" {
		asked = "asked for peer " + r.From
	}
	fmt.Fprintf(w, "reachcheck: %s port %d on %s, %s\n\n", strings.ToUpper(r.Proto), r.Port, where, asked)

	const indent = "       "
	for i, l := range r.Layers {
		word, ok := stateWord[l.State]
		if !ok {
			word = "UNKNOWN"
		}
		fmt.Fprintf(w, "  %d. %-18s %-8s %s\n", i+1, heading(l.Name), word, l.Summary)
		if l.Reason != "" {
			fmt.Fprintf(w, "%sWhy unknown: %s\n", indent, l.Reason)
		}
		if l.Resolve != "" {
			fmt.Fprintf(w, "%sTo find out: %s\n", indent, l.Resolve)
		}
		if l.Fix != "" {
			fmt.Fprintf(w, "%sFix: %s\n", indent, l.Fix)
		}
		for _, d := range l.Details {
			fmt.Fprintf(w, "%s- %s\n", indent, d)
		}
	}
	word, ok := dialWord[r.Dial.State]
	if !ok {
		word = "ERROR"
	}
	fmt.Fprintf(w, "  %d. %-18s %-8s %s\n", len(r.Layers)+1, "Real connection", word, r.Dial.Summary)

	fmt.Fprintf(w, "\nVERDICT: %s\n", resultWord[r.Verdict.Result])
	fmt.Fprintf(w, "  %s\n", r.Verdict.Summary)
	if r.Verdict.Fix != "" {
		fmt.Fprintf(w, "  Fix: %s\n", r.Verdict.Fix)
	}
	for _, n := range r.Verdict.Notes {
		fmt.Fprintf(w, "  - %s\n", n)
	}
	fmt.Fprintf(w, "  (exit code %d)\n", r.Verdict.ExitCode)
	_, err := out.Write(w.Bytes())
	return err
}

func heading(name string) string {
	if h, ok := layerHeading[name]; ok {
		return h
	}
	return name
}
