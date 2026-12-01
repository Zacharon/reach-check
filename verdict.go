package main

import (
	"fmt"
	"strings"
)

// layerTitle is how a layer is named in sentences.
var layerTitle = map[string]string{
	LayerListener: "the listener",
	LayerDocker:   "Docker publishing",
	LayerUfw:      "ufw",
	LayerFilter:   "the Tailscale packet filter (ACL)",
}

// decide combines the four layers with the real connection attempt.
//
// The rules, in order:
//
//  1. A successful connection plus a layer that says "blocked" is a
//     disagreement. So is a failed connection when every layer says open.
//     Neither side is believed over the other. A connection that did not
//     follow the path the layers describe (DialMismatch) is neither: it is
//     treated like no connection at all.
//  2. Only a successful connection earns "reachable".
//  3. A layer that says "blocked" (and no successful connection) is "blocked".
//  4. An unknown layer is never counted as open. Without a successful
//     connection it makes the verdict "undetermined".
//  5. All layers open with no connection attempted is "open_unconfirmed".
func decide(layers []Layer, d Dial) Verdict {
	v := Verdict{UnknownLayers: []string{}, Notes: []string{}}

	var blocked []Layer
	seen := map[string]bool{}
	for _, l := range layers {
		seen[l.Name] = true
		switch l.State {
		case StateBlocked:
			blocked = append(blocked, l)
		case StateOpen, StateNotApplicable:
			// known, and not in the way
		default:
			// StateUnknown, and any state this program does not recognise.
			v.UnknownLayers = append(v.UnknownLayers, l.Name)
		}
	}
	// A layer that is missing from the input was not inspected: unknown.
	for _, name := range layerOrder {
		if !seen[name] {
			v.UnknownLayers = append(v.UnknownLayers, name)
		}
	}

	connected := d.State == DialConnected
	failed := d.State == DialRefused || d.State == DialTimeout
	unknown := len(v.UnknownLayers) > 0
	unread := strings.Join(titles(v.UnknownLayers), ", ")

	switch {
	case connected && len(blocked) > 0:
		v.Result, v.ExitCode = ResultDisagreement, ExitDisagreement
		v.Summary = fmt.Sprintf("Disagreement: %s reports a block, but a real connection to %s succeeded. Both cannot be right, and this tool does not pick a side.",
			titleOf(blocked[0].Name), d.Target)
		for _, l := range blocked {
			v.Notes = append(v.Notes, fmt.Sprintf("%s said: %s", capitalise(titleOf(l.Name)), l.Summary))
		}
		v.Notes = append(v.Notes, "Likely causes: the layer check is wrong for this setup, or the connection reached the port by a path this tool does not model.")

	case connected:
		v.Result, v.ExitCode = ResultReachable, ExitReachable
		v.Summary = fmt.Sprintf("Reachable: a real connection to %s succeeded and no layer reports a block.", d.Target)
		if unknown {
			v.Notes = append(v.Notes, fmt.Sprintf("No answer for: %s. The successful connection shows nothing on this path is blocking right now, but that layer's own state is still unknown.", unread))
		}

	case len(blocked) > 0:
		first := blocked[0]
		v.Result, v.ExitCode = ResultBlocked, ExitBlocked
		v.BlockingLayer = first.Name
		v.Summary = fmt.Sprintf("Blocked at %s. %s", titleOf(first.Name), first.Summary)
		v.Fix = first.Fix
		for _, l := range blocked[1:] {
			v.Notes = append(v.Notes, fmt.Sprintf("Also blocking, fix this too: %s. %s", titleOf(l.Name), l.Summary))
		}
		switch {
		case failed:
			v.Notes = append(v.Notes, fmt.Sprintf("The real connection attempt failed too, which fits: %s That does not by itself prove this layer is the cause.", d.Summary))
		case d.State == DialNotRun:
			v.Notes = append(v.Notes, d.Summary)
		default:
			v.Notes = append(v.Notes, "Not confirmed by a real connection. "+d.Summary)
		}
		if unknown {
			v.Notes = append(v.Notes, fmt.Sprintf("No answer for: %s. It may be blocking as well.", unread))
		}

	case failed && unknown:
		v.Result, v.ExitCode = ResultUndetermined, ExitUndetermined
		v.Summary = fmt.Sprintf("Not determined: the real connection to %s failed (%s), and no layer that gave an answer explains it. No answer for: %s.", d.Target, d.State, unread)
		v.Notes = append(v.Notes, "A layer without an answer is the first suspect, but it has not been shown to block. Resolve it (each such layer says how) and run again.")

	case failed:
		v.Result, v.ExitCode = ResultDisagreement, ExitDisagreement
		v.Summary = fmt.Sprintf("Disagreement: every layer says the port is open, but the real connection to %s failed (%s). Something outside these four layers is in the way, or one of them is wrong. This tool does not pick a side.", d.Target, d.State)
		v.Notes = append(v.Notes, "Not inspected by this tool: the client's own firewall and Tailscale state, netfilter rules outside ufw (for example Docker's DOCKER-USER chain), and the service itself rejecting the connection.")

	case unknown:
		v.Result, v.ExitCode = ResultUndetermined, ExitUndetermined
		v.Summary = fmt.Sprintf("Not determined: there is no answer for %s, and no successful connection to settle it. A layer without an answer is not assumed to be open.", unread)
		v.Notes = append(v.Notes, d.Summary)

	default:
		v.Result, v.ExitCode = ResultOpenUnconfirmed, ExitUndetermined
		v.Summary = "No layer on the host blocks this port, but that is not confirmed: there is no successful real connection."
		v.Notes = append(v.Notes, d.Summary)
	}
	return v
}

func titleOf(name string) string {
	if t, ok := layerTitle[name]; ok {
		return t
	}
	return name
}

func titles(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = titleOf(n)
	}
	return out
}

func capitalise(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
