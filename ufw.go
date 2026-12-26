package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Layer 3: does ufw allow the port in on the Tailscale interface?
//
// Three facts decide whether ufw matters at all, and they are checked first:
//
//   - A Docker-published port never meets ufw's port rules. Docker's NAT rules
//     carry it through the FORWARD chain.
//   - When Tailscale's netfilter mode is on, tailscaled puts a jump to its own
//     ts-input chain at the top of INPUT, and that chain accepts everything
//     arriving on the Tailscale interface. ufw's chains come after it, so ufw
//     never sees Tailscale traffic. This is read from the live ruleset
//     (`iptables -S`), not assumed.
//   - An inactive ufw filters nothing.
//
// Sources, all of which need root:
//
//	ufw status verbose         ufw's own rules and default policy
//	iptables -S INPUT          the order of the chains INPUT jumps to
//	iptables -S ts-input       what Tailscale's chain does
//
// Without root none of them can be read and the layer is unknown.

// cmdResult is the outcome of running one command.
type cmdResult struct {
	Out      string // combined stdout and stderr
	Err      error
	NotFound bool // the program is not installed
}

// ufwInput is everything read for the ufw layer.
type ufwInput struct {
	Status    cmdResult // ufw status verbose
	IptInput  cmdResult // iptables -S INPUT
	IptTS     cmdResult // iptables -S ts-input
	TSStopped bool      // Tailscale was not known to be running when the chains were read
}

type portRange struct{ First, Last int }

// ufwRule is one line of `ufw status`.
type ufwRule struct {
	Raw      string
	Action   string       // allow, deny, reject or limit
	Dir      string       // in, out or fwd
	V6       bool         // the rule is for IPv6
	Iface    string       // "on <iface>", or "" for every interface
	Ports    []portRange  // nil means every port
	Proto    string       // "tcp", "udp", or "" for both
	Dst      netip.Prefix // valid only when the rule names a destination address
	Src      netip.Prefix // valid only when the rule names a source address
	Unparsed bool         // the To or From column was not understood
}

type ufwStatus struct {
	Active    bool
	DefaultIn string // allow, deny or reject; "" when not shown
	Rules     []ufwRule
}

var (
	ufwRuleLine = regexp.MustCompile(`^(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+)$`)
	ufwDefault  = regexp.MustCompile(`^Default:\s+(\w+)\s+\(incoming\)`)
	ufwPortSpec = regexp.MustCompile(`^(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)(?:/(tcp|udp))?$`)
	// The name of an application profile, which `ufw status verbose` prints
	// after the ports the profile stands for: "22/tcp (OpenSSH)", and for IPv6
	// "22/tcp (OpenSSH (v6))". \x00 stands for "(v6)", see dropAppNames.
	ufwAppName = regexp.MustCompile(`(\d(?:/(?:tcp|udp))?) \([A-Za-z0-9][\w .+-]*?( \x00)?\)`)
	ufwAction  = regexp.MustCompile(`\b(?:ALLOW|DENY|REJECT|LIMIT)\b`)
)

// parseUfwStatus reads `ufw status verbose`:
//
//	Status: active
//	Default: deny (incoming), allow (outgoing), deny (routed)
//
//	To                         Action      From
//	--                         ------      ----
//	22/tcp                     ALLOW IN    Anywhere
//	8096/tcp on tailscale0     ALLOW IN    100.64.0.0/10
//	80,443/tcp (Nginx Full)    ALLOW IN    Anywhere
//	22/tcp (v6)                ALLOW IN    Anywhere (v6)
//	22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)
//
// A rule line whose columns are not understood (a source port, for example) is
// kept and marked Unparsed, so the evaluation can refuse to guess rather than
// skip it.
func parseUfwStatus(out string) (ufwStatus, error) {
	var st ufwStatus
	lines := strings.Split(out, "\n")
	seenStatus, inRules := false, false
	for _, line := range lines {
		line = strings.TrimRight(line, " \t\r")
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Status:"):
			switch strings.TrimSpace(strings.TrimPrefix(trimmed, "Status:")) {
			case "active":
				st.Active = true
			case "inactive":
				st.Active = false
			default:
				return st, fmt.Errorf("unrecognised ufw status line %q", trimmed)
			}
			seenStatus = true
		case ufwDefault.MatchString(trimmed):
			st.DefaultIn = ufwDefault.FindStringSubmatch(trimmed)[1]
		case strings.HasPrefix(trimmed, "--"):
			inRules = true
		case inRules && trimmed != "":
			st.Rules = append(st.Rules, parseUfwRule(trimmed))
		}
	}
	if !seenStatus {
		return st, fmt.Errorf("no \"Status:\" line in ufw's output: %s", firstLine(out))
	}
	return st, nil
}

func parseUfwRule(line string) ufwRule {
	r := ufwRule{Raw: strings.Join(strings.Fields(line), " ")}
	// A trailing "# comment" and the "(log)" markers are not part of the match.
	if i := strings.Index(line, "#"); i >= 0 {
		line = line[:i]
	}
	line = strings.NewReplacer("(log-all)", "", "(log)", "").Replace(line)
	line = dropAppNames(line)

	// With two words that could be the action, which one is it? Not guessed.
	m := ufwRuleLine.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil || len(ufwAction.FindAllString(line, -1)) != 1 {
		r.Unparsed = true
		r.Dir = "in" // not known to be anything else, so it stays in play
		return r
	}
	r.Action = strings.ToLower(m[2])
	r.Dir = strings.ToLower(m[3])
	if r.Dir == "" {
		r.Dir = "in" // plain `ufw status` omits the direction for incoming rules
	}

	to, okTo := parseUfwSide(m[1])
	from, okFrom := parseUfwSide(m[4])
	if !okTo || !okFrom || from.ports != nil || from.proto != "" || from.iface != "" {
		// Source ports and "out on" interfaces are legal ufw, but rare, and
		// not modelled here.
		r.Unparsed = true
		return r
	}
	// Between two "Anywhere"s ufw prints "(v6)" on both sides or on neither. On one
	// side only it is the name of a profile that someone called "v6".
	if to.v6 != from.v6 && !to.addr.IsValid() && !from.addr.IsValid() {
		r.Unparsed = true
		return r
	}
	// ufw prints "(v6)" only where the family is not plain from an address.
	r.V6 = to.v6 || from.v6 || to.addr.Addr().Is6() || from.addr.Addr().Is6()
	r.Iface, r.Ports, r.Proto, r.Dst, r.Src = to.iface, to.ports, to.proto, to.addr, from.addr
	return r
}

// dropAppNames takes the names of application profiles out of a rule line and
// leaves their ports. A profile can be called "Office ALLOW List", so this comes
// before anything looks for the action.
func dropAppNames(line string) string {
	line = strings.ReplaceAll(line, "(v6)", "\x00")
	return strings.ReplaceAll(ufwAppName.ReplaceAllString(line, "$1$2"), "\x00", "(v6)")
}

type ufwSide struct {
	addr  netip.Prefix // invalid means "Anywhere"
	ports []portRange
	proto string
	iface string
	v6    bool
}

// parseUfwSide reads one To or From column: "Anywhere", "8096/tcp",
// "8000:8010/tcp", "80,443/tcp", "192.0.2.10", "192.0.2.0/24 22/tcp", each
// optionally followed by "(v6)" and "on <iface>".
func parseUfwSide(s string) (ufwSide, bool) {
	var side ufwSide
	if strings.Contains(s, "(v6)") {
		side.v6 = true
		s = strings.ReplaceAll(s, "(v6)", "")
	}
	f := strings.Fields(s)
	if n := len(f); n >= 3 && f[n-2] == "on" {
		side.iface = f[n-1]
		f = f[:n-2]
	}
	if len(f) == 0 || len(f) > 2 {
		return side, false
	}
	// The address, when there is one, comes first.
	if f[0] == "Anywhere" {
		f = f[1:]
	} else if pfx, ok := parseAddrOrPrefix(f[0]); ok {
		side.addr = pfx
		f = f[1:]
	}
	switch len(f) {
	case 0:
		return side, true
	case 1:
		m := ufwPortSpec.FindStringSubmatch(f[0])
		if m == nil {
			return side, false
		}
		side.proto = m[2]
		for _, part := range strings.Split(m[1], ",") {
			lo, hi, _ := strings.Cut(part, ":")
			if hi == "" {
				hi = lo
			}
			first, err1 := strconv.Atoi(lo)
			last, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || first < 1 || last > 65535 || first > last {
				return side, false
			}
			side.ports = append(side.ports, portRange{first, last})
		}
		return side, true
	}
	return side, false
}

func parseAddrOrPrefix(s string) (netip.Prefix, bool) {
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Masked(), true
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}

// ufwDecision is what ufw's own rules say about the question.
type ufwDecision struct {
	Outcome string // "allow", "deny", or "undecidable"
	Why     string // the rule or policy that decided, or why it cannot be decided
	ByRule  bool   // decided by an explicit rule rather than the default policy
	Limited bool   // allowed by a LIMIT rule, which refuses a source that connects too often
}

// ufwDecide walks the rules the way ufw does: the first matching rule wins, and
// the default incoming policy applies when none matches.
//
// A rule that might match but cannot be evaluated (not understood, or it
// depends on a source address that was not given) does not get guessed at. If
// such a rule could change the outcome, the result is "undecidable".
func ufwDecide(st ufwStatus, q query, target netip.Addr) ufwDecision {
	allows := func(action string) bool { return action == "allow" || action == "limit" }

	var maybe []ufwRule // rules that might match, in front of the deciding one
	var final *ufwRule
	for i := range st.Rules {
		r := st.Rules[i]
		if r.Dir != "in" {
			continue
		}
		if r.Unparsed {
			maybe = append(maybe, r)
			continue
		}
		if r.V6 != q.wantV6() || !ifaceCovers(r.Iface, q.Iface) || (r.Proto != "" && r.Proto != q.Proto) {
			continue
		}
		if r.Ports != nil && !inRanges(r.Ports, q.Port) {
			continue
		}
		if r.Dst.IsValid() {
			if !target.IsValid() {
				maybe = append(maybe, r)
				continue
			}
			if !r.Dst.Contains(target) {
				continue
			}
		}
		if r.Src.IsValid() {
			if !q.From.IsValid() {
				maybe = append(maybe, r)
				continue
			}
			if !r.Src.Contains(q.From) {
				continue
			}
		}
		final = &r
		break
	}

	var d ufwDecision
	switch {
	case final != nil:
		d.ByRule = true
		d.Why = "rule `" + final.Raw + "`"
		d.Outcome = "deny"
		if allows(final.Action) {
			d.Outcome = "allow"
			d.Limited = final.Action == "limit"
		}
	case st.DefaultIn == "allow":
		d.Outcome, d.Why = "allow", "default incoming policy: allow"
	case st.DefaultIn == "deny" || st.DefaultIn == "reject":
		d.Outcome, d.Why = "deny", "no rule matches, and the default incoming policy is "+st.DefaultIn
	default:
		return ufwDecision{Outcome: "undecidable", Why: "no rule matches and ufw's default incoming policy was not shown"}
	}

	for _, r := range maybe {
		// A rule whose action is known and agrees with the outcome cannot change
		// it, whether or not it matches. Any other undecided rule can.
		if r.Action == "" || allows(r.Action) != (d.Outcome == "allow") {
			why := "it depends on an address that is not known here"
			if r.Unparsed {
				why = "this tool does not understand it (it names a source port, for example)"
			}
			return ufwDecision{Outcome: "undecidable", Why: fmt.Sprintf("rule `%s` comes first and might match: %s", r.Raw, why)}
		}
	}
	return d
}

// ifaceCovers reports whether a rule for the interface rule applies to name. No
// interface means every one, and a trailing "+" means every interface whose name
// starts with what is before it, as in iptables.
func ifaceCovers(rule, name string) bool {
	if prefix, ok := strings.CutSuffix(rule, "+"); ok {
		return strings.HasPrefix(name, prefix)
	}
	return rule == "" || rule == name
}

func inRanges(rs []portRange, port int) bool {
	for _, r := range rs {
		if r.First <= port && port <= r.Last {
			return true
		}
	}
	return false
}

// chainRules reads `iptables -S <chain>` and returns the rule specs appended to
// that chain, in order, without their "-A <chain> " prefix. ok is false when
// the listing could not be read or is not what this function expects.
func chainRules(r cmdResult, chain string) (rules []string, ok bool) {
	if r.Err != nil || r.NotFound {
		return nil, false
	}
	header := false
	for _, line := range strings.Split(r.Out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "-P "+chain+" "), line == "-N "+chain:
			header = true
		case strings.HasPrefix(line, "-A "+chain+" "):
			rules = append(rules, strings.TrimPrefix(line, "-A "+chain+" "))
		default:
			return nil, false
		}
	}
	return rules, header
}

// tsAcceptsFirst reads the live IPv4 ruleset and reports whether traffic
// arriving on iface is accepted by Tailscale's ts-input chain before any ufw
// chain sees it.
//
// It answers only the two layouts it can be sure of, and says "not verified"
// for everything else:
//
//   - bypass: the very first rule of INPUT is the jump to ts-input, ufw's own
//     chains follow in the same listing, and ts-input accepts iface with
//     nothing in front that could drop it.
//   - no bypass: ufw's chains are in INPUT and nothing jumps to ts-input, or
//     ts-input is first but has no accept for iface.
//
// A jump to ts-input that is not first, rules it does not recognise, or a
// listing without ufw's chains (ufw and this iptables binary may use different
// netfilter backends) are all "not verified": what the earlier rules do to
// the packet is not something this function works out.
func tsAcceptsFirst(input, ts cmdResult, iface string) (bypass, verified bool, why string) {
	rules, ok := chainRules(input, "INPUT")
	if !ok {
		return false, false, "`iptables -S INPUT` could not be read or understood: " + firstLine(errText(input))
	}
	tsAt, ufwAt := -1, -1
	for i, r := range rules {
		target, ok := jumpTarget(r)
		if !ok {
			return false, false, "INPUT has a rule this tool does not read (it carries a quoted string or no single target): `" + r + "`"
		}
		switch {
		case target == "ts-input" && r != "-j ts-input":
			// A jump with a condition on it. Which packets take it is not
			// something this function works out.
			return false, false, "INPUT jumps to Tailscale's ts-input chain only under a condition, which this tool does not evaluate: `" + r + "`"
		case target == "ts-input" && tsAt < 0:
			tsAt = i
		case strings.HasPrefix(target, "ufw-") && ufwAt < 0:
			ufwAt = i
		}
	}
	switch {
	case ufwAt < 0:
		return false, false, "the INPUT chain that `iptables -S` shows has none of ufw's chains in it, so it is not the ruleset ufw is using"
	case tsAt < 0:
		return false, true, "the INPUT chain holds ufw's chains and no jump to Tailscale's ts-input chain"
	case tsAt != 0:
		return false, false, "the jump to Tailscale's ts-input chain is not the first rule of INPUT, and this tool does not work out what the rules before it do"
	}

	tsRules, ok := chainRules(ts, "ts-input")
	if !ok {
		return false, false, "`iptables -S ts-input` could not be read or understood: " + firstLine(errText(ts))
	}
	accept := "-i " + iface + " -j ACCEPT"
	for _, r := range tsRules {
		if r == accept {
			return true, true, "the first rule of INPUT jumps to ts-input, ahead of ufw's chains, and ts-input has `" + accept + "`"
		}
		// Rules Tailscale puts in front of the accept only concern packets that
		// did not arrive on the Tailscale interface: they match "-i lo" or
		// "! -i <iface>". Anything else is unexpected. The match is on whole
		// words of the rule, and a rule with a quoted string is not read at
		// all, so the text of a comment cannot pass for an interface match.
		_, plain := jumpTarget(r)
		f := strings.Fields(r)
		if !plain || !(hasWords(f, "!", "-i", iface) || hasWords(f, "-i", "lo")) {
			return false, false, "ts-input has a rule this tool does not recognise before its accept: `" + r + "`"
		}
	}
	return false, true, "Tailscale's ts-input chain is first in INPUT but has no rule accepting traffic on " + iface
}

// jumpTarget returns the target of one iptables rule spec (what follows -j or
// -g). ok is false when the spec holds a quoted string, whose contents could
// be mistaken for options, or does not have exactly one target.
func jumpTarget(spec string) (target string, ok bool) {
	if strings.ContainsAny(spec, "\"'") {
		return "", false
	}
	f := strings.Fields(spec)
	n := 0
	for i, w := range f {
		if (w == "-j" || w == "-g") && i+1 < len(f) {
			target = f[i+1]
			n++
		}
	}
	return target, n == 1
}

// hasWords reports whether words appear in f next to each other, in order,
// with the first of them not preceded by "!" (so "-i lo" is not found inside
// "! -i lo").
func hasWords(f []string, words ...string) bool {
	for i := 0; i+len(words) <= len(f); i++ {
		match := true
		for j, w := range words {
			match = match && f[i+j] == w
		}
		if match && (i == 0 || f[i-1] != "!" || words[0] == "!") {
			return true
		}
	}
	return false
}

func errText(r cmdResult) string {
	if r.Err == nil {
		return r.Out
	}
	return r.Out + " " + r.Err.Error()
}

// evalUfw answers layer 3. dockerPublishes says whether Docker owns this port
// (layer 2 was open or blocked). netfilterMode is Tailscale's preference, used
// only for a hint when the ruleset itself cannot be read.
func evalUfw(in ufwInput, q query, target netip.Addr, dockerPublishes bool, netfilterMode int, netfilterKnown bool) Layer {
	l := Layer{Name: LayerUfw, Details: []string{}}

	// For IPv6 Docker often does something else: without an IPv6 address in the
	// container, a proxy of Docker's on the host takes the connection, and that
	// is traffic ufw does see. So IPv6 is judged by ufw's own rules below.
	if dockerPublishes && !q.wantV6() {
		l.State = StateNotApplicable
		l.Summary = "Not in the path: this port is published by Docker, and Docker-published ports bypass ufw."
		l.Details = append(l.Details,
			"Docker's NAT rules send this traffic through the FORWARD chain. ufw's allow and deny rules for ports sit on INPUT and never see it.",
			"This rests on Docker's default behaviour and was not read from the ruleset. It does not hold if Docker runs with its iptables management turned off.",
			"Not inspected: Docker's DOCKER-USER chain, which is where a rule restricting a published port would live.")
		return l
	}
	if in.Status.NotFound {
		l.State = StateNotApplicable
		l.Summary = "ufw is not installed on this host."
		l.Details = append(l.Details, "Other firewalls (firewalld, hand-written nftables or iptables rules) are not inspected.")
		return l
	}

	sudo := "Run the inspection as root on the host: " + q.SudoCmd
	if in.Status.Err != nil {
		l = unknownLayer(LayerUfw,
			"ufw's rules could not be read.",
			"`ufw status` failed: "+firstLine(errText(in.Status)),
			sudo)
		if netfilterKnown && netfilterMode == netfilterOn {
			l.Details = append(l.Details, "Hint, not a result: Tailscale's netfilter mode is on. In that mode tailscaled normally installs a rule that accepts everything arriving on "+q.Iface+" before ufw's chains run, which would make ufw irrelevant to Tailscale traffic. Confirming it means reading the live ruleset, which needs root.")
		}
		return l
	}
	st, err := parseUfwStatus(in.Status.Out)
	if err != nil {
		return unknownLayer(LayerUfw, "ufw's status could not be understood.", err.Error(), "Look yourself: sudo ufw status verbose")
	}
	if !st.Active {
		l.State = StateNotApplicable
		l.Summary = "ufw is inactive, so it filters nothing."
		return l
	}

	d := ufwDecide(st, q, target)
	what := fmt.Sprintf("%s in on %s", q.label(), q.Iface)
	if d.Outcome == "allow" {
		l.State = StateOpen
		l.Summary = fmt.Sprintf("ufw allows %s (%s).", what, d.Why)
		if d.Limited {
			l.Summary += " It is a LIMIT rule: ufw refuses a source that opens six or more connections within 30 seconds."
		}
		l.Details = append(l.Details, "Not inspected: rules in ufw's before.rules file, which run ahead of these and do not appear in `ufw status`.")
		return l
	}

	// ufw's own rules do not allow it. Whether that matters depends on whether
	// Tailscale's chain accepts the traffic before ufw sees it.
	ruleset := "Look yourself: sudo iptables -S INPUT; sudo iptables -S ts-input. If `-A INPUT -j ts-input` is the first rule, ufw's chains follow it, and ts-input has `-i " + q.Iface + " -j ACCEPT`, ufw is not in the path."
	said := fmt.Sprintf("ufw's own rules would deny %s (%s)", what, d.Why)
	if d.Outcome == "undecidable" {
		said = fmt.Sprintf("What ufw's own rules say about %s could not be decided (%s)", what, d.Why)
	}

	var bypass, verified bool
	why := "the IPv6 ruleset (ip6tables) is not inspected by this tool"
	if dockerPublishes {
		why += ", nor whether Docker forwards this port's IPv6 traffic past ufw or answers it with a proxy on the host, which ufw does see"
	}
	if !q.wantV6() {
		bypass, verified, why = tsAcceptsFirst(in.IptInput, in.IptTS, q.Iface)
	}
	if verified && !bypass && in.TSStopped && (!netfilterKnown || netfilterMode == netfilterOn) {
		// Tailscale takes its chains out of the ruleset when it stops. That they
		// are missing now does not mean ufw will see the traffic once it runs.
		verified, why = false, "Tailscale does not report that it is running, and it removes its chains when it stops"
		ruleset = "Get Tailscale running first (see the Tailscale filter layer), then run this again."
	}
	switch {
	case bypass:
		l.State = StateNotApplicable
		l.Summary = "Not in the path: Tailscale's own ts-input chain accepts everything arriving on " + q.Iface + " before ufw sees it."
		l.Details = append(l.Details, said+", but those rules are never consulted for this traffic.", "Read from the live ruleset: "+why+".")

	case d.Outcome == "undecidable":
		resolve := "Look yourself: sudo ufw status verbose"
		if !q.From.IsValid() {
			resolve += ". If the rule depends on the source, name the peer with --from <the client's Tailscale IP>"
		}
		l = unknownLayer(LayerUfw, said+".", d.Why, resolve)
		if verified {
			l.Details = append(l.Details, "Tailscale's chain does not take this traffic first: "+why+".")
		} else {
			l.Details = append(l.Details, "Whether Tailscale's chain takes this traffic first could not be checked either: "+why+".")
		}

	case !verified:
		l = unknownLayer(LayerUfw,
			said+", but it could not be confirmed whether ufw sees this traffic at all.",
			"Tailscale may accept traffic on "+q.Iface+" before ufw does, and that could not be checked: "+why,
			ruleset)

	default:
		l.State = StateBlocked
		l.Summary = said + ", and ufw does see this traffic."
		l.Details = append(l.Details, "Read from the live ruleset: "+why+".")
		from, scope := "", "this lets in every device your ACL lets in; name one with --from to get a rule for it alone"
		if q.From.IsValid() {
			from = "from " + q.From.String() + " "
			scope = "for every device your ACL lets in, leave out \"" + strings.TrimSpace(from) + "\""
		}
		to := "any"
		if target.IsValid() {
			to = target.String()
		}
		rule := fmt.Sprintf("allow in on %s %sto %s port %d proto %s", q.Iface, from, to, q.Port, q.Proto)
		if d.ByRule {
			l.Fix = "An earlier deny rule wins over a later allow, so put the allow first: sudo ufw insert 1 " + rule + " (" + scope + ")."
		} else {
			l.Fix = "sudo ufw " + rule + " (" + scope + ")"
		}
	}
	return l
}
