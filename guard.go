// Package guard is the engine of Doxa Shield for Go apps. Most apps want the package shield next to it, which sets this
// one up with safe defaults in one call.
//
// It reads the same doxa-shield.json as Doxa's other guards. In enforce mode it answers 429 or 403; in shadow mode it
// only records what it would have blocked. Standard library only.
//
//	g, err := guard.New(guard.StarterConfig(), guard.FileSink(".doxa/shield-events.jsonl"))
//	if err != nil {
//		log.Fatal(err) // the rules are not valid
//	}
//	log.Fatal(http.ListenAndServe(":8080", g.Middleware(mux, false)))
package guard

import (
	"container/list"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Rule is one Shield rule. Kind is "rate_limit", "block_ip", "bot" or "behavior".
type Rule struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Path      string   `json:"path,omitempty"`
	Paths     []string `json:"paths,omitempty"` // several prefixes in one rule, instead of Path
	Method    string   `json:"method,omitempty"`
	Limit     int      `json:"limit,omitempty"`
	WindowSec int      `json:"windowSec,omitempty"`
	IPs       []string `json:"ips,omitempty"`
	Until     string   `json:"until,omitempty"` // when a block_ip rule ends, such as 2027-01-31T12:00:00Z
	Block     []string `json:"block,omitempty"`
	Reason    string   `json:"reason"`
	// For behavior rules.
	Watch      []string       `json:"watch,omitempty"`
	Thresholds map[string]int `json:"thresholds,omitempty"`
	BanSec     int            `json:"banSec,omitempty"`
	Allow      []string       `json:"allow,omitempty"`
	BanPrivate bool           `json:"banPrivate,omitempty"`
}

// Signatures replace the built-in bot name lists; delivered by signed rule updates. A list left out (nil) keeps the
// built-in one; an empty list names nobody.
type Signatures struct {
	AttackTools   []string `json:"attackTools,omitempty"`
	ScriptClients []string `json:"scriptClients,omitempty"`
	// TrustedCrawlers may read pages (GET or HEAD) past the bot rules, and nothing else.
	TrustedCrawlers []string `json:"trustedCrawlers,omitempty"`
}

// Config is the contents of doxa-shield.json. Mode is "shadow" or "enforce".
type Config struct {
	Mode       string      `json:"mode"`
	Rules      []Rule      `json:"rules"`
	Record     string      `json:"record,omitempty"`
	Sample     *float64    `json:"sample,omitempty"`
	Signatures *Signatures `json:"signatures,omitempty"`
	// Exceptions are the calls the owner lets through although a rule would refuse them.
	Exceptions []Exception `json:"exceptions,omitempty"`
	// Size is the largest request the app takes; nil means 50 MB, and larger ones are refused.
	Size *SizeLimit `json:"size,omitempty"`
	// Business turns on the business check (exchange.go). Only the app's signed rules from Doxa have a use for it.
	Business bool `json:"business,omitempty"`
	// Access is the owner's block and allow rules (access.go), as JSON. One that this guard can't read is skipped, and the
	// rest goes on: see Guard.SkippedRules.
	Access json.RawMessage `json:"access,omitempty"`

	// What attacks look like, set only from a bundle Doxa signed; nil means the basic lists.
	patterns *patterns
}

// Exception is for calls the owner lets through: a partner's server that sends no User-Agent, for example. It skips only
// the checks it names. Everything else still applies to these calls, as do bans, blocked addresses and the size limit.
type Exception struct {
	ID string `json:"id"`
	// Skip lists bot categories, signals of behavior rules, or rate_limit. Only no_user_agent, script_client and
	// fake_browser can be skipped for the whole app; the others need Paths or IPs.
	Skip  []string `json:"skip"`
	Paths []string `json:"paths,omitempty"` // only under these paths; nil means every path
	IPs   []string `json:"ips,omitempty"`   // only from these addresses or ranges; nil means every address
}

// SizeLimit is the largest request the app takes. All of a request up to here is looked through; a larger one is refused, or
// only reported.
type SizeLimit struct {
	MaxMB int    `json:"maxMb"` // 1 to 10240
	Over  string `json:"over"`  // "block" or "report"
}

var defaultSize = SizeLimit{MaxMB: 50, Over: "block"}

// sizeRule is what an event about a request's size says instead of a rule. Any visitor may send a large file, so it never
// leads to a ban.
var sizeRule = Rule{ID: "request-size", Reason: "Requests larger than this app takes"}

// addressCheck is the Action of an event that is only for Doxa.
const addressCheck = "address_check"

// Event is what a rule caught. Action is "would_block" in shadow mode, "blocked" in enforce mode, and "error" with
// RuleID "guard:error" when the guard itself failed and let the request through.
//
// Of the owner's allow rules it is "allowed" when one let the request through, and Detail says what it was then seen to do; and
// "unsure" when one names this address, but the address may be made up, so the rule was left out. "address_check" is the
// answer to an address check from the dashboard: it is for Doxa, and the package shield gives it to nobody else.
type Event struct {
	At     string `json:"at"`
	RuleID string `json:"ruleId"`
	Action string `json:"action"`
	IP     string `json:"ip"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
	// Matched is the piece of the request that gives an attack away, at most 80 characters, with secrets, numbers and email
	// addresses hidden.
	Matched string `json:"matched,omitempty"`
	// Tool is the friendly name of a recognised attack tool, such as "sqlmap" or "OWASP ZAP".
	Tool string `json:"tool,omitempty"`
	// Count is how many requests this stands for, when it is a sum: what a banned or blocked address was refused, or what an
	// allow rule let through. 0 means one.
	Count int `json:"count,omitempty"`
	// Fingerprint is the client's TLS fingerprint (JA3 or JA4), when there is one (FingerprintSource) and this was about that
	// client, not a count of its address.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// RequestRecord is one request, kept when Record is "all". No query string, body, cookies or other headers.
type RequestRecord struct {
	At        string `json:"at"`
	IP        string `json:"ip"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    int    `json:"status,omitempty"`
	Ms        int64  `json:"ms"`
	Bytes     *int64 `json:"bytes,omitempty"` // how long the answer was, when known
	UserAgent string `json:"userAgent,omitempty"`
	RuleID    string `json:"ruleId,omitempty"`
}

// Request is what the guard looks at. Give Path and Query as they were sent, before any decoding.
type Request struct {
	IP, Method, Path, Query, UserAgent, AcceptLanguage string
	// Bytes is for Record: how long the app's answer was, nil when that is not known.
	Bytes *int64
	// Body is what the request carries, as text: looked through for attacks. An event holds only the piece that gives one away. An attack there refuses this
	// request and never bans the address. The middleware fills it in, and the app still gets every byte.
	Body string
	// Fingerprint is the client's TLS fingerprint (JA3 or JA4): an attack then bans that client, not its whole address. Give
	// one only when it is from an edge of your own, never straight from the visitor: see FingerprintSource. Anything that is
	// not a JA3 or JA4 counts as none.
	Fingerprint string

	// The rest is for the owner's block and allow rules (access.go), and nothing is done with it unless one asks. The middleware
	// fills it in. Without Peer no address is certain, and then no allow rule counts.

	// Peer is who really connected, as in r.RemoteAddr: never an address from a header.
	Peer string
	// Proxies is how many proxies in front of the app are trusted.
	Proxies int
	Header  http.Header
	// AppPath is the path the app is about to go by, as in r.URL.Path: an outer handler may have changed it.
	AppPath string
}

// Decision says whether to block, and how.
type Decision struct {
	Block      bool
	Status     int
	RetryAfter int
	Event      *Event
	// Allowed is the id of the owner's allow rule that let it through, if one did. Then only its size can still refuse it, and
	// nothing it does is counted.
	Allowed string
	matched string
	// For the event, when this is about one client and not its whole address.
	fingerprint string
}

var (
	idRe          = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	pathRe        = regexp.MustCompile(`^/[A-Za-z0-9/_\-.~]*$`)
	methodRe      = regexp.MustCompile(`^[A-Z]{3,7}$`)
	botCategories = map[string]bool{"attack_tool": true, "no_user_agent": true, "script_client": true, "fake_browser": true}
)

// AttackTool is the friendly name of the attack tool a user-agent names, or "". A nil list means AttackTools.
func AttackTool(userAgent string, list []string) string {
	if list == nil {
		list = AttackTools
	}
	ua := strings.ToLower(userAgent)
	for _, t := range list {
		if strings.Contains(ua, t) {
			if name := ToolNames[t]; name != "" {
				return name
			}
			return t
		}
	}
	return ""
}

func trustedCrawler(userAgent string, sig *Signatures) bool {
	list := TrustedCrawlers
	if sig != nil && sig.TrustedCrawlers != nil {
		list = sig.TrustedCrawlers
	}
	ua := strings.ToLower(userAgent)
	for _, t := range list {
		if strings.Contains(ua, t) {
			return true
		}
	}
	return false
}

const maxCounters = 50_000

// Refusals of a banned or blocked address are summed for this long, and over at most this many sums, one for
// each address, client and page, before they are sent.
const (
	tallyEvery = 15 * time.Second
	maxTally   = 500
)

// paths are a rule's path prefixes, given as Paths or as Path. None means every path.
func (r Rule) paths() []string {
	if len(r.Paths) > 0 {
		return r.Paths
	}
	if r.Path != "" {
		return []string{r.Path}
	}
	return nil
}

// Validate returns what is wrong with a config; empty when it is valid.
func Validate(cfg Config) []string {
	var problems []string
	if cfg.Mode != "shadow" && cfg.Mode != "enforce" {
		problems = append(problems, `mode must be "shadow" or "enforce".`)
	}
	ids := map[string]bool{}
	for _, r := range cfg.Rules {
		if !idRe.MatchString(r.ID) {
			problems = append(problems, fmt.Sprintf("Rule id %q must be lower-case letters, digits, - or _.", r.ID))
		}
		if ids[r.ID] {
			problems = append(problems, fmt.Sprintf("Rule id %q is used twice.", r.ID))
		}
		ids[r.ID] = true
		switch r.Kind {
		case "rate_limit":
			if len(r.paths()) == 0 {
				problems = append(problems, fmt.Sprintf("Rule %s: needs a path (or paths).", r.ID))
			}
			for _, p := range r.paths() {
				if !pathRe.MatchString(p) {
					problems = append(problems, fmt.Sprintf("Rule %s: path must start with / and use plain characters.", r.ID))
				}
			}
			if r.Limit <= 0 {
				problems = append(problems, fmt.Sprintf("Rule %s: limit must be a whole number above 0.", r.ID))
			}
			if r.WindowSec <= 0 || r.WindowSec > 86400 {
				problems = append(problems, fmt.Sprintf("Rule %s: windowSec must be between 1 and 86400.", r.ID))
			}
			if r.Method != "" && !methodRe.MatchString(r.Method) {
				problems = append(problems, fmt.Sprintf("Rule %s: method must be like POST.", r.ID))
			}
		case "block_ip":
			if len(r.IPs) == 0 {
				problems = append(problems, fmt.Sprintf("Rule %s: ips must list at least one address.", r.ID))
			}
			for _, ip := range r.IPs {
				if _, err := parsePrefix(ip); err != nil {
					problems = append(problems, fmt.Sprintf("Rule %s: %q is not an address or range.", r.ID, ip))
				}
			}
			if _, err := parseEnd(r.Until); r.Until != "" && err != nil {
				problems = append(problems, fmt.Sprintf("Rule %s: until must be an ISO date.", r.ID))
			}
		case "bot":
			for _, p := range r.paths() {
				if !pathRe.MatchString(p) {
					problems = append(problems, fmt.Sprintf("Rule %s: path must start with / and use plain characters.", r.ID))
				}
			}
			ok := len(r.Block) > 0
			for _, c := range r.Block {
				ok = ok && botCategories[c]
			}
			if !ok {
				problems = append(problems, fmt.Sprintf("Rule %s: block must list some of attack_tool, no_user_agent, script_client, fake_browser.", r.ID))
			}
		case "behavior":
			known := map[string]bool{}
			for _, s := range Signals {
				known[s] = true
			}
			ok := len(r.Watch) > 0
			for _, s := range r.Watch {
				ok = ok && known[s]
			}
			if !ok {
				problems = append(problems, fmt.Sprintf("Rule %s: watch must list some of %s.", r.ID, strings.Join(Signals, ", ")))
			}
			if r.WindowSec != 0 && (r.WindowSec < 10 || r.WindowSec > 86400) {
				problems = append(problems, fmt.Sprintf("Rule %s: windowSec must be between 10 and 86400.", r.ID))
			}
			if r.BanSec != 0 && (r.BanSec < 10 || r.BanSec > 604800) {
				problems = append(problems, fmt.Sprintf("Rule %s: banSec must be between 10 and 604800.", r.ID))
			}
			for k, v := range r.Thresholds {
				if !known[k] || v <= 0 {
					problems = append(problems, fmt.Sprintf("Rule %s: thresholds.%s must be a signal with a whole number above 0.", r.ID, k))
				}
			}
			for _, a := range r.Allow {
				if _, err := parsePrefix(a); err != nil {
					problems = append(problems, fmt.Sprintf("Rule %s: allow entry %q is not an address or range.", r.ID, a))
				}
			}
		default:
			problems = append(problems, fmt.Sprintf("Rule %s: unknown kind.", r.ID))
		}
	}
	if cfg.Record != "" && cfg.Record != "flagged" && cfg.Record != "all" {
		problems = append(problems, `record must be "flagged" or "all".`)
	}
	if cfg.Sample != nil && (*cfg.Sample < 0 || *cfg.Sample > 1) {
		problems = append(problems, "sample must be between 0 and 1.")
	}
	if s := cfg.Signatures; s != nil {
		for name, list := range map[string][]string{"attackTools": s.AttackTools, "scriptClients": s.ScriptClients, "trustedCrawlers": s.TrustedCrawlers} {
			bad := len(list) > 500
			for _, v := range list {
				bad = bad || v == "" || len(v) > 64 || v != strings.ToLower(v)
			}
			if bad {
				problems = append(problems, fmt.Sprintf("signatures.%s must be up to 500 lower-case names of at most 64 characters.", name))
			}
		}
	}
	if len(cfg.Exceptions) > 100 {
		problems = append(problems, "exceptions must be a list of at most 100.")
	}
	for _, e := range cfg.Exceptions {
		if !idRe.MatchString(e.ID) {
			problems = append(problems, "An exception needs an id of lower-case letters, digits, - or _.")
		}
		if len(e.Skip) == 0 || slices.ContainsFunc(e.Skip, func(c string) bool { return c != "rate_limit" && !botCategories[c] && !slices.Contains(Signals, c) }) {
			problems = append(problems, fmt.Sprintf("Exception %s: skip must list bot categories, signals or rate_limit.", e.ID))
		} else if e.Paths == nil && e.IPs == nil && slices.ContainsFunc(e.Skip, func(c string) bool { return c == "attack_tool" || !botCategories[c] }) {
			problems = append(problems, fmt.Sprintf("Exception %s: only no_user_agent, script_client, fake_browser can be skipped for the whole app; give paths or ips.", e.ID))
		}
		// Given but empty is a mistake, never "every path" or "every address".
		if e.Paths != nil && (len(e.Paths) == 0 || len(e.Paths) > 200) || slices.ContainsFunc(e.Paths, func(p string) bool { return !pathRe.MatchString(p) }) {
			problems = append(problems, fmt.Sprintf("Exception %s: paths must start with / and use plain characters.", e.ID))
		}
		if e.IPs != nil && (len(e.IPs) == 0 || len(e.IPs) > 200) || slices.ContainsFunc(e.IPs, func(ip string) bool { _, err := parsePrefix(ip); return err != nil }) {
			problems = append(problems, fmt.Sprintf("Exception %s: ips must be addresses or ranges.", e.ID))
		}
	}
	if s := cfg.Size; s != nil && (s.MaxMB < 1 || s.MaxMB > 10_240 || s.Over != "block" && s.Over != "report") {
		problems = append(problems, `size must have maxMb, a whole number from 1 to 10240, and over, "block" or "report".`)
	}
	return problems
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// parseIP reads an address however it is written: ::ffff:192.0.2.1 is 192.0.2.1, and an IPv6 zone is left out.
func parseIP(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	return ip.Unmap().WithZone(""), err == nil
}

// parseEnd reads when a rule ends: a date and time, or a date (the start of that day, UTC).
func parseEnd(s string) (time.Time, error) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

// BotCategory says which of the wanted categories a request falls in, or "".
func BotCategory(userAgent, acceptLanguage string, wanted []string, sig *Signatures) string {
	ua := strings.ToLower(strings.TrimSpace(userAgent))
	want := map[string]bool{}
	for _, w := range wanted {
		want[w] = true
	}
	attack, script := AttackTools, ScriptClients
	if sig != nil && sig.AttackTools != nil {
		attack = sig.AttackTools
	}
	if sig != nil && sig.ScriptClients != nil {
		script = sig.ScriptClients
	}
	contains := func(list []string) bool {
		for _, t := range list {
			if strings.Contains(ua, t) {
				return true
			}
		}
		return false
	}
	switch {
	// First, so an attack tool that also claims to be a crawler is still an attack tool.
	case want["attack_tool"] && contains(attack):
		return "attack_tool"
	case want["no_user_agent"] && ua == "":
		return "no_user_agent"
	case want["script_client"] && contains(script):
		return "script_client"
	// Real browsers always send Accept-Language; many scripts that pretend to be one do not.
	case want["fake_browser"] && strings.HasPrefix(ua, "mozilla/") && strings.TrimSpace(acceptLanguage) == "":
		return "fake_browser"
	}
	return ""
}

// RateKey is the address to count by. IPv6 is counted per /64, since one home or phone usually holds a whole /64.
func RateKey(ip netip.Addr, ok bool, raw string) string {
	if !ok {
		return strings.ToLower(raw)
	}
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}

// LoadConfig reads a doxa-shield.json file.
func LoadConfig(path string) (Config, error) {
	var cfg Config
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	return cfg, json.Unmarshal(b, &cfg)
}

type counter struct {
	key   string
	start time.Time
	count int
}

// Guard checks requests against the rules.
type Guard struct {
	cfg     Config
	size    SizeLimit
	access  *accessRules           // nil without any
	blocked map[string]blockedList // the addresses of each block_ip rule
	// The addresses of each of the config's exceptions, in the same order.
	exceptFrom [][]netip.Prefix
	paths      map[string][]string  // each rule's path prefixes, as MatchPath reads them
	until      map[string]time.Time // when a block_ip rule ends
	onEvent    func(Event)
	onRecord   func(RequestRecord)
	now        func() time.Time
	rand       func() float64
	stats      stats
	mu         sync.Mutex
	counters   map[string]*list.Element // of *counter
	recent     *list.List               // the counters, least recently used first
	trackers   map[string]*behaviorTracker

	tallyMu    sync.Mutex
	tally      sums // what was refused
	passed     sums // what the owner's allow rules let through, apart, so that neither crowds out the other
	tallyTimer *time.Timer
}

// sums are events that stand for many requests, in the order they began.
type sums struct {
	byKey map[string]*Event
	order []*Event
}

// blockedList is the addresses of a block_ip rule, read once.
type blockedList struct {
	set  *addressSet
	rest []netip.Prefix // what not every guard could read, such as an address with a zone, is compared as ever
}

// New builds a guard, refusing a config that could be misread.
func New(cfg Config, onEvent func(Event)) (*Guard, error) {
	if problems := Validate(cfg); len(problems) > 0 {
		return nil, fmt.Errorf("doxa guard config is not valid: %s", strings.Join(problems, " "))
	}
	g := &Guard{cfg: cfg, size: defaultSize, blocked: map[string]blockedList{}, paths: map[string][]string{}, until: map[string]time.Time{}, onEvent: onEvent, now: time.Now, rand: rand.Float64, counters: map[string]*list.Element{}, recent: list.New(), trackers: map[string]*behaviorTracker{}, stats: stats{byRule: map[string]*atomic.Int64{sizeRule.ID: new(atomic.Int64)}}}
	if cfg.Size != nil {
		g.size = *cfg.Size
	}
	lists := basicPatterns()
	if cfg.patterns != nil {
		lists = *cfg.patterns
	}
	for _, r := range cfg.Rules {
		g.stats.byRule[r.ID] = new(atomic.Int64)
		if r.Kind == "behavior" {
			g.trackers[r.ID] = newTracker(r, lists, func() time.Time { return g.now() })
		}
		for _, p := range r.paths() {
			g.paths[r.ID] = append(g.paths[r.ID], MatchPath(p))
		}
		if r.Until != "" {
			g.until[r.ID], _ = parseEnd(r.Until)
		}
		if r.Kind == "block_ip" {
			listed := blockedList{set: newAddressSet(r.IPs)}
			for _, ip := range r.IPs {
				if _, ok := readRange(ip); !ok {
					p, _ := parsePrefix(ip)
					listed.rest = append(listed.rest, p)
				}
			}
			g.blocked[r.ID] = listed
		}
	}
	if len(cfg.Access) > 0 {
		g.access = newAccessRules(cfg.Access)
		for _, r := range g.access.blocks {
			if g.stats.byRule[r.id] == nil {
				g.stats.byRule[r.id] = new(atomic.Int64)
			}
		}
	}
	for _, e := range cfg.Exceptions {
		var from []netip.Prefix
		for _, ip := range e.IPs {
			p, _ := parsePrefix(ip)
			from = append(from, p)
		}
		g.exceptFrom = append(g.exceptFrom, from)
	}
	return g, nil
}

// SetRecordSink receives every request when the config's record is "all".
func (g *Guard) SetRecordSink(f func(RequestRecord)) { g.onRecord = f }

// Mode is "shadow" or "enforce".
func (g *Guard) Mode() string { return g.cfg.Mode }

// Business says whether the rules have the business check on.
func (g *Guard) Business() bool { return g.cfg.Business }

// onPath reports whether a rule covers this path, by whole segments: /api covers /api/x but not /apikeys.
func (g *Guard) onPath(r Rule, path string) bool {
	path = MatchPath(path)
	for _, p := range g.paths[r.ID] {
		if underPath(path, p) {
			return true
		}
	}
	return false
}

// coversSignIn: a rule for both /login and /signin, as the starter's, is meant for sign-in wherever the app has it.
func coversSignIn(r Rule) bool {
	return slices.Contains(r.Paths, "/login") && slices.Contains(r.Paths, "/signin")
}

// isSignInPath reports whether this is a page to sign in, sign up or enter a code, wherever it is and whatever is before
// its name: /api/admin-login, /en/login, /portal/sign-in.php. A list of whole paths always misses some.
func isSignInPath(path string) bool {
	parts := strings.Split(strings.Trim(MatchPath(path), "/"), "/")
	return parts[0] == "sessions" || slices.ContainsFunc(parts, func(s string) bool { return signInName.MatchString(fold(s)) })
}

func underPath(path, prefix string) bool {
	if path == prefix {
		return true
	}
	return strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")+"/")
}

// skipped lists the checks the owner's exceptions skip for this call.
func (g *Guard) skipped(ip netip.Addr, ipOK bool, path string) (skip []string) {
	for i, e := range g.cfg.Exceptions {
		from := e.IPs == nil || ipOK && slices.ContainsFunc(g.exceptFrom[i], func(p netip.Prefix) bool { return p.Contains(ip) })
		if from && (e.Paths == nil || PathAllowed(path, e.Paths)) {
			skip = append(skip, e.Skip...)
		}
	}
	return skip
}

func without(checks, skip []string) []string {
	if len(skip) == 0 {
		return checks
	}
	return slices.DeleteFunc(slices.Clone(checks), func(c string) bool { return slices.Contains(skip, c) })
}

func (g *Guard) decide(r Rule, skip []string, ip netip.Addr, ipOK bool, req Request) (*Decision, string, bool) {
	switch r.Kind {
	case "behavior":
		v := g.trackers[r.ID].onRequest(req.IP, req.Fingerprint, req.Method, req.Path, req.Query, req.Body, skip)
		if !v.block {
			return nil, "", false
		}
		detail := v.detail
		if v.banStarted != "" {
			detail += "; " + v.banStarted
		}
		d := &Decision{Block: true, Status: http.StatusForbidden, matched: v.matched}
		if !v.wide {
			d.fingerprint = req.Fingerprint
		}
		return d, detail, v.quiet
	case "block_ip":
		if end, ok := g.until[r.ID]; ok && !end.After(g.now()) {
			return nil, "", false
		}
		listed := g.blocked[r.ID]
		if !listed.set.has(readAddress(req.IP)) && !(ipOK && slices.ContainsFunc(listed.rest, func(p netip.Prefix) bool { return p.Contains(ip) })) {
			return nil, "", false
		}
		return &Decision{Block: true, Status: http.StatusForbidden}, "", true
	case "bot":
		if len(g.paths[r.ID]) > 0 && !g.onPath(r, req.Path) {
			return nil, "", false
		}
		if c := BotCategory(req.UserAgent, req.AcceptLanguage, without(r.Block, skip), g.cfg.Signatures); c != "" {
			if c != "attack_tool" && (req.Method == "GET" || req.Method == "HEAD") && trustedCrawler(req.UserAgent, g.cfg.Signatures) {
				return nil, "", false
			}
			return &Decision{Block: true, Status: http.StatusForbidden, fingerprint: req.Fingerprint}, c, false
		}
		return nil, "", false
	}
	if slices.Contains(skip, "rate_limit") {
		return nil, "", false
	}
	if (r.Method != "" && r.Method != req.Method) || !(g.onPath(r, req.Path) || coversSignIn(r) && isSignInPath(req.Path)) {
		return nil, "", false
	}
	key := r.ID + "|" + RateKey(ip, ipOK, req.IP)
	t := g.now()
	window := time.Duration(r.WindowSec) * time.Second
	g.mu.Lock()
	defer g.mu.Unlock()
	el := g.counters[key]
	if el == nil {
		if len(g.counters) >= maxCounters {
			delete(g.counters, g.recent.Remove(g.recent.Front()).(*counter).key)
		}
		el = g.recent.PushBack(&counter{key: key, start: t})
		g.counters[key] = el
	}
	// So that a flood of new addresses pushes out the ones that went quiet, not one that is being counted.
	g.recent.MoveToBack(el)
	c := el.Value.(*counter)
	if t.Sub(c.start) >= window {
		c.start, c.count = t, 0
	}
	c.count++
	if c.count <= r.Limit {
		return nil, "", false
	}
	retry := int((c.start.Add(window).Sub(t) + time.Second - 1) / time.Second)
	if retry < 1 {
		retry = 1
	}
	return &Decision{Block: true, Status: http.StatusTooManyRequests, RetryAfter: retry}, "", false
}

// Check decides on one request by address, method and path. In shadow mode it never blocks.
func (g *Guard) Check(ipText, method, path string) Decision {
	return g.CheckRequest(Request{IP: ipText, Method: method, Path: path})
}

// failOpen ends a call that panicked by letting the request through, and says so in an event: a fault in the guard must
// never break or block the app.
func (g *Guard) failOpen(req Request, d *Decision) {
	p := recover()
	if p == nil {
		return
	}
	if d != nil {
		*d = Decision{}
	}
	g.fault(req, p, false)
}

// fault makes a defect in the guard seen: in an event of its own, or in a sum of them.
func (g *Guard) fault(req Request, p any, sum bool) {
	g.stats.errors.Add(1)
	// Not g.now, which may be what failed.
	e := Event{At: time.Now().UTC().Format(time.RFC3339Nano), RuleID: "guard:error", Action: "error", IP: req.IP, Method: cut(strings.ToUpper(req.Method), 10), Path: cut(req.Path, 200), Reason: cut(fmt.Sprintf("guard check failed open: %v", p), 200)}
	if sum {
		g.addToTally(e, &g.tally)
	} else {
		g.emit(e)
	}
}

// CheckRequest decides on one request, including its browser details for bot rules.
func (g *Guard) CheckRequest(req Request) (decision Decision) {
	defer g.failOpen(req, &decision)
	g.stats.checked.Add(1)
	req.Method, req.Fingerprint = strings.ToUpper(req.Method), cleanFingerprint(req.Fingerprint)
	if g.access != nil && !g.access.idle {
		if d := g.byOwner(&req); d != nil {
			return *d
		}
	}
	ip, ipOK := parseIP(req.IP)
	skip := g.skipped(ip, ipOK, req.Path)
	for _, r := range g.cfg.Rules {
		d, detail, quiet := g.decide(r, skip, ip, ipOK, req)
		if d == nil {
			continue
		}
		return g.caught(r, *d, detail, quiet, false, req)
	}
	return Decision{}
}

// caught counts and reports what a rule caught, and says what to do. watch: only report it, whatever the mode.
func (g *Guard) caught(r Rule, d Decision, detail string, quiet, watch bool, req Request) Decision {
	enforce := g.cfg.Mode == "enforce" && !watch
	g.stats.byRule[r.ID].Add(1)
	action := "blocked"
	if !enforce {
		action = "would_block"
		g.stats.watched.Add(1)
	}
	e := Event{At: g.now().UTC().Format(time.RFC3339Nano), RuleID: r.ID, Action: action, IP: req.IP, Method: req.Method, Path: cut(req.Path, 200), Reason: r.Reason, Detail: detail, Matched: d.matched, Fingerprint: d.fingerprint, Tool: g.toolIn(detail, req.UserAgent)}
	if quiet {
		g.addToTally(e, &g.tally)
	} else {
		g.emit(e)
	}
	if !enforce {
		return Decision{Event: &e}
	}
	d.Event = &e
	return d
}

// toolIn is the name of the attack tool, when that is what was caught.
func (g *Guard) toolIn(detail, userAgent string) string {
	if detail != "attack_tool" {
		return ""
	}
	var list []string
	if g.cfg.Signatures != nil {
		list = g.cfg.Signatures.AttackTools
	}
	return AttackTool(userAgent, list)
}

func (g *Guard) emit(e Event) {
	if g.onEvent == nil {
		return
	}
	defer func() { _ = recover() }() // a broken sink must never break the app
	g.onEvent(e)
}

// addToTally sums what a banned address, or one client there, is refused. One event each would flood the reporter in the
// middle of an attack, and none at all would hide most of what Shield did. What the owner's own rules did is summed as well.
func (g *Guard) addToTally(e Event, to *sums) {
	g.tallyMu.Lock()
	defer g.tallyMu.Unlock()
	who := e.Action + "|" + e.RuleID + "|" + e.IP + "|" + e.Fingerprint + "|"
	// Of what an address on a list does, only the first page is kept: such a rule has no end, and one visitor who asks for
	// endless pages must not use up the space there is for reports.
	listed := to == &g.passed || e.Detail == "" || e.Detail == unsureAddress
	if listed {
		who += e.Detail + "|"
	}
	key := who
	if !listed {
		key += e.Path
	}
	have := to.byKey[key]
	if have == nil && !listed && len(to.order) >= maxTally {
		// Past the limit the page is left out, so a scan of endless pages still counts in full.
		e.Path = ""
		key = who
		have = to.byKey[key]
	}
	if have != nil {
		have.Count++
	} else if len(to.order) < maxTally*2 {
		if to.byKey == nil {
			to.byKey = map[string]*Event{}
		}
		e.Count = 1
		to.byKey[key] = &e
		to.order = append(to.order, &e)
	}
	if g.tallyTimer == nil {
		g.tallyTimer = time.AfterFunc(tallyEvery, g.Flush)
	}
}

// Flush sends the sums that are still waiting. Call it when the app stops.
func (g *Guard) Flush() {
	g.tallyMu.Lock()
	if g.tallyTimer != nil {
		g.tallyTimer.Stop()
		g.tallyTimer = nil
	}
	out := append(g.tally.order, g.passed.order...)
	g.tally, g.passed = sums{}, sums{}
	g.tallyMu.Unlock()
	for _, e := range out {
		g.emit(*e)
	}
}

type stats struct {
	checked, errors atomic.Int64
	allowed         atomic.Int64             // let through by the owner's allow rules
	watched         atomic.Int64             // caught, but only reported
	byRule          map[string]*atomic.Int64 // one for each rule, made at the start
}

// Metrics counts what a guard did since its rules came into force.
type Metrics struct {
	Checked    int64            `json:"checked"`
	Matched    int64            `json:"matched"` // caught by a rule: Blocked and WouldBlock together
	Blocked    int64            `json:"blocked"`
	WouldBlock int64            `json:"wouldBlock"`
	Errors     int64            `json:"errors"`  // faults in the guard, after which the request went through
	Allowed    int64            `json:"allowed"` // let through by the owner's allow rules
	ByRule     map[string]int64 `json:"byRule"`
	BansActive int              `json:"bansActive"`
	RateKeys   int              `json:"rateKeys"` // how many counts the rate limits keep
}

// Metrics gives the counts so far.
func (g *Guard) Metrics() Metrics {
	m := Metrics{Checked: g.stats.checked.Load(), Errors: g.stats.errors.Load(), Allowed: g.stats.allowed.Load(), ByRule: map[string]int64{}, BansActive: len(g.Banned())}
	for id, count := range g.stats.byRule {
		if n := count.Load(); n > 0 {
			m.ByRule[id] = n
			m.Matched += n
		}
	}
	m.WouldBlock = min(g.stats.watched.Load(), m.Matched)
	m.Blocked = m.Matched - m.WouldBlock
	g.mu.Lock()
	defer g.mu.Unlock()
	m.RateKeys = len(g.counters)
	return m
}

// Ban is an address, or one client there, that a behaviour rule refuses for now.
type Ban struct {
	RuleID  string    `json:"ruleId"`
	Address string    `json:"address"` // an IPv6 address stands for its /64
	Until   time.Time `json:"until"`
	Strikes int       `json:"strikes"` // how many times it was banned
	// Fingerprint is the one client the ban is for; empty when it is for the whole address.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// Banned lists the addresses, and single clients there, banned by behaviour rules right now.
func (g *Guard) Banned() []Ban {
	out := []Ban{}
	for _, r := range g.cfg.Rules {
		if t := g.trackers[r.ID]; t != nil {
			out = append(out, t.banned()...)
		}
	}
	return out
}

// Unban lifts every behaviour ban at an address early: its own, and those of single clients there.
func (g *Guard) Unban(ip string) bool {
	any := false
	for _, t := range g.trackers {
		any = t.unban(ip) || any
	}
	return any
}

// Adopt goes on with the bans and behaviour counts of another guard, for the rules both have by id, so that changing
// the rules does not free a banned attacker. Call it before this guard gets its first request. Rate limits start afresh.
func (g *Guard) Adopt(old *Guard) {
	for id, t := range g.trackers {
		if from := old.trackers[id]; from != nil {
			t.behaviorStore = from.behaviorStore
		}
	}
}

// Record keeps one finished request when the config's record is "all" (sampled; flagged ones always).
// It also feeds behaviour rules the app's own error codes, except of what the owner trusts.
func (g *Guard) Record(req Request, status int, took time.Duration, d Decision) {
	defer g.failOpen(req, nil)
	if !d.Block && d.Event == nil && d.Allowed == "" {
		ip, ok := parseIP(req.IP)
		skip := g.skipped(ip, ok, req.Path)
		for id, t := range g.trackers {
			if started := t.onResponse(req.IP, req.Path, status, skip); started != "" {
				action := "would_block"
				if g.cfg.Mode == "enforce" {
					action = "blocked"
				}
				reason := ""
				for _, r := range g.cfg.Rules {
					if r.ID == id {
						reason = r.Reason
					}
				}
				g.emit(Event{At: g.now().UTC().Format(time.RFC3339Nano), RuleID: id, Action: action, IP: req.IP, Method: strings.ToUpper(req.Method), Path: cut(req.Path, 200), Reason: reason, Detail: started})
			}
		}
	}
	if g.cfg.Record != "all" || g.onRecord == nil {
		return
	}
	if d.Event == nil && g.cfg.Sample != nil && g.rand() >= *g.cfg.Sample {
		return
	}
	rec := RequestRecord{At: g.now().UTC().Format(time.RFC3339Nano), IP: req.IP, Method: strings.ToUpper(req.Method), Path: cut(req.Path, 200), Status: status, Ms: took.Milliseconds(), Bytes: req.Bytes, UserAgent: cut(req.UserAgent, 200)}
	if d.Event != nil {
		rec.RuleID = d.Event.RuleID
	}
	func() {
		defer func() { _ = recover() }()
		g.onRecord(rec)
	}()
}

// BlockedBanner is Doxa's mark on every block, and a plain deterrent to the attacker.
// It is also the value Shield sends in the X-Secured-By response header on a block.
const BlockedBanner = "Secured by Doxa AI"

// BlockPage is the formal page Shield returns on every block. Self-contained on purpose (inline CSS, no
// external assets) because a blocked client cannot be expected to fetch anything else. Only fixed strings
// go in: nothing from the request is echoed back. Byte-identical to the TypeScript guard's blockPage
// (src/guard/index.ts) and every other Doxa guard. status is the HTTP status (429 for rate limits, 413
// for a request that is too large, 403 otherwise); 0 is treated as 403. Exported so turnkey adapters write the same page.
func BlockPage(status int) string {
	code := status
	heading := "Access denied"
	detail := "Your request could not be completed."
	if status == 429 {
		code = 429
		heading = "Too many requests"
		detail = "Too many requests were received from your connection. Please wait a moment and try again."
	} else if status == 413 {
		heading = "File too large"
		detail = "What you sent is larger than this site accepts. Please try a smaller file."
	} else if code == 0 {
		code = 403
	}
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Request blocked · Secured by Doxa AI</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#0f1419;color:#e6e9ee;font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:460px;width:100%;background:#171d25;border:1px solid #2a3340;border-radius:12px;padding:36px 32px;text-align:center}
.code{font-size:13px;letter-spacing:.12em;text-transform:uppercase;color:#8b97a7;margin:0 0 8px}
h1{font-size:24px;margin:0 0 12px;font-weight:600}
p{margin:0 0 12px;color:#b4bdc9}
.brand{margin-top:28px;padding-top:20px;border-top:1px solid #2a3340;font-size:14px;font-weight:600;letter-spacing:.02em;color:#e6e9ee}
</style>
</head>
<body>
<main role="main">
<p class="code">Request blocked &middot; ` + strconv.Itoa(code) + `</p>
<h1>` + heading + `</h1>
<p>` + detail + `</p>
<p>An automated security layer blocked this request. If you believe this is a mistake, contact the site owner.</p>
<div class="brand">Secured by Doxa AI</div>
</main>
</body>
</html>
`
}
