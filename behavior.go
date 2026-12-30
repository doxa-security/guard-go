package guard

import (
	"container/heap"
	"container/list"
	"encoding/json"
	"fmt"
	"hash/maphash"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Behaviour bans: the same lists and rules as the JavaScript guard (src/guard/behavior.ts).

// Signals a behavior rule can watch.
var Signals = []string{"not_found", "auth_failures", "server_errors", "secret_files", "attack_patterns", "odd_methods"}

var (
	privateNets = mustPrefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "::1/128", "::/128", "fc00::/7", "fe80::/10")
)

const maxTracked = 50_000

func mustPrefixes(ps ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ps))
	for i, p := range ps {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// decodeOnce undoes percent-encoding and never gives up: "+" becomes a space, each run of valid escapes becomes the UTF-8
// text it spells (U+FFFD for bytes that spell none), and anything else stays as it is. The standard library's decoders
// fail on one bad escape, so "x=%zz&" in front of an attack would hide all of it.
func decodeOnce(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var out strings.Builder
	var run []byte
	flush := func() {
		if len(run) > 0 {
			out.WriteString(strings.ToValidUTF8(string(run), "\uFFFD"))
			run = run[:0]
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			run = append(run, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		}
		flush()
		if s[i] == '+' {
			out.WriteByte(' ')
		} else {
			out.WriteByte(s[i])
		}
	}
	flush()
	return out.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func decodeAll(s string) string {
	for i := 0; i < 2; i++ {
		next := decodeOnce(s)
		if next == s {
			break
		}
		s = next
	}
	return s
}

// fold makes text plain ASCII for the patterns in lists.go: white space, as JavaScript's \s has it, becomes a space and
// any other character outside ASCII becomes DEL. So \b, \s and ignoring case mean the same in every guard; Go's own \s,
// for one, leaves out the vertical tab.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\t' && r <= '\r', r == 0xA0, r == 0x1680, r >= 0x2000 && r <= 0x200A, r == 0x2028, r == 0x2029, r == 0x202F, r == 0x205F, r == 0x3000, r == 0xFEFF:
			return ' '
		case r > 0x7F:
			return 0x7F
		}
		return r
	}, s)
}

// cut keeps at most n characters.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// This much of a query is looked through at a time, with a little of it again next time: longer than any attack string.
// What a request carries has its own limits (body.go).
const (
	stretch = 8_192
	again   = 512
	most    = 8     // of an address longer than any visitor's: this many from the start, and the last one
	maxPath = 8_192 // from each end, when it is looked at in one go
)

// queryParts cuts a long text, so that nothing hides behind padding and none of it costs much. Where it is cut, a letter
// stands for the rest: "&cat" of "&category=" is not the command.
func queryParts(s string) []string {
	if len(s) <= stretch {
		return []string{s}
	}
	var out []string
	for i := 0; ; i += stretch - again {
		before, end, after := "", i+stretch, "z"
		if i > 0 {
			before = "z"
		}
		if end >= len(s) {
			end, after = len(s), ""
		}
		out = append(out, before+s[i:end]+after)
		if after == "" {
			if len(out) > most+1 {
				out = append(out[:most], out[len(out)-1])
			}
			return out
		}
	}
}

// A line break smuggled into an answer's headers. Looked for before decoding, which would turn it into real line breaks.
var crlf = regexp.MustCompile(`(?i)%0d%0a|%0a%0d|%0d%0d`)

// patterns are the attack strings and secret files one guard looks for.
type patterns struct {
	attacks []namedPattern // in the address: the path and query
	bodies  []namedPattern // in what the request carries: forms, JSON, webhooks
	secrets []*regexp.Regexp
}

// basicPatterns are the best-known attacks. A connected app gets the full lists with its signed rules.
func basicPatterns() patterns { return patterns{AttackPatterns, BodyPatterns, SecretPaths} }

const (
	maxPatterns      = 500
	maxPatternLength = 4_000
)

var patternName = regexp.MustCompile(`^[a-z_]{1,40}$`)

// readPatterns compiles the lists Doxa sent, {"attack": [[name, pattern], ...], "body": [[name, pattern], ...], "secret":
// [pattern, ...]}. It never fails: what cannot be used is left out, and a list with nothing left stays the basic one, so
// that a bad pattern costs neither the app's rules nor its protection.
func readPatterns(raw json.RawMessage) patterns {
	var sent struct{ Attack, Body, Secret json.RawMessage }
	_ = json.Unmarshal(raw, &sent)
	entries := func(list json.RawMessage) (out []any) {
		_ = json.Unmarshal(list, &out) // nothing when it is not a list
		return out[:min(len(out), maxPatterns)]
	}
	compile := func(v any) *regexp.Regexp {
		s, _ := v.(string)
		if s == "" || utf8.RuneCountInString(s) > maxPatternLength {
			return nil
		}
		re, _ := regexp.Compile("(?i)" + s)
		return re
	}
	named := func(list json.RawMessage) (out []namedPattern) {
		for _, entry := range entries(list) {
			pair, _ := entry.([]any)
			if len(pair) < 2 {
				continue
			}
			name, _ := pair[0].(string)
			if re := compile(pair[1]); re != nil && patternName.MatchString(name) {
				out = append(out, namedPattern{name, re})
			}
		}
		return out
	}
	got := patterns{attacks: named(sent.Attack), bodies: named(sent.Body)}
	for _, entry := range entries(sent.Secret) {
		if re := compile(entry); re != nil {
			got.secrets = append(got.secrets, re)
		}
	}
	basic := basicPatterns()
	if len(got.attacks) == 0 {
		got.attacks = basic.attacks
	}
	if len(got.bodies) == 0 {
		got.bodies = basic.bodies
	}
	if len(got.secrets) == 0 {
		got.secrets = basic.secrets
	}
	return got
}

// AttackPattern names the attack in a request's address, or "", by the basic list. Give the path and query as they were
// sent.
func AttackPattern(path, query string) string { return basicPatterns().attack(path, query) }

// IsSecretPath says whether a path asks for a file no public site should serve, by the basic list.
func IsSecretPath(path string) bool { return basicPatterns().secret(path) }

func (l patterns) attack(path, query string) string { return l.attackIn(path, query).kind }

func (l patterns) attackIn(path, query string) found {
	raw := path + "?" + query
	if strings.Contains(raw, "%00") {
		return found{"null_byte", "%00"}
	}
	if split := crlf.FindString(raw); split != "" {
		return found{"crlf_injection", split}
	}
	return firstFound(l.attacks, []string{fold(decodeAll(raw))})
}

// found is an attack in a request: its kind, and the piece of text that gives it away, as an event may hold it.
type found struct{ kind, piece string }

const (
	maxPiece = 80  // how long a piece may be
	maxLook  = 400 // how much of the text it is made from
	maxNear  = 2000
)

var (
	unprintable  = regexp.MustCompile(`[^\x20-\x7e]+`)
	hideBearer   = regexp.MustCompile(`(?i)(bearer|basic) +[a-z0-9._~+/=-]+`)
	hideNamed    = regexp.MustCompile(`(?i)((?:pass|pwd|secret|credential|token|key|auth|cookie|session|signature|card|cvv|cvc|pin|otp)[a-z0-9_-]*.{0,8}?(?:[:=>]|%3[ad])).*`)
	hideEmail    = regexp.MustCompile(`(?i)[a-z0-9_.+-]+@[a-z0-9-]+\.[a-z0-9.-]+`)
	hideCard     = regexp.MustCompile(`[0-9](?:[ .-]?[0-9]){12,}`) // an address has at most 12
	hideNumber   = regexp.MustCompile(`[0-9](?:[ -]?[0-9]){5,}`)
	hideLongWord = regexp.MustCompile(`(?i)[a-z0-9_+-]{12,}`)
)

// shown is text of an attack as it may leave the app: printable ASCII, short, and without what may be someone's. What is
// hidden is hidden before the text is cut, so no half of it is left. The same as shown in src/guard/behavior.ts.
func shown(folded string) string {
	plain := unprintable.ReplaceAllString(folded, "?")
	s := cut(plain, maxLook)
	s = hideBearer.ReplaceAllString(s, "${1} [hidden]")
	s = hideNamed.ReplaceAllString(s, "${1}[hidden]")
	s = hideEmail.ReplaceAllString(s, "[hidden]")
	s = hideCard.ReplaceAllString(s, "[hidden]")
	s = hideNumber.ReplaceAllString(s, "[hidden]")
	s = hideLongWord.ReplaceAllStringFunc(s, func(word string) string {
		if len(word) >= 40 || strings.ContainsAny(word, "0123456789") {
			return "[hidden]"
		}
		return word
	})
	// What was cut off above may have left half of something that would have been hidden: the end goes, back to what was.
	if len(plain) > maxLook || len(folded) >= maxNear {
		s = s[:min(len(s), max(strings.LastIndex(s, "[hidden]")+8, len(s)-100))]
	}
	if s = strings.Trim(s, " "); len(s) > maxPiece {
		return s[:maxPiece] + "..."
	}
	return s
}

// firstFound is the first pattern that is in any of the folded texts, with what it matched and what follows in the same
// field: the attack is often in what comes after, as in ;cat /etc/passwd.
func firstFound(list []namedPattern, texts []string) found {
	for _, p := range list {
		for _, text := range texts {
			at := p.re.FindStringIndex(text)
			if at == nil {
				continue
			}
			near := text[at[0]:min(len(text), at[0]+maxNear)]
			if from := at[1] - at[0]; from < len(near) {
				if end := strings.IndexAny(near[from:], `&"`); end >= 0 {
					near = near[:from+end]
				}
			}
			return found{p.name, shown(near)}
		}
	}
	return found{}
}

func (l patterns) secret(path string) bool {
	p := fold(decodeAll(path))
	for _, re := range l.secrets {
		if re.MatchString(p) {
			return true
		}
	}
	// Whoever writes a # in the request line gets the file before it from most apps.
	before, _, more := strings.Cut(path, "#")
	return more && l.secret(before)
}

var pageSeed = maphash.MakeSeed()

// client is who is counted: an address (RateKey) and, when there is one, the TLS fingerprint of one client there.
type client struct{ address, fingerprint string }

func clientAt(ipText, fingerprint string) client {
	ip, ok := parseIP(ipText)
	return client{RateKey(ip, ok, ipText), fingerprint}
}

type behaviorState struct {
	key      client
	start    time.Time
	counts   map[string]int
	missing  map[uint64]bool // distinct pages, as hashes, so that long ones take no memory
	banUntil time.Time
	strikes  int
	quiet    *list.Element // its place among the addresses that are not banned; nil while banned
	banned   int           // its place in bans; only meaningful while quiet is nil
}

// behaviorStore is what a rule knows about each address, and about each client there with a fingerprint. It is apart from the
// rule, so that new rules go on with it: an update must not free a banned attacker. Those that are not banned are kept in
// the order they were last seen and the bans by when they end, so making room never means looking through all of them.
type behaviorStore struct {
	mu    sync.Mutex
	state map[client]*behaviorState
	quiet *list.List
	bans  banHeap
}

type banHeap []*behaviorState

func (h banHeap) Len() int           { return len(h) }
func (h banHeap) Less(i, j int) bool { return h[i].banUntil.Before(h[j].banUntil) }
func (h banHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].banned, h[j].banned = i, j }
func (h *banHeap) Push(x any)        { s := x.(*behaviorState); s.banned = len(*h); *h = append(*h, s) }
func (h *banHeap) Pop() any {
	old := *h
	s := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	return s
}

// ban sets when a ban ends. A time that is not after now means there is none.
func (b *behaviorStore) ban(s *behaviorState, until, now time.Time) {
	s.banUntil = until
	switch active := until.After(now); {
	case active && s.quiet != nil:
		b.quiet.Remove(s.quiet)
		s.quiet = nil
		heap.Push(&b.bans, s)
	case active:
		heap.Fix(&b.bans, s.banned)
	case s.quiet == nil:
		heap.Remove(&b.bans, s.banned)
		s.quiet = b.quiet.PushBack(s)
	}
}

// makeRoom drops the address not seen for longest that is not banned, so that a flood of new addresses cannot lift
// anyone's ban. Only when every address is banned does the ban that ends soonest go.
func (b *behaviorStore) makeRoom(now time.Time) {
	for len(b.bans) > 0 && !b.bans[0].banUntil.After(now) { // ended, and not seen since
		s := heap.Pop(&b.bans).(*behaviorState)
		s.quiet = b.quiet.PushFront(s)
	}
	if e := b.quiet.Front(); e != nil {
		delete(b.state, b.quiet.Remove(e).(*behaviorState).key)
	} else if len(b.bans) > 0 {
		delete(b.state, heap.Pop(&b.bans).(*behaviorState).key)
	}
}

type behaviorTracker struct {
	*behaviorStore
	rule    Rule
	lists   patterns
	now     func() time.Time
	watch   map[string]bool
	limits  map[string]int
	allow   []netip.Prefix
	window  time.Duration
	baseBan time.Duration
}

func newTracker(r Rule, lists patterns, now func() time.Time) *behaviorTracker {
	t := &behaviorTracker{behaviorStore: &behaviorStore{state: map[client]*behaviorState{}, quiet: list.New()}, rule: r, lists: lists, now: now, watch: map[string]bool{}, limits: map[string]int{}}
	for _, s := range r.Watch {
		t.watch[s] = true
	}
	for k, v := range DefaultThresholds {
		t.limits[k] = v
	}
	for k, v := range r.Thresholds {
		t.limits[k] = v
	}
	for _, a := range r.Allow {
		if p, err := parsePrefix(a); err == nil {
			t.allow = append(t.allow, p)
		}
	}
	t.window = time.Duration(orDefault(r.WindowSec, 600)) * time.Second
	t.baseBan = time.Duration(orDefault(r.BanSec, 3600)) * time.Second
	return t
}

func orDefault(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

func (t *behaviorTracker) exempt(ipText string) bool {
	ip, ok := parseIP(ipText)
	if !ok {
		// Banned by its text like any other, except the name for a visitor without an address, who may be anyone.
		return ipText == "" || strings.EqualFold(ipText, "unknown")
	}
	for _, p := range t.allow {
		if p.Contains(ip) {
			return true
		}
	}
	if t.rule.BanPrivate {
		return false
	}
	for _, p := range privateNets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (t *behaviorTracker) get(key client) *behaviorState {
	now := t.now()
	s := t.state[key]
	if s == nil {
		if len(t.state) >= maxTracked {
			t.makeRoom(now)
		}
		s = &behaviorState{key: key}
		s.quiet = t.quiet.PushBack(s)
		t.state[key] = s
		s.reset(now)
		return s
	}
	if s.banUntil.After(now) {
		return s
	}
	if s.quiet == nil {
		t.ban(s, s.banUntil, now) // it has ended
	}
	t.quiet.MoveToBack(s.quiet)
	if now.Sub(s.start) >= t.window {
		s.reset(now)
	}
	return s
}

// reset starts a new count. The bans it had stay on the record, so the next one is longer.
func (s *behaviorState) reset(now time.Time) {
	s.start, s.counts, s.missing = now, map[string]int{}, map[uint64]bool{}
}

func (t *behaviorTracker) bump(s *behaviorState, signal, ip string) string {
	if !t.watch[signal] {
		return ""
	}
	var n int
	if signal == "not_found" {
		n = len(s.missing)
	} else {
		s.counts[signal]++
		n = s.counts[signal]
	}
	if n < t.limits[signal] || s.banUntil.After(t.now()) || t.exempt(ip) {
		return ""
	}
	s.strikes++
	seconds := math.Min(maxBanSec, t.baseBan.Seconds()*math.Pow(2, float64(s.strikes-1)))
	now := t.now()
	t.ban(s, now.Add(time.Duration(seconds)*time.Second), now)
	s.reset(now)
	length := fmt.Sprintf("%d min", int(math.Round(seconds/60)))
	if seconds >= 3600 {
		length = fmt.Sprintf("%d h", int(math.Round(seconds/3600)))
	}
	repeat := ""
	if s.strikes > 1 {
		repeat = fmt.Sprintf(" (repeat %d)", s.strikes)
	}
	return fmt.Sprintf("banned for %s after %d %s in %d min%s", length, n, strings.Replace(signal, "_", " ", 1), int(math.Round(t.window.Minutes())), repeat)
}

type verdict struct {
	block      bool
	detail     string
	matched    string // the piece of the request that gives an attack away, as an event may hold it
	quiet      bool
	banStarted string
	wide       bool // refused because the whole address is banned, whichever client this is
}

// onRequest is asked before the app answers. With a TLS fingerprint (fingerprint.go) an attack counts against, and bans,
// that client at the address. What the app's own answers show (onResponse) always counts against the address: there the
// number of tries is the attack, and a client that changes its fingerprint must not get a fresh count.
func (t *behaviorTracker) onRequest(ip, fingerprint, method, path, query, body string, skip []string) verdict {
	who := clientAt(ip, fingerprint)
	if banned, wide := t.isBanned(ip, who); banned {
		return verdict{block: true, detail: "banned", quiet: true, wide: wide}
	}
	// Without the lock, so that a long request keeps no other waiting.
	signal, detail, matched := t.look(method, path, query, skip)
	if signal == "" {
		return t.onBody(body, skip) // last, and never a step towards a ban: see body.go
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return verdict{block: true, detail: detail, matched: matched, banStarted: t.bump(t.get(who), signal, ip)}
}

// onBody looks for an attack in the text a request carries.
func (t *behaviorTracker) onBody(text string, skip []string) verdict {
	if text != "" && !slices.Contains(skip, "attack_patterns") && t.watch["attack_patterns"] {
		if p := t.lists.bodyAttack(text); p.kind != "" {
			return verdict{block: true, detail: p.kind + "; in what was sent", matched: p.piece}
		}
	}
	return verdict{}
}

// isBanned says whether a client is refused, and whether that is because its whole address is (wide).
func (t *behaviorTracker) isBanned(ip string, who client) (banned, wide bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	banned = t.get(who).banUntil.After(t.now())
	// Only looked up: a visit by one client is not a visit by the address, whose own count and place stay as they are.
	if s := t.state[client{address: who.address}]; s != nil {
		wide = s.banUntil.After(t.now())
	}
	return (banned || wide) && !t.exempt(ip), wide
}

// look says which signal a request's address and method give, if any, and what to call it in the event.
func (t *behaviorTracker) look(method, path, query string, skip []string) (signal, detail, matched string) {
	looks := func(signal string) bool { return t.watch[signal] && !slices.Contains(skip, signal) }
	whole := path
	if len(path) > 2*maxPath {
		path = path[:maxPath] + path[len(path)-maxPath:]
	}
	if looks("attack_patterns") {
		for i, q := range queryParts(query) {
			at := ""
			if i == 0 {
				at = path
			}
			if p := t.lists.attackIn(at, q); p.kind != "" {
				return "attack_patterns", p.kind, p.piece
			}
		}
		if len(whole) > 2*maxPath {
			for _, part := range queryParts(whole) {
				if p := t.lists.attackIn(part, ""); p.kind != "" {
					return "attack_patterns", p.kind, p.piece
				}
			}
		}
	}
	if looks("secret_files") && t.lists.secret(path) {
		return "secret_files", "secret_files", ""
	}
	if looks("odd_methods") && slices.Contains(OddMethods, strings.ToUpper(method)) {
		return "odd_methods", "odd_methods", ""
	}
	return "", "", ""
}

func (t *behaviorTracker) onResponse(ip, path string, status int, skip []string) string {
	signal := ""
	switch {
	// 404, 410 (not found) and 405 (method not allowed) all mean that somebody is trying addresses out.
	case status == 404 || status == 410 || status == 405:
		signal = "not_found"
	case status == 401 || status == 403:
		signal = "auth_failures"
	case status >= 500:
		signal = "server_errors"
	}
	if signal == "" || slices.Contains(skip, signal) || signal == "not_found" && harmless404.MatchString(fold(path)) {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.get(clientAt(ip, ""))
	if signal == "not_found" && len(s.missing) < 1000 {
		s.missing[maphash.String(pageSeed, path)] = true
	}
	return t.bump(s, signal, ip)
}

// unban lifts every ban at an address: its own, and those of single clients there.
func (t *behaviorTracker) unban(ipText string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	address, now := clientAt(ipText, "").address, t.now()
	var there []*behaviorState // apart, because lifting a ban moves the others
	for _, s := range t.bans {
		if s.key.address == address && s.banUntil.After(now) {
			there = append(there, s)
		}
	}
	for _, s := range there {
		t.ban(s, time.Time{}, now)
	}
	return len(there) > 0
}

func (t *behaviorTracker) banned() (out []Ban) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for _, s := range t.bans {
		if s.banUntil.After(now) {
			out = append(out, Ban{RuleID: t.rule.ID, Address: s.key.address, Until: s.banUntil.UTC(), Strikes: s.strikes, Fingerprint: s.key.fingerprint})
		}
	}
	slices.SortFunc(out, func(a, b Ban) int { return a.Until.Compare(b.Until) })
	return out
}
