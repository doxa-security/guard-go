package guard

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Version is the version of this module, the same as its tag: v1.3.0.
const Version = "1.3.0"

// SignedBundle is a rules update: a JSON payload and Doxa's Ed25519 signature over it.
// Only data is fetched, never code.
type SignedBundle struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	// KeyId says which signing key signed it, so a guard knows which built-in key to check with.
	KeyId string `json:"keyId,omitempty"`
}

// RulesPayload is what a bundle carries.
type RulesPayload struct {
	Version  int    `json:"version"`
	IssuedAt string `json:"issuedAt"`
	Config   Config `json:"config"`
	// App is the app the rules belong to (Doxa Cloud bundles); a guard pins it on first accept.
	App string `json:"app,omitempty"`
	// Patterns are Doxa's full lists of attack strings and secret files. VerifyBundle and DecideBundle put them into
	// Config, so a guard made with it looks for them.
	Patterns json.RawMessage `json:"patterns,omitempty"`
}

// takePatterns makes the lists part of the config. Only for a payload whose signature was checked.
func (p *RulesPayload) takePatterns() {
	if len(p.Patterns) > 0 {
		lists := readPatterns(p.Patterns)
		p.Config.patterns = &lists
	}
}

// VerifyBundle checks the signature and contents; an error means the bundle must not be used.
func VerifyBundle(b SignedBundle, publicKeyB64 string) (RulesPayload, error) {
	var p RulesPayload
	key, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return p, errors.New("the public key is not a 32-byte Ed25519 key")
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), []byte(b.Payload), sig) {
		return p, errors.New("the rules bundle is not signed by the expected key")
	}
	if err := json.Unmarshal([]byte(b.Payload), &p); err != nil {
		return p, errors.New("the rules bundle is not valid JSON")
	}
	if p.Version < 1 {
		return p, errors.New("the rules bundle has no valid version")
	}
	if problems := Validate(p.Config); len(problems) > 0 {
		return p, fmt.Errorf("the rules bundle has invalid rules: %s", strings.Join(problems, " "))
	}
	p.takePatterns()
	return p, nil
}

// LiveGuard is a guard whose rules update from a signed bundle at a link.
// Bad, unsigned or older bundles are ignored and the last good rules stay in force.
// A bundle changes the rules; whether they block stays as the local config says, unless AllowRemoteEnforce is set. Bans
// go on through an update.
type LiveGuard struct {
	URL                string
	PublicKey          string // a single key (self-host / tests); for Doxa Cloud set Keys instead
	Keys               []BuiltinKey
	Key                string // the app key (DOXA_KEY), sent as the bearer
	AllowRemoteEnforce bool   // the bundle decides the mode, both ways: enforce and shadow
	MaxAgeMs           int64  // refuse a bundle older than this (0 = no limit)
	OnError            func(string)
	// Trust is how many proxies in front of the app are trusted, for the dashboard: allow rules need the setting that was
	// checked. nil doesn't say.
	Trust *int
	// Exchanges, when set, hands the business check what it looks at, while the rules in force have that on. Set it before
	// the guard is used.
	Exchanges *ExchangeSender
	Client    *http.Client

	fetching sync.Mutex // one fetch at a time

	mu       sync.RWMutex
	stop     chan struct{}
	inner    *Guard
	initial  Config
	version  int
	issuedMs int64
	app      string
	onEvent  func(Event)
	onRecord func(RequestRecord)
}

// reasonText turns a DecideBundle code into the message passed to OnError.
func reasonText(code string) string {
	switch code {
	case "unknown_key":
		return "the bundle is signed by a key this guard does not have built in"
	case "bad_signature":
		return "the rules bundle is not signed by the expected key"
	case "invalid_rules":
		return "the rules bundle has invalid rules"
	case "another_app":
		return "the bundle is for another app"
	case "stale":
		return "the bundle is older than allowed"
	default:
		return code
	}
}

// NewLive starts from the local config; call Refresh or Start to fetch updates.
func NewLive(initial Config, onEvent func(Event), onRecord func(RequestRecord)) (*LiveGuard, error) {
	g, err := New(initial, onEvent)
	if err != nil {
		return nil, err
	}
	g.SetRecordSink(onRecord)
	return &LiveGuard{inner: g, initial: initial, onEvent: onEvent, onRecord: onRecord}, nil
}

// about is what a guard says of itself when it asks for its rules: its version, that it follows block and allow rules (level
// 1), how many proxies it trusts, and how many of the owner's rules it could not follow.
func about(trust *int, skipped int) string {
	proxies := ""
	if trust != nil {
		proxies = fmt.Sprintf("; trust=%d", *trust)
	}
	return fmt.Sprintf("go/%s; access=1%s; skipped=%d", Version, proxies, skipped)
}

// Version is the version of the bundle in force; 0 means the local config.
func (l *LiveGuard) Version() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.version
}

// Refresh fetches the bundle once, with the app key as the bearer and the current version as
// If-None-Match. It reports whether new rules were taken. On 304 (nothing changed) or any trouble
// (unreachable, non-200, bad shape/signature, wrong app, older/stale) the last good rules stay in force.
func (l *LiveGuard) Refresh() (taken bool) {
	l.fetching.Lock()
	defer l.fetching.Unlock()
	fail := func(msg string) bool {
		l.say("Kept the current rules: " + msg)
		return false
	}
	defer func() { // an odd answer must not end the refreshing, let alone the app
		if p := recover(); p != nil {
			taken = fail(fmt.Sprint(p))
		}
	}()
	if l.URL == "" {
		return false
	}
	keys := l.Keys
	if keys == nil {
		if l.PublicKey == "" {
			return false
		}
		keys = []BuiltinKey{{PublicKey: l.PublicKey, Use: "current"}} // single self-host / test key
	}
	client := l.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequest(http.MethodGet, l.URL, nil)
	if err != nil {
		return fail(err.Error())
	}
	req.Header.Set("Accept", "application/json")
	if l.Key != "" {
		req.Header.Set("Authorization", "Bearer "+l.Key)
	}
	req.Header.Set("X-Doxa-Guard", about(l.Trust, len(l.inner.SkippedRules())))
	// Only Refresh changes these, and only one runs at a time.
	state := CloudState{Version: l.version, IssuedMs: l.issuedMs, App: l.app}
	if state.Version > 0 {
		req.Header.Set("If-None-Match", fmt.Sprintf(`"%d"`, state.Version))
	}
	res, err := client.Do(req)
	if err != nil {
		return fail(err.Error())
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified { // nothing changed
		return false
	}
	if res.StatusCode != http.StatusOK {
		return fail(fmt.Sprintf("the rules service answered %d", res.StatusCode))
	}
	var b SignedBundle
	if err := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&b); err != nil {
		return fail("the rules bundle is not valid JSON")
	}
	p, code := DecideBundle(state, b, keys, l.MaxAgeMs, time.Now().UnixMilli())
	if code == "not_newer" {
		return false
	}
	if code != "ok" {
		return fail(reasonText(code))
	}
	cfg := p.Config
	// Without leave, a bundle can neither turn blocking on nor off.
	if !l.AllowRemoteEnforce {
		cfg.Mode = l.initial.Mode
	}
	g, err := New(cfg, l.onEvent)
	if err != nil {
		return fail(err.Error())
	}
	g.SetRecordSink(l.onRecord)
	g.Adopt(l.inner)
	for _, problem := range g.SkippedRules() {
		l.say(problem)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	old := l.inner
	l.inner, l.version = g, p.Version
	go old.Flush() // the sums it still holds; not here, because a sink may ask this guard something
	if issued, perr := time.Parse(time.RFC3339, p.IssuedAt); perr == nil {
		l.issuedMs = issued.UnixMilli()
	}
	if p.App != "" && l.app == "" {
		l.app = p.App // pin the app on first accept
	}
	return true
}

// App is the app id the guard has pinned to, once a Doxa Cloud bundle has been accepted.
func (l *LiveGuard) App() string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.app
}

// Mode is the mode ("shadow" or "enforce") of the rules in force.
func (l *LiveGuard) Mode() string { return l.current().Mode() }

// Business says whether the rules in force have the business check on.
func (l *LiveGuard) Business() bool { return l.current().Business() }

// SkippedRules says which of the owner's block and allow rules in force this guard could not follow, and why.
func (l *LiveGuard) SkippedRules() []string { return l.current().SkippedRules() }

// Watching is for the middleware: see Watcher.
func (l *LiveGuard) Watching() *ExchangeSender { return l.Exchanges }

func (l *LiveGuard) say(msg string) {
	if l.OnError == nil {
		return
	}
	defer func() { _ = recover() }() // a broken logger must never break the app
	l.OnError(msg)
}

// Start fetches now and then again and again, in the background, until Stop. Up to a tenth of the interval is added
// each time at random, so that many apps do not all ask in the same second.
func (l *LiveGuard) Start(interval time.Duration) {
	l.Stop()
	stop := make(chan struct{})
	l.mu.Lock()
	l.stop = stop
	l.mu.Unlock()
	if l.URL != "" && !strings.HasPrefix(strings.ToLower(l.URL), "https:") {
		l.say("The rules link is not https, so somebody on the way could hold back new rules. Use an https link.")
	}
	go func() {
		for {
			l.Refresh()
			select {
			case <-time.After(spread(interval)):
			case <-stop:
				return
			}
		}
	}()
}

// spread adds a fifth at random, 10 seconds at most, so that many guards do not all ask at once.
func spread(interval time.Duration) time.Duration {
	return interval + rand.N(min(interval/5, 10*time.Second)+1)
}

// Stop ends what Start began. The rules in force stay in force.
func (l *LiveGuard) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stop != nil {
		close(l.stop)
		l.stop = nil
	}
}

func (l *LiveGuard) current() *Guard {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.inner
}

// Metrics gives the counts since the rules in force were taken.
func (l *LiveGuard) Metrics() Metrics { return l.current().Metrics() }

// Banned lists the addresses, and single clients there, banned by behaviour rules right now.
func (l *LiveGuard) Banned() []Ban { return l.current().Banned() }

// Unban lifts every behaviour ban at an address early: its own, and those of single clients there.
func (l *LiveGuard) Unban(ip string) bool { return l.current().Unban(ip) }

// Flush sends the sums that are still waiting. Call it when the app stops.
func (l *LiveGuard) Flush() { l.current().Flush() }

// CheckRequest uses the rules in force.
func (l *LiveGuard) CheckRequest(r Request) Decision { return l.current().CheckRequest(r) }

// Follow uses the rules in force.
func (l *LiveGuard) Follow(r Request) *Following { return l.current().Follow(r) }

// Record uses the rules in force.
func (l *LiveGuard) Record(r Request, status int, took time.Duration, d Decision) {
	l.current().Record(r, status, took, d)
}

// Middleware wraps an http.Handler with this guard.
func (l *LiveGuard) Middleware(next http.Handler, trustProxy bool) http.Handler {
	return Middleware(l, next, trustProxy)
}
