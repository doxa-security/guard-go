package guard

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

// Shield's rules from Doxa Cloud (SHIELD-CLOUD-PLAN.md step c), the Go half of what the TypeScript guard
// does: one fixed source, the app key on every fetch, verification against two built-in Ed25519 keys
// selected by the bundle's keyId, an app-id pin, and the same anti-rollback floor. A guard trusts ONLY
// its built-in keys; /.well-known is for visibility, never a trust root.

// BuiltinKey is a public key compiled into the guard. Id is the first 12 hex of sha256(raw key).
type BuiltinKey struct {
	Id        string `json:"id"`
	PublicKey string `json:"publicKey"`
	Use       string `json:"use"` // "current" or "next"
}

// DoxaShieldKeys are Doxa's production signing public keys (made 2026-12-19). current signs today; next is
// published ahead of a key change so installed guards already accept it.
var DoxaShieldKeys = []BuiltinKey{
	{Id: "de752089923d", PublicKey: "1TfWlD4SxfOh136IE37jD+K8RFnjqp81Go2EiT+X3EI=", Use: "current"},
	{Id: "6edc534ef67f", PublicKey: "1ZoLNgAlAclrjJC4qCS3ca4h0+EF/xxGaV1zx9rGi0w=", Use: "next"},
}

// SelectBuiltinKey picks the base64 public key to check a bundle with. With a keyId, only the built-in key
// with that id is used (an unknown id returns "", so the bundle is refused). Without one, the current key.
func SelectBuiltinKey(keys []BuiltinKey, keyId string) string {
	if keyId != "" {
		for _, k := range keys {
			if k.Id == keyId {
				return k.PublicKey
			}
		}
		return ""
	}
	for _, k := range keys {
		if k.Use == "current" {
			return k.PublicKey
		}
	}
	if len(keys) > 0 {
		return keys[0].PublicKey
	}
	return ""
}

const doxaCloud = "https://app.doxa.tech"
const doxaRulesPath = "/api/shield/rules"

// CloudRulesURL is the one link Shield fetches rules from. doxaURL (from DOXA_URL) overrides only the host,
// for Doxa's own testing; any path or query on it is dropped.
func CloudRulesURL(doxaURL string) string { return cloudURL(doxaURL, doxaRulesPath) }

// CloudEventsURL is where Shield reports what it caught. doxaURL is as in CloudRulesURL.
func CloudEventsURL(doxaURL string) string { return cloudURL(doxaURL, "/api/ingest/events") }

func cloudURL(doxaURL, path string) string {
	base := strings.TrimSpace(doxaURL)
	if base == "" {
		base = doxaCloud
	}
	if u, err := url.Parse(base); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host + path
	}
	return strings.TrimRight(base, "/") + path
}

// CloudState is how far a guard has got, persisted so a restart can't replay an old bundle.
type CloudState struct {
	Version  int
	IssuedMs int64
	App      string
}

// DecideBundle decides whether to apply a signed bundle, returning the payload and a stable code shared by
// every guard: "ok", "unknown_key", "bad_signature", "invalid_rules", "another_app", "not_newer", "stale".
// Trust comes only from keys (the built-in copies), selected by the bundle's keyId. No I/O.
func DecideBundle(state CloudState, b SignedBundle, keys []BuiltinKey, maxAgeMs int64, nowMs int64) (RulesPayload, string) {
	var p RulesPayload
	pub := SelectBuiltinKey(keys, b.KeyId)
	if pub == "" {
		return p, "unknown_key"
	}
	key, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return p, "unknown_key"
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), []byte(b.Payload), sig) {
		return p, "bad_signature"
	}
	if err := json.Unmarshal([]byte(b.Payload), &p); err != nil || p.Version < 1 || p.IssuedAt == "" {
		return p, "invalid_rules"
	}
	if problems := Validate(p.Config); len(problems) > 0 {
		return p, "invalid_rules"
	}
	issued, err := time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil {
		return p, "invalid_rules"
	}
	issuedMs := issued.UnixMilli()
	// App-id pin first (a swapped key can't load another app's rules), then the floor, then max age.
	if state.App != "" && p.App != "" && p.App != state.App {
		return p, "another_app"
	}
	if p.Version <= state.Version {
		return p, "not_newer"
	}
	if state.IssuedMs != 0 && issuedMs <= state.IssuedMs {
		return p, "not_newer"
	}
	if maxAgeMs != 0 && nowMs-issuedMs > maxAgeMs {
		return p, "stale"
	}
	p.takePatterns()
	return p, "ok"
}
