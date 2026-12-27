package guard

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The business check, when the app's owner has it on: Doxa's AI looks through what people ask of the app and what it
// answers, for gaps no attack pattern shows, such as a price that can be changed or an order that is somebody else's.
//
// What goes to Doxa for it is made here, inside the app, and it is not the request. Only what is known to be harmless is in
// it: the names of the fields, amounts, dates, and words such as "paid" or "admin". Ids are swapped for a code, the same one
// each time, so that it can be seen when two people ask for the same thing. Of everything else, such as a password in a
// field this has never heard of, only the length leaves the app. Doxa deletes it every day. This is src/guard/exchange.ts
// in Go, and has to say the same (guards/reference-cases.json, "told").

const (
	toldMaxSeen   = 65_536 // longer requests and answers are only counted
	toldMaxOut    = 4_000
	toldMaxDepth  = 6
	toldMaxFields = 40
	toldMaxItems  = 3

	toldLong     = "long"
	toldHidden   = "[hidden]"
	toldPersonal = "[personal]"
	toldForm     = "application/x-www-form-urlencoded"
)

var (
	toldHumps         = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	toldSecretName    = regexp.MustCompile(`passw|passc|passph|passk|pwd|secret|credential|token|cookie|session|signature|apikey|card|cvv|cvc|iban|bearer|jwt|private|csrf|xsrf|saml|assertion|verifier|recovery`)
	toldSecretWords   = toldSet("pass pw cred creds sig key keys auth authorization pin otp totp mfa pan ssn sid hash salt nonce seed mnemonic retype repeat")
	toldPersonalName  = regexp.MustCompile(`e-?mail|phone|mobile|msisdn|address|street|firstname|lastname|fullname|surname|username|birth|passport|latitude|longitude|national|citizen|taxid|licen[cs]e|blood|patient|diagnos|religion|ethnic`)
	toldPersonalWords = toldSet("name tel fax dob born lat lng lon ip zip postcode gender nationality")
	// Fields whose numbers are left as they are.
	toldAmount = regexp.MustCompile(`(price|amount|total|sum|qty|quantity|count|cost|fees?|tax|vat|discount|balance|rate|percent|points|stock|limit|offset|page|size|shipping|tip|score|units?|duration|seats|days|hours|minutes|months|weight|statuscode|prix|precio|preis|montant|monto|betrag|cantidad|menge|quantite|waga|meten|bizat)(usd|eur|gbp|etb|cents?)?$`)
	// Fields that hold one of a few words, which is left as it is.
	toldChoice = regexp.MustCompile(`(status|type|roles?|kind|currency|plan|method|action|event|level|tier|mode|permissions?|country|currencycode|countrycode|provider|gateway|channel|locale)$`)
	// Fields that hold an id.
	toldID = regexp.MustCompile(`(ids?|uuid|guid|ref|reference|order|orderno|ordernumber|invoice|sku|product|item|slug|coupon|couponcode|promo|promocode|voucher|vouchercode)$`)
	// Words that say nothing about anybody, in any field.
	toldPlain = toldSet("paid unpaid pending active inactive open closed draft new done failed success succeeded ok error approved rejected cancelled canceled refunded refund shipped delivered processing completed expired enabled disabled admin user owner member guest staff manager customer free pro basic premium monthly yearly card cash bank wallet yes no true false on off all none asc desc usd eur gbp etb")
	// Objects that often have people or ids as the names of their fields.
	toldPeople = regexp.MustCompile(`(members|users|people|participants|customers|players|contacts|friends|attendees|unread)$`)
	// Letters as in a token: no word is written like that.
	toldJumble = regexp.MustCompile(`([A-Z][a-z]){4}|[a-z]{21}`)
	toldUUID   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$`)
	toldStatic = regexp.MustCompile(`(?i)\.(js|mjs|css|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|m4s|ts|m3u8|mp3|wav|pdf|zip|wasm)$`)
	// Parts of an address after which comes something secret.
	toldSecretPart = regexp.MustCompile(`(?i)reset|verif|unlock|log-?in|sign-?in|2fa|mfa|hook|invit|share|magic|activat|confirm|unsub|passw|token|otp|secret|auth|(^|[-_])(codes?|keys?|pin)$|^[a-z]$`)
	// Or somebody.
	toldPeoplePart = regexp.MustCompile(`(?i)^(users?|profiles?|people|members?|customers?|authors?|accounts?|players?|drivers?|contacts?)$`)
	// What does come after those as a part of the app itself.
	toldSteps = toldSet("reset confirm request email e-mail phone sms new change forgot verify verify-email verify-otp resend status check send start complete done success user users callback password session sessions login log-in logout signin sign-in signout signup sign-up register refresh me csrf providers google github apple facebook microsoft stripe paypal chapa telebirr otp code token tokens list search settings orders count export import bulk invite invites api public admin payment payments delete edit create update")

	toldNumber      = regexp.MustCompile(`^-?[0-9][0-9 .,]*$`)
	toldSmall       = regexp.MustCompile(`^-?([0-9]{1,2}|[0-9]{1,6}[.][0-9]{2})$`)
	toldDigits      = regexp.MustCompile(`^[0-9]+$`)
	toldDate        = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(T[0-9:.]{5,15}(Z|[+-][0-9]{2}:?[0-9]{2})?)?$`)
	toldWord        = regexp.MustCompile(`^[A-Za-z][A-Za-z_.-]{0,23}$`)
	toldCode        = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	toldFieldName   = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$.\[\]-]{0,39}$`)
	toldIndex       = regexp.MustCompile(`\[[0-9]{1,2}\]`)
	toldTwoDigits   = regexp.MustCompile(`[0-9]{2}|[0-9][^0-9]+[0-9]`)
	toldVersion     = regexp.MustCompile(`^v[0-9]{1,2}$`)
	toldPathWord    = regexp.MustCompile(`^[A-Za-z][A-Za-z_-]{0,39}(\.[a-z][a-z0-9]{0,4}){0,2}$`)
	toldSession     = regexp.MustCompile(`(?i)sess|auth|token|sid|jwt|login|user`)
	toldWholeNumber = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)
)

func toldSet(words string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(words) {
		out[w] = true
	}
	return out
}

// toldAsJS takes away the two letters that Go's (?i) takes for an s and a k, and JavaScript's does not.
var toldAsJS = strings.NewReplacer("ſ", "\x00", "\u212a", "\x00")

func toldMatch(re *regexp.Regexp, s string) bool { return re.MatchString(toldAsJS.Replace(s)) }

// toldTrim is JavaScript's trim, whose white space isn't quite Go's.
func toldTrim(s string) string { return strings.TrimFunc(s, toldSpace) }

func toldSpace(r rune) bool {
	switch {
	case r >= '\t' && r <= '\r', r == ' ', r == 0xa0, r == 0x1680, r >= 0x2000 && r <= 0x200a, r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000, r == 0xfeff:
		return true
	}
	return false
}

// toldStart is the start of a text, as long as JavaScript counts it: a character such as an emoji is two.
func toldStart(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	n := 0
	for i, r := range s {
		if n++; r > 0xffff {
			n++
		}
		if n > limit {
			return s[:i]
		}
	}
	return s
}

func toldTooLong(s string) bool { return len(toldStart(s, toldMaxSeen)) < len(s) }

// toldCoder gives the code that stands for an id: the same for the same id in the same app, and no way back.
type toldCoder []byte

func (key toldCoder) code(value string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return "#" + hex.EncodeToString(mac.Sum(nil)[:4])
}

// toldLower is a text in small letters as JavaScript has it.
func toldLower(s string) string { return strings.ToLower(strings.ReplaceAll(s, "İ", "i\u0307")) }

func toldLetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' }

// toldPlainName is a field's name in small letters without the marks between its words.
func toldPlainName(name string) string {
	return strings.Map(func(r rune) rune {
		if toldLetter(r) {
			return r
		}
		return -1
	}, toldLower(name))
}

// toldKind is what a field's name says about it: hidden, personal or "".
func toldKind(name string) string {
	words := strings.FieldsFunc(toldLower(toldHumps.ReplaceAllString(name, "${1} ${2}")), func(r rune) bool { return !toldLetter(r) })
	whole := strings.Join(words, "")
	oneOf := func(list map[string]bool) bool {
		return slices.ContainsFunc(words, func(w string) bool { return list[w] })
	}
	switch {
	case toldSecretName.MatchString(whole) || oneOf(toldSecretWords):
		return toldHidden
	case toldPersonalName.MatchString(whole) || oneOf(toldPersonalWords):
		return toldPersonal
	}
	return ""
}

// toldMaybeCard says whether the digits could be a card's: the last one of a card checks the others.
func toldMaybeCard(digits string) bool {
	if len(digits) < 12 || len(digits) > 19 {
		return false
	}
	sum := 0
	for i := range len(digits) {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func toldLength(t string) string { return fmt.Sprintf("text(%d)", utf8.RuneCountInString(t)) }

// safeID is an id as a code. Not what may be a card, nor what is as long as a phone number: a code of that can be guessed.
func (key toldCoder) safeID(t string) string {
	digits := strings.Map(func(r rune) rune {
		if strings.ContainsRune(" .+-", r) {
			return -1
		}
		return r
	}, t)
	switch {
	case !toldDigits.MatchString(digits):
		if toldCode.MatchString(t) {
			return key.code(t)
		}
		return toldLength(t)
	case toldMaybeCard(digits):
		return toldHidden
	case len(digits) > 8 && len(digits) < 16:
		return fmt.Sprintf("number(%d)", len(digits))
	}
	return key.code(t)
}

// safeText is text as it may leave the app: what is known to be harmless, ids as a code, and of the rest only the length.
func (key toldCoder) safeText(text, name string) string {
	t, field := toldTrim(text), toldPlainName(name)
	switch {
	case t == "":
		return ""
	case toldNumber.MatchString(t):
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, t)
		switch {
		case toldMaybeCard(digits):
			return toldHidden
		case len(digits) < 13 && toldAmount.MatchString(field) && !strings.HasSuffix(field, "account"):
			return t
		case toldID.MatchString(field):
			return key.safeID(t)
		case toldSmall.MatchString(t):
			return t
		}
		sign := ""
		if t[0] == '-' {
			sign = "-"
		}
		return fmt.Sprintf("%snumber(%d)", sign, len(digits))
	case toldDate.MatchString(t):
		if t < "2020" { // a date long ago is most likely somebody's birthday
			return toldPersonal
		}
		return t
	case toldUUID.MatchString(t):
		return key.code(t)
	case toldPlain[toldLower(t)], toldChoice.MatchString(field) && toldWord.MatchString(t):
		return t
	case toldID.MatchString(field):
		return key.safeID(t)
	}
	return toldLength(t)
}

// toldObject is a JSON object or a form with its fields in the order JavaScript has them.
type toldObject []toldField

type toldField struct {
	name  string
	value any
}

// inOrder puts the names that are whole numbers first, as JavaScript does: only the first fields are told.
func (o toldObject) inOrder() toldObject {
	number := func(name string) (n uint64) {
		n = math.MaxUint32
		if toldWholeNumber.MatchString(name) {
			n, _ = strconv.ParseUint(name, 10, 64)
		}
		return min(n, math.MaxUint32)
	}
	slices.SortStableFunc(o, func(a, b toldField) int { return cmp.Compare(number(a.name), number(b.name)) })
	return o
}

func (key toldCoder) safe(value any, name string, depth int) any {
	switch v := value.(type) {
	case nil, bool:
		return v
	}
	if kind := toldKind(name); kind != "" {
		return kind
	}
	switch v := value.(type) {
	case json.Number:
		n, _ := strconv.ParseFloat(string(v), 64) // one that is too large is infinite, as in JavaScript
		size := math.Abs(n)
		switch {
		case size >= 1e10:
			return "number"
		case n == 0:
			n = 0 // and not -0
			fallthrough
		case n == math.Trunc(n):
			as := strconv.FormatFloat(n, 'f', -1, 64)
			if out := key.safeText(as, name); out != as {
				return out
			}
			return n
		// float64 keeps some processors from doing two steps in one, which gives another number.
		case toldAmount.MatchString(toldPlainName(name)) || math.Floor(float64(size*100)+0.5)/100 == size:
			return n
		}
		return "number"
	case string:
		return key.safeText(v, name)
	}
	if depth >= toldMaxDepth {
		return "[deeper]"
	}
	if list, ok := value.([]any); ok {
		out := []any{}
		for _, v := range list[:min(len(list), toldMaxItems)] {
			out = append(out, key.safe(v, name, depth+1))
		}
		if more := len(list) - toldMaxItems; more > 0 {
			out = append(out, fmt.Sprintf("+%d more", more))
		}
		return out
	}
	fields, _ := value.(toldObject)
	out := map[string]any{}
	if len(fields) > 0 && toldPeople.MatchString(toldPlainName(name)) {
		out["+"] = fmt.Sprintf("%d more", len(fields))
		return out
	}
	for _, f := range fields[:min(len(fields), toldMaxFields)] {
		if name := key.safeName(f.name); name != "__proto__" { // which JavaScript takes for something else
			out[name] = key.safe(f.value, f.name, depth+1)
		}
	}
	if more := len(fields) - toldMaxFields; more > 0 {
		out["+"] = fmt.Sprintf("%d more", more)
	}
	return out
}

// safeName is the name of a field: some apps use an id, a token or an email address as one.
func (key toldCoder) safeName(name string) string {
	switch {
	case toldFieldName.MatchString(name) && !toldTwoDigits.MatchString(toldIndex.ReplaceAllString(name, "")) && !toldJumble.MatchString(name):
		return name
	case strings.Contains(name, "@"):
		return toldPersonal
	case toldUUID.MatchString(name):
		return key.code(name)
	}
	return toldLength(name)
}

// toldUnescaped is JavaScript's decodeURIComponent, or the text as it is when that would fail.
func toldUnescaped(s, asItIs string) string {
	if out, err := url.PathUnescape(s); err == nil && utf8.ValidString(out) {
		return out
	}
	return asItIs
}

func toldReadForm(text string) toldObject {
	var out toldObject
	at := map[string]int{}
	pairs := strings.SplitN(text, "&", 201)
	for _, pair := range pairs[:min(len(pairs), 200)] {
		k, v, isField := strings.Cut(pair, "=")
		if !isField { // no name of a field: it may be the rest of a value with a "&" in it
			continue
		}
		k, v = toldUnescaped(strings.ReplaceAll(k, "+", " "), k), toldUnescaped(strings.ReplaceAll(v, "+", " "), v)
		if v == "" { // ?sometoken= is no name of a field
			continue
		}
		i, had := at[k]
		if !had {
			at[k] = len(out)
			out = append(out, toldField{k, v})
		} else if list, ok := out[i].value.([]any); ok {
			out[i].value = append(list, v)
		} else {
			out[i].value = []any{out[i].value, v}
		}
	}
	return out.inOrder()
}

// toldReadJSON reads JSON as JavaScript does: of two fields with one name the last one counts, in the place of the first.
func toldReadJSON(text string) (value any, ok bool) {
	if !json.Valid([]byte(text)) {
		return nil, false
	}
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	return toldNextValue(d), true
}

func toldNextValue(d *json.Decoder) any {
	t, _ := d.Token() // the text is known to be valid
	switch t {
	case json.Delim('['):
		list := []any{}
		for d.More() {
			list = append(list, toldNextValue(d))
		}
		_, _ = d.Token()
		return list
	case json.Delim('{'):
		var out toldObject
		at := map[string]int{}
		for d.More() {
			name, _ := d.Token()
			f := toldField{value: toldNextValue(d)}
			f.name, _ = name.(string)
			if i, had := at[f.name]; had {
				out[i] = f
				continue
			}
			at[f.name] = len(out)
			out = append(out, f)
		}
		_, _ = d.Token()
		return out.inOrder()
	}
	return t
}

func toldStartsAsJSON(text string) bool {
	text = strings.TrimLeftFunc(text, toldSpace)
	return text != "" && (text[0] == '{' || text[0] == '[')
}

// safeBody is what a body holds, as it may leave the app: nil for what is neither JSON nor a form.
func (key toldCoder) safeBody(text, contentType string) any {
	if text == "" {
		return nil
	}
	if text == toldLong || toldTooLong(text) {
		return toldLong
	}
	text = strings.TrimPrefix(strings.ToValidUTF8(text, "\ufffd"), "\ufeff")
	var value any
	// By its shape first: JSON sent as a form, as some tools do, would be cut at every "&", also inside a password.
	if toldStartsAsJSON(text) {
		var ok bool
		if value, ok = toldReadJSON(text); !ok {
			return nil
		}
	} else if strings.Contains(strings.ToLower(contentType), "form-urlencoded") {
		value = toldReadForm(text)
	} else {
		return nil
	}
	out := key.safe(value, "", 0)
	// As long as JSON.stringify makes it: nothing safe lets through is a letter that only one of the two escapes.
	if written, err := json.Marshal(out); err == nil && len(toldStart(string(written), toldMaxOut)) == len(written) {
		return out
	}
	if list, ok := value.([]any); ok {
		return map[string]any{"large": len(list)}
	}
	fields, _ := value.(toldObject)
	names := []string{}
	for _, f := range fields[:min(len(fields), toldMaxFields)] {
		names = append(names, key.safeName(f.name))
	}
	return map[string]any{"large": names}
}

// safePath is a page's address without what may be a token or somebody's.
func (key toldCoder) safePath(path string) string {
	parts := strings.Split(toldStart(strings.ToValidUTF8(path, "\ufffd"), 1_000), "/")
	parts = parts[:min(len(parts), 20)]
	before, secret := "", false
	for i, raw := range parts {
		p := toldUnescaped(raw, raw)
		out := p
		switch {
		case p == "" || toldSteps[toldLower(p)] || toldVersion.MatchString(p):
		case strings.Contains(p, "@"):
			out = toldPersonal
		case secret: // /reset/482913, and all that comes after it
			out = toldHidden
		case toldDigits.MatchString(p) || toldUUID.MatchString(p):
			out = key.safeID(p)
		case toldMatch(toldPeoplePart, before):
			out = toldPersonal
		case toldPathWord.MatchString(p) && !toldJumble.MatchString(p):
		case strings.ContainsAny(p, "0123456789"):
			out = key.safeID(p)
		default:
			out = toldLength(p)
		}
		parts[i], before = out, p
		secret = secret || toldMatch(toldSecretPart, p)
	}
	return strings.Join(parts, "/")
}

// exchange is one request and what the app answered, as Doxa gets it.
type exchange struct {
	At string `json:"at"`
	// Who is a code for who asked. u: signed in, as far as can be seen; v: anyone else.
	Who      string `json:"who"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Site     string `json:"site,omitempty"`
	Query    any    `json:"query,omitempty"`
	Status   int    `json:"status,omitempty"`
	Ms       *int64 `json:"ms,omitempty"`
	Sent     any    `json:"sent,omitempty"`
	Answered any    `json:"answered,omitempty"`
}

// exchangeSeen is one request as the middleware hands it over, whole and still inside the app.
type exchangeSeen struct {
	ip, method, path, query, userAgent string
	host                               string // as the request names it, or as a proxy in front says it was
	authorization, cookie              string
	contentType, body                  string
	status                             int           // 0 when it isn't known, and then neither is took
	took                               time.Duration // how long the app needed
	answer                             *exchangeAnswer
}

// newExchangeSeen takes from a request all the business check looks at. Call it before the app runs, which may read the form
// and change the headers. req is what the guard judged.
func newExchangeSeen(r *http.Request, req Request) exchangeSeen {
	s := exchangeSeen{ip: req.IP, method: req.Method, path: req.Path, query: req.Query, userAgent: req.UserAgent, authorization: r.Header.Get("Authorization"),
		host: r.Host, cookie: strings.Join(r.Header.Values("Cookie"), "; "), contentType: r.Header.Get("Content-Type"), body: req.Body}
	if told := r.Header.Get("X-Forwarded-Host"); told != "" {
		s.host = told
	}
	// A form that something before the guard has read: with its signs escaped again, or a & in a password would end it.
	if len(r.PostForm) > 0 {
		s.body, s.contentType = r.PostForm.Encode(), toldForm
	} else if r.MultipartForm != nil && len(r.MultipartForm.Value) > 0 {
		s.body, s.contentType = url.Values(r.MultipartForm.Value).Encode(), toldForm
	}
	for name := range r.PostForm {
		if toldStartsAsJSON(name) { // JSON that was read as a form was cut at every "&", also inside a password
			s.body = ""
		}
	}
	if toldTooLong(s.body) {
		s.body = toldLong // not kept while the app works
	}
	return s
}

// siteOf is the site's own address, as the visitor's request names it. Only a public name: never an IP address, a port or a
// name inside a network.
func siteOf(host string) string {
	name, _, _ := strings.Cut(toldStart(host, 300), ",")
	name = strings.TrimSuffix(sitePort.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), ""), ".")
	if len(name) > 253 || !siteName.MatchString(name) || siteInside.MatchString(name) {
		return ""
	}
	return name
}

var (
	sitePort   = regexp.MustCompile(`:[0-9]{1,5}$`)
	siteName   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$`)
	siteInside = regexp.MustCompile(`\.(local|localhost|internal|lan|home|corp|test|invalid|arpa)$`)
)

// exchangeTells says whether a request can say anything about how the app works.
func exchangeTells(method, path string) bool {
	return method != http.MethodOptions && !((method == http.MethodGet || method == http.MethodHead) && toldMatch(toldStatic, path))
}

func (key toldCoder) exchange(s exchangeSeen, at time.Time) exchange {
	signedIn, kind := s.authorization, "u"
	for _, c := range strings.Split(s.cookie, ";") {
		c = toldTrim(c)
		if name, _, _ := strings.Cut(c, "="); signedIn == "" && toldMatch(toldSession, name) {
			signedIn = c
		}
	}
	if signedIn == "" {
		signedIn, kind = s.ip+" "+s.userAgent, "v"
	}
	e := exchange{
		At: at.UTC().Format("2006-01-02T15:04:05.000Z"), Who: kind + key.code(signedIn), Method: toldStart(strings.ToUpper(s.method), 10), Path: key.safePath(s.path), Site: siteOf(s.host),
		Query: key.safeBody(toldStart(s.query, 4_000), toldForm), Sent: key.safeBody(s.body, s.contentType), Answered: key.safeBody(s.answer.text(), ""),
	}
	if s.status != 0 {
		ms := int64(math.Floor(float64(s.took)/float64(time.Millisecond) + 0.5))
		e.Status, e.Ms = s.status, &ms
	}
	return e
}

// exchangeAnswer keeps the first part of what the app answers, as it is written, when that may be JSON. A nil one keeps
// nothing.
type exchangeAnswer struct {
	head        []byte
	n           int
	contentType string
	encoding    string
	began       bool
	decided     bool // whether it may be JSON is known
	other       bool // it isn't
}

// open says whether it still wants to see what is written.
func (c *exchangeAnswer) open() bool { return c != nil && !c.other && c.n <= toldMaxSeen }

// begin reads what the app says its answer is. Call it just before the first of it is written: something further out may
// pack the answer, and says so in the same headers.
func (c *exchangeAnswer) begin(header http.Header) {
	if c == nil || c.began {
		return
	}
	c.began = true
	c.contentType = strings.ToLower(header.Get("Content-Type"))
	if c.encoding = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding"))), "x-"); c.encoding == "identity" {
		c.encoding = ""
	}
}

// keep copies what was just written: the app may use its bytes again.
func (c *exchangeAnswer) keep(b []byte) {
	if len(b) == 0 || !c.open() {
		return
	}
	c.n += len(b)
	c.head = append(c.head, b[:min(len(b), toldMaxSeen-len(c.head))]...)
	if !c.decided {
		c.decide()
	}
	if c.other || c.n > toldMaxSeen {
		c.head = nil // no use, or only counted from now on
	}
}

func (c *exchangeAnswer) decide() {
	start := strings.TrimLeftFunc(string(c.head[:min(len(c.head), 64)]), toldSpace)
	if c.encoding == "" {
		if start == "" || start == "\x1f" || !utf8.FullRuneInString(start) {
			return // too little to tell
		}
		if strings.HasPrefix(start, "\x1f\x8b") {
			c.encoding = "gzip"
		}
	}
	c.decided = true
	if c.encoding == "" {
		c.other = !toldStartsAsJSON(start)
	} else {
		// Go takes JSON for text/plain when the app doesn't say what it is.
		c.other = c.contentType != "" && !strings.Contains(c.contentType, "json") && !strings.HasPrefix(c.contentType, "text/plain")
	}
}

// readFrom is io.Copy that keeps what it needs of the start. The rest goes the fast way, if to has one.
func (c *exchangeAnswer) readFrom(to io.Writer, src io.Reader) (n int64, err error) {
	if c.open() {
		b := make([]byte, 32<<10)
		for c.open() {
			got, readErr := src.Read(b)
			if got > 0 {
				written, err := to.Write(b[:got])
				c.keep(b[:max(written, 0)])
				n += int64(written)
				if err != nil {
					return n, err
				}
				if written != got {
					return n, io.ErrShortWrite
				}
			}
			if readErr == io.EOF {
				return n, nil
			}
			if readErr != nil {
				return n, readErr
			}
		}
	}
	rest, err := io.Copy(to, src)
	return n + rest, err
}

// text is the answer when it is JSON, unpacked, or "long", or "". It takes some work, so it isn't for the request's own
// goroutine.
func (c *exchangeAnswer) text() string {
	switch {
	case c == nil || c.other || c.n == 0:
		return ""
	case c.n > toldMaxSeen:
		return toldLong
	}
	b := c.head
	if c.encoding != "" {
		b = unpack(b, c.encoding) // it stops at maxRead
	}
	if text := strings.TrimPrefix(string(b), "\ufeff"); toldStartsAsJSON(text) {
		return text
	}
	return ""
}

const (
	exchangesAMinute = 300 // from one running copy: enough to see how an app works, and never a load on it
	exchangesBatch   = 50
	exchangesWaiting = 100 // to be made safe
	exchangesPause   = 10 * time.Minute
)

// CloudExchangesURL is where the business check sends what it looks at. doxaURL is as in CloudRulesURL.
func CloudExchangesURL(doxaURL string) string { return cloudURL(doxaURL, "/api/ingest/exchanges") }

// Watcher is a Checker that hands the business check what it looks at. LiveGuard is one. Watching may give nil.
type Watcher interface {
	Checker
	Watching() *ExchangeSender
}

// ExchangeSender hands the business check its summaries of requests and answers, in batches in the background. The app
// never waits for it. What can't be sent is dropped, and nothing is kept.
type ExchangeSender struct {
	URL    string
	Client *http.Client

	key    string
	wanted func() bool
	now    func() time.Time
	every  time.Duration

	mu          sync.Mutex
	waiting     []exchangeQueued
	working     bool
	batch       []exchange
	full        [][]exchange // to be sent
	timer       *time.Timer
	minute      int64
	count       int
	pausedUntil time.Time

	making  sync.Mutex    // one summary at a time
	sending chan struct{} // one batch at a time
}

type exchangeQueued struct {
	exchangeSeen
	at time.Time
}

// NewExchangeSender sends to url (see CloudExchangesURL) with the app key as the bearer, while wanted says that the owner
// has the business check on.
func NewExchangeSender(url, key string, wanted func() bool) *ExchangeSender {
	return &ExchangeSender{URL: url, key: strings.TrimSpace(key), wanted: wanted, now: time.Now, every: 10 * time.Second, sending: make(chan struct{}, 1), Client: &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // the key goes nowhere else
	}}
}

// watches says whether to see this request: only then is its answer copied. A nil sender wants none.
func (s *ExchangeSender) watches(method, path string) bool {
	if s == nil || !s.wanted() || !exchangeTells(method, path) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.room(s.now())
}

// room says whether one more may be taken at this time. Call it with mu held.
func (s *ExchangeSender) room(t time.Time) bool {
	if minute := t.Unix() / 60; minute != s.minute {
		s.minute, s.count = minute, 0
	}
	return !t.Before(s.pausedUntil) && s.count < exchangesAMinute && len(s.waiting) < exchangesWaiting
}

// see takes a request whose answer is done. It only adds to a list.
func (s *ExchangeSender) see(x exchangeSeen) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.now()
	if !s.room(t) {
		return
	}
	s.count++
	s.waiting = append(s.waiting, exchangeQueued{x, t})
	if !s.working {
		s.working = true
		go s.work()
	}
}

// work makes what is waiting safe to send, until nothing is.
func (s *ExchangeSender) work() {
	s.making.Lock()
	defer s.making.Unlock()
	for {
		s.mu.Lock()
		if len(s.waiting) == 0 {
			s.waiting, s.working = nil, false
			s.mu.Unlock()
			return
		}
		x := s.waiting[0]
		s.waiting[0] = exchangeQueued{}
		s.waiting = s.waiting[1:]
		s.mu.Unlock()

		var e exchange
		if !exchangeQuietly(func() { e = toldCoder(s.key).exchange(x.exchangeSeen, x.at) }) {
			continue
		}
		s.mu.Lock()
		s.batch = append(s.batch, e)
		if len(s.batch) >= exchangesBatch {
			s.close()
			go s.send(context.Background())
		} else if s.timer == nil {
			s.timer = time.AfterFunc(s.every, func() {
				s.mu.Lock()
				s.close()
				s.mu.Unlock()
				s.send(context.Background())
			})
		}
		s.mu.Unlock()
	}
}

// close ends the batch, so that it is sent next. Call it with mu held.
func (s *ExchangeSender) close() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	if len(s.batch) > 0 {
		s.full = append(s.full, s.batch)
		s.batch = nil
	}
}

// send sends the batches that are full, and waits for one that is on its way.
func (s *ExchangeSender) send(ctx context.Context) {
	select {
	case s.sending <- struct{}{}:
		defer func() { <-s.sending }()
	case <-ctx.Done():
		return
	}
	for {
		s.mu.Lock()
		if s.now().Before(s.pausedUntil) {
			s.full = nil
		}
		if len(s.full) == 0 {
			s.mu.Unlock()
			return
		}
		batch := s.full[0]
		s.full = s.full[1:]
		s.mu.Unlock()
		if !s.post(ctx, batch) {
			s.mu.Lock()
			s.pausedUntil = s.now().Add(exchangesPause)
			s.mu.Unlock()
		}
	}
}

// post says whether all went well: also when the owner has switched it off meanwhile, and nothing was sent.
func (s *ExchangeSender) post(ctx context.Context, batch []exchange) (well bool) {
	exchangeQuietly(func() {
		if !s.wanted() {
			well = true
			return
		}
		body, err := json.Marshal(map[string][]exchange{"exchanges": batch})
		if err != nil {
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+s.key)
		res, err := s.Client.Do(req)
		if err != nil {
			return
		}
		_ = res.Body.Close()
		well = res.StatusCode/100 == 2
	})
	return well
}

// Flush sends what is waiting now, and returns when it is sent, dropped, or ctx is done. Call it when the app stops.
func (s *ExchangeSender) Flush(ctx context.Context) {
	if s == nil {
		return
	}
	s.work()
	s.mu.Lock()
	s.close()
	s.mu.Unlock()
	s.send(ctx)
}

// exchangeQuietly runs f, and says whether it got to its end: a fault here never reaches the app.
func exchangeQuietly(f func()) (ok bool) {
	defer func() { _ = recover() }()
	f()
	return true
}
