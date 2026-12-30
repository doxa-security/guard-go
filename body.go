package guard

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// What a request carries: a sign-in form, an order, a payment, a webhook. It is read inside the app itself and looked
// through for attacks, as in the main guard (src/guard/body.ts). Nothing of it is kept or sent but the short piece of
// text that gave an attack away, with secrets, numbers and email addresses hidden: see shown. The business check, while it is
// on, sends a summary without any of those: see exchange.go.
//
// People write freely in forms, so this has a list of its own, stricter than the one for addresses. And a match here
// refuses only that request, and never starts a ban: a payment company's webhook repeats what its customers typed, so
// banning its address over one of them would stop every payment.

const (
	maxRead = 1_048_576 // how much of a request is read before the app gets any of it; the rest: long.go
	maxText = 262_144   // how much of the text in that is looked through at once
)

// streamWait is how long an endless stream is read before what came so far is judged and the app gets its turn. In all,
// not since the last piece: live audio never pauses, and would be held back until there is 1 MB of it.
const streamWait = time.Second

// inBody names the attack in the text a request carries, or "". It is read as it came, without its JSON escapes, and as
// a form.
func (l patterns) inBody(text string) string { return l.bodyAttack(text).kind }

func (l patterns) bodyAttack(text string) found {
	var ways []string
	for _, way := range readings(text) {
		if way = fold(way); !slices.Contains(ways, way) {
			ways = append(ways, way)
		}
	}
	return firstFound(l.bodies, ways)
}

// readings are the ways an app may read what was sent: as it came, without its JSON escapes, and as a form.
func readings(text string) []string {
	raw := cut(text, maxText)
	plain := unescapeJSON(raw)
	return slices.Compact([]string{raw, plain, decodeAll(plain)})
}

// unescapeJSON undoes JSON's escapes, so an attack can't hide as \u003cscript. What isn't an escape stays as it is.
func unescapeJSON(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			out.WriteByte(s[i])
			continue
		}
		switch c := s[i+1]; c {
		case '"', '\\', '/':
			out.WriteByte(c)
			i++
			continue
		case 'b', 'f', 'n', 'r', 't', 'B', 'F', 'N', 'R', 'T':
			out.WriteByte(' ')
			i++
			continue
		case 'u', 'U':
			if i+5 < len(s) {
				if n, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
					out.WriteRune(rune(n))
					i += 5
					continue
				}
			}
		}
		out.WriteByte('\\')
	}
	return out.String()
}

var (
	multipartType = regexp.MustCompile(`(?i)^\s*multipart/`)
	boundary      = regexp.MustCompile(`(?i);\s*boundary=(?:"([^"'\\]{1,256})"|([^\s;"'\\,]{1,256}))\s*(?:;|$)`)
	multipartWord = regexp.MustCompile(`(?i)multipart`)
	pieceStart    = regexp.MustCompile(`[\r\n][ \t]{0,16}--`)
	boundaryWord  = regexp.MustCompile(`(?i)boundary`)
	boundaryAgain = regexp.MustCompile(`(?i)boundary[\s*=]`)
	charset       = regexp.MustCompile(`(?i)charset\s*=\s*"?([\w-]+)`)
	wideCharset   = regexp.MustCompile(`(?i)^utf-?16(le|be)?$`)
	textType      = regexp.MustCompile(`(?i)form-urlencoded|json|xml|text/`)
	wholeType     = regexp.MustCompile(`(?i)form-urlencoded|multipart|json|xml|text/`)
	streamType    = regexp.MustCompile(`(?i)ndjson|json-?(seq|l)|jsonl|grpc|connect\+|event-stream`)

	// Of a part of an upload.
	disposition      = regexp.MustCompile(`(?i)content-disposition`)
	fileName         = regexp.MustCompile(`(?i)filename`)
	plainDisposition = regexp.MustCompile(`(?i)^content-disposition:\s*[\w-]+\s*(;\s*([\w*-]+=("[^"\\]*"|[\w!#$%&*+.^\x60|~-]+)|filename\*=[\w!#$%&'*+.^\x60|~-]+)\s*)*$`)
	parameter        = regexp.MustCompile(`;\s*([\w*-]+)=("[^"]*"|[^\s;]+)`)
	goodName         = regexp.MustCompile(`^"?[^"]*[^\s"]`)
	goodCodedName    = regexp.MustCompile(`(?i)^utf-8'[\w-]*'(%[0-9a-f]{2}|[^%'"])+$`)
	typeWord         = regexp.MustCompile(`(?i)content-type`)
	plainType        = regexp.MustCompile(`(?i)^content-type:[ \t]*[\w.+-]+/[\w.+-]+[ \t]*(;|$)`)
	plainHead        = regexp.MustCompile(`^[\w-]+:[^\x00-\x08\x0a-\x1f]*(\r\n[\w-]+:[^\x00-\x08\x0a-\x1f]*)*$`)
	blankLine        = regexp.MustCompile(`\n\r?\n`)
	transferEncoding = regexp.MustCompile(`(?i)content-transfer-encoding\s*:\s*(base64|quoted-printable)`)
	codedField       = regexp.MustCompile(`(?i)name\*`)
	softBreak        = regexp.MustCompile(`=\r?\n`)
)

// endless says whether this may be a conversation, such as live audio, gRPC or lines of JSON, that never ends or waits
// for the app's answer. With a length it isn't one, and forms and JSON are read whole by the app too, so for those the
// guard waits.
func endless(contentType string, hasLength bool) bool {
	if hasLength || strings.TrimSpace(contentType) == "" {
		return false
	}
	return !wholeType.MatchString(contentType) || streamType.MatchString(contentType)
}

func binary(b []byte) bool {
	return slices.ContainsFunc(b[:min(len(b), 512)], func(c byte) bool { return c < 9 || c > 13 && c < 32 && c != 27 })
}

// bodyText is the text in the bytes of a request, or "" when it carries none, such as an image.
func bodyText(b []byte, contentType string) string {
	if multipartType.MatchString(contentType) {
		if boundary := clearBoundary(contentType); boundary != "" {
			text, sure := multipartText(b, boundary)
			if !sure {
				text = uploadFields(b, contentType) + text
			}
			return text
		}
		var inside strings.Builder
		for _, piece := range pieceStart.Split(string(b), -1) {
			if inside.Len() < maxText/2 {
				inside.Write(undone([]byte(piece)))
				inside.WriteString("&\n")
			}
		}
		text := uploadFields(b, contentType) + inside.String()[:min(inside.Len(), maxText/2)] + "\n"
		if binary(b) {
			return text + endFields(string(inDoubt(b)))
		}
		return text + endFields(bodyText(b, multipartWord.ReplaceAllString(contentType, "text")))
	}
	var wide []string
	if m := charset.FindStringSubmatch(contentType); m != nil {
		wide = wideCharset.FindStringSubmatch(m[1])
	}
	little, big := bytes.HasPrefix(b, []byte{0xff, 0xfe}), bytes.HasPrefix(b, []byte{0xfe, 0xff})
	if little || big || wide != nil {
		// The label may be a lie, and an app that doesn't look at it reads the text all the same: so both are judged.
		return wideText(b[:min(len(b), maxText)], big || !little && strings.EqualFold(wide[1], "be")) + apart + string(withoutZeros(b[:min(len(b), maxText/2)]))
	}
	// Judged by what it is, not only by what it says it is: many apps parse JSON whatever the content type.
	if binary(b) && !textType.MatchString(contentType) {
		return ""
	}
	return string(b[:min(len(b), maxText)])
}

// inDoubt is the text of what may be a field or a file. Files have zero bytes, and in a large one anything by chance.
func inDoubt(b []byte) []byte {
	if len(b) > 4_096 {
		return readable(b, 8)
	}
	return withoutZeros(b)
}

func withoutZeros(b []byte) []byte { return bytes.ReplaceAll(b, []byte{0}, nil) }

func wideText(b []byte, bigEndian bool) string {
	units := make([]uint16, len(b)/2)
	for i := range units {
		first, second := uint16(b[2*i]), uint16(b[2*i+1])
		if bigEndian {
			units[i] = first<<8 | second
		} else {
			units[i] = second<<8 | first
		}
	}
	return string(utf16.Decode(units))
}

// clearBoundary is the boundary of an upload, when every parser must read the same one from this content type.
func clearBoundary(contentType string) string {
	m := boundary.FindStringSubmatch(contentType)
	if m == nil {
		return ""
	}
	value, others := m[1]+m[2], strings.Replace(contentType, m[0], "", 1)
	// Browsers have the word in the value itself: ----WebKitFormBoundary...
	if boundaryAgain.MatchString(value) || boundaryWord.MatchString(others) {
		return ""
	}
	return value
}

// isFile says whether every parser must take a part with these headers for a file: one plain Content-Disposition with a
// file name, and one Content-Type. Some go by the first, some by the second; browsers send both.
func isFile(head []byte) bool {
	only := func(what *regexp.Regexp) (line []byte) {
		n := 0
		for _, l := range bytes.Split(head, []byte("\r\n")) {
			if what.Match(l) {
				line = l
				n++
			}
		}
		if n != 1 {
			return nil
		}
		return line
	}
	line := only(disposition)
	if len(line) > 1_024 || !plainDisposition.Match(line) || !plainType.Match(only(typeWord)) {
		return false
	}
	named := false
	for _, m := range parameter.FindAllSubmatch(line, -1) {
		key := strings.ToLower(string(m[1]))
		// A name that is blank, in pieces, or coded in a way that isn't valid or may come to nothing, is no name to some
		// parsers. And some don't know filename*, so it is not enough alone.
		switch {
		case !strings.HasPrefix(key, "filename"):
		case key == "filename" && goodName.Match(m[2]) && !bytes.Contains(m[2], []byte("=?")):
			named = true
		case key == "filename*" && goodCodedName.Match(m[2]):
		default:
			return false
		}
	}
	// Go's own parser has to find a name as well.
	_, value, _ := strings.Cut(string(line), ":")
	_, params, err := mime.ParseMediaType(value)
	return named && err == nil && params["filename"] != ""
}

// multipartText is the text of an upload, without what is inside its files: that is the app's to judge, since a document
// may show code. Parsers differ, and an attacker picks the one that suits, so only what all of them take for a file is
// left out. From the first thing on that isn't as browsers write it, they may not even agree on where a part begins: then
// nothing is. It also says whether it is sure: nothing was irregular, encoded or left in doubt.
func multipartText(b []byte, boundary string) (text string, sure bool) {
	mark, lineEnd := []byte("--"+boundary), []byte("\r\n")
	var out strings.Builder
	add := func(text []byte) {
		out.Write(text[:min(len(text), maxText)])
		out.WriteByte('\n')
	}
	// A field ends with & as in a plain form: an attack may be one only at the end of a field.
	addField := func(text []byte) {
		out.Write(text[:min(len(text), maxText)])
		out.WriteString("&\n")
	}
	before, regular := lineEnd, true
	sure = true
	rest, more := b, true
	for i := 0; more && out.Len() <= maxText; i++ {
		var part []byte
		part, rest, more = bytes.Cut(rest, mark)
		if i > 0 && string(bytes.TrimSpace(part)) == "--" {
			// The end: after a field that ends in a quote it would look like an SQL comment.
			regular = regular && !more
			continue
		}
		var head, value []byte
		if all, v, ok := bytes.Cut(part, []byte("\r\n\r\n")); ok {
			_, head, _ = bytes.Cut(all, lineEnd)
			value = v
		}
		if i == 0 {
			regular = len(part) == 0 || bytes.Equal(part, lineEnd)
		} else {
			regular = regular && bytes.HasSuffix(before, lineEnd) && bytes.HasPrefix(part, lineEnd) && plainHead.Match(head)
		}
		if len(part) > 0 {
			before = part
		}
		sure = sure && regular
		named := disposition.Match(head)
		if regular && named && isFile(head) {
			add(head)
			continue
		}
		if text := undone(part); len(text) > 0 {
			sure = false
			addField(text) // first, so that a long part can't push it past the end
		}
		// Go's own parser puts a name together again that comes in pieces or in code: name*0="_met"; name*1="hod".
		sure = sure && !codedField.Match(head)
		switch {
		case named && fileName.Match(head) && binary(value):
			// It may be a file after all, such as one named my \"best\" photo.png: those have zero bytes, and by chance anything.
			sure = false
			add(head)
			addField(inDoubt(value))
		case named:
			addField(part)
		case binary(part) && regular:
			add(readable(part, 12)) // such as a picture beside its description
		case binary(part):
			addField(inDoubt(part))
		default:
			addField(withoutZeros(part))
		}
	}
	return out.String()[:min(out.Len(), maxText)], sure
}

// endFields ends each field of an upload whose boundary isn't clear as in a plain form: an attack may be one only there.
func endFields(text string) string { return pieceStart.ReplaceAllString(text, "&\n--") }

// uploadFields is what Go's own parser takes for the fields of an upload: most apps read them with it, so of an odd upload
// that is judged too, however it is written.
func uploadFields(b []byte, contentType string) string {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil || params["boundary"] == "" {
		return ""
	}
	var out strings.Builder
	for parts := multipart.NewReader(bytes.NewReader(b), params["boundary"]); out.Len() < maxText/2; {
		part, err := parts.NextPart()
		if err != nil {
			break
		}
		if part.FileName() == "" {
			if strings.EqualFold(part.FormName(), "_method") { // a field that asks for another method is found by its name
				out.WriteString("_method=")
			}
			_, _ = io.Copy(&out, io.LimitReader(part, int64(maxText/2-out.Len())))
			out.WriteString("&\n")
		}
	}
	return out.String()
}

// undone is what a part says is encoded, as text. Some parsers let its headers end with bare line ends, Go's too.
func undone(part []byte) []byte {
	strict, loose := bytes.Index(part, []byte("\r\n\r\n"))+4, 0
	if m := blankLine.FindIndex(part); m != nil {
		loose = m[1]
	}
	var out []byte
	if strict >= 4 {
		out = unwrapped(part[:strict], part[strict:])
	}
	if loose > 0 && loose != strict {
		out = append(append(out, '\n'), unwrapped(part[:loose], part[loose:])...)
	}
	return out
}

// unwrapped is a field sent as base64 or quoted-printable, which some parsers undo: Go's own does the second.
func unwrapped(head, value []byte) []byte {
	how := transferEncoding.FindSubmatch(head)
	if how == nil {
		return nil
	}
	value = value[:min(len(value), maxText/2)]
	var out []byte
	if bytes.Contains(bytes.ToLower(head), []byte("method")) { // a field that asks for another method is found by its name
		out = []byte("_method=")
	}
	if bytes.EqualFold(how[1], []byte("base64")) {
		plain := base64Letters(value)
		if len(plain)%4 == 1 {
			plain = plain[:len(plain)-1]
		}
		text, _ := base64.RawStdEncoding.DecodeString(string(plain))
		out = append(out, text...)
		if first, _, more := bytes.Cut(value, []byte("=")); more { // some parsers stop there, others read on
			out = append(append(out, "&\n"...), unwrapped(head, first)...)
		}
		return out
	}
	return append(out, unquoted(value)...)
}

func base64Letters(b []byte) []byte {
	return bytes.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '/' {
			return r
		}
		return -1
	}, b)
}

// unquoted undoes quoted-printable.
func unquoted(value []byte) []byte {
	value = softBreak.ReplaceAll(value, nil)
	out := make([]byte, 0, len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '=' && i+2 < len(value) && isHex(value[i+1]) && isHex(value[i+2]) {
			out = append(out, unhex(value[i+1])<<4|unhex(value[i+2]))
			i += 2
		} else {
			out = append(out, value[i])
		}
	}
	return out
}

// unpack undoes what was sent compressed, up to maxRead. It gives what it could: nothing when it isn't packed the way it
// says, or in a way the standard library can't undo.
func unpack(b []byte, encoding string) []byte {
	var from io.Reader
	var err error
	switch encoding {
	case "gzip":
		from, err = gzip.NewReader(bytes.NewReader(b))
	case "deflate":
		from, err = zlib.NewReader(bytes.NewReader(b))
	default:
		return nil
	}
	if err != nil {
		return nil
	}
	plain, _ := io.ReadAll(io.LimitReader(from, maxRead)) // cut short: what did arrive is still judged
	return plain
}

// readable is the stretches of plain text in these bytes that are at least this long. Packed bytes have next to none.
func readable(b []byte, shortest int) []byte {
	var out []byte
	start := 0
	for i := 0; i <= len(b) && len(out) <= maxText; i++ {
		if i < len(b) && (b[i] == '\t' || b[i] == '\n' || b[i] == '\r' || b[i] >= 0x20 && b[i] <= 0x7e) {
			continue
		}
		if i-start >= shortest {
			out = append(append(out, b[start:i]...), '\n')
		}
		start = i + 1
	}
	return out
}

// apart goes between two readings of the same request: its end followed by its start must not read as an attack, as "or" before "1=1" does.
const apart = "\nx\n"

// textOf is the text of a request that may be compressed. Some apps unpack it and others ignore that it says so, so it is
// judged both ways: unpacked, and the readable stretches of it as it came.
func textOf(b []byte, contentType, encoding string) string {
	if encoding = packing(encoding); encoding == "" {
		return bodyText(b, contentType)
	}
	asItCame := string(readable(b, 12))
	unpacked := cut(bodyText(unpack(b, encoding), contentType), maxText-min(len(asItCame), maxText/4))
	if unpacked == "" || asItCame == "" {
		return unpacked + asItCame
	}
	return unpacked + apart + asItCame
}

// packing is the way a request says it is compressed, or "".
func packing(encoding string) string {
	encoding = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(encoding)), "x-")
	if encoding == "identity" {
		return ""
	}
	return encoding
}

// requestBody is what a request carries, as text. The app still gets every byte.
func requestBody(r *http.Request) string {
	b := peek(r)
	if b == nil || len(b.head) == 0 {
		return parsedForm(r)
	}
	return textOf(b.head, r.Header.Get("Content-Type"), r.Header.Get("Content-Encoding"))
}

// parsedForm is the start of the form something before the guard has read already.
func parsedForm(r *http.Request) string {
	var out strings.Builder
	eachField(r, func(text string) bool {
		out.WriteString(cut(text, maxText))
		return out.Len() < maxText
	})
	return out.String()
}

// eachField goes through the form something before the guard has read already, until f says to stop.
func eachField(r *http.Request, f func(text string) bool) {
	each := func(values map[string][]string) bool {
		for name, list := range values {
			for _, v := range list {
				if !f(name + "=" + v + "&") {
					return false
				}
			}
		}
		return true
	}
	if !each(r.PostForm) || r.MultipartForm == nil || !each(r.MultipartForm.Value) {
		return
	}
	for _, files := range r.MultipartForm.File {
		for _, file := range files {
			if !f(file.Header.Get("Content-Disposition") + "\n") {
				return
			}
		}
	}
}

// peek reads what is coming, up to maxRead, and leaves the request with a body that gives it again and then the rest.
func peek(r *http.Request) *readAgain {
	// CONNECT opens a tunnel: what follows is not a request's.
	if r.Body == nil || r.Body == http.NoBody || r.Method == http.MethodConnect {
		return nil
	}
	back := &readAgain{rest: r.Body}
	if endless(r.Header.Get("Content-Type"), r.ContentLength > 0) {
		back.readFor(streamWait)
	} else {
		func() {
			defer func() {
				if recover() != nil {
					back.err = errRead
				}
			}()
			back.head, back.err = io.ReadAll(io.LimitReader(back.rest, maxRead))
		}()
	}
	r.Body = back
	return back
}

var errRead = errors.New("doxa guard: the request's body could not be read")

// readAgain is a request's body of which the guard has read the start.
type readAgain struct {
	rest io.ReadCloser

	mu      sync.Mutex
	head    []byte
	err     error        // what reading it ended with, after head
	pending chan oneRead // a read still going on, whose bytes come after head
}

type oneRead struct {
	b   []byte
	err error
}

// readFor reads for at most this long. A read can't be stopped, so one that is still waiting then is left for the app to
// take over.
func (a *readAgain) readFor(limit time.Duration) {
	late := time.NewTimer(limit)
	defer late.Stop()
	for a.err == nil && len(a.head) < maxRead {
		got := make(chan oneRead, 1)
		go func() {
			one := oneRead{err: errRead}
			defer func() {
				_ = recover() // here it would end the whole app
				got <- one
			}()
			b := make([]byte, 32<<10)
			n, err := a.rest.Read(b)
			one = oneRead{b[:n], err}
		}()
		select {
		case one := <-got:
			a.head, a.err = append(a.head, one.b...), one.err
		case <-late.C:
			a.pending = got
			return
		}
	}
}

func (a *readAgain) Read(p []byte) (int, error) {
	a.mu.Lock()
	if waiting := a.pending; waiting != nil && len(a.head) == 0 {
		a.mu.Unlock() // so that Close can go on meanwhile
		one := <-waiting
		a.mu.Lock()
		if a.pending == waiting {
			a.pending, a.head, a.err = nil, one.b, one.err
		}
	}
	if len(a.head) > 0 {
		defer a.mu.Unlock()
		n := copy(p, a.head)
		if a.head = a.head[n:]; len(a.head) == 0 {
			a.head = nil
		}
		return n, nil
	}
	err := a.err
	a.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return a.rest.Read(p)
}

// Close closes the real body, which then answers any further Read.
func (a *readAgain) Close() error {
	a.mu.Lock()
	a.head, a.err, a.pending = nil, nil, nil
	a.mu.Unlock()
	return a.rest.Close()
}
