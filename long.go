package guard

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Requests of any length, as in the main guard (src/guard/long.ts). The first maxRead of one is judged before the app gets
// anything (body.go), which is all there is to nearly every request. What comes after it is looked through as the app reads
// it, a stretch at a time, and the app gets a stretch only when nothing was found in it. So an attack at the far end of a
// large request never arrives whole, and a large upload is never held in memory. Past the app's own limit (SizeLimit), a
// request is refused or let go.

const (
	step    = 65_536 // how much is looked through at a time
	overlap = 4_096  // how much of the text before it is looked at again: an attack may lie across two
	short   = 65_536 // what fits in this was looked through whole before
	maxHead = 16_384 // how long a part's headers may be
	// linger is how long a visitor who was refused may go on sending: one who is cut off at once may never see the answer.
	linger = time.Second
)

// Follower is a Checker that can also judge how long a request is, and what comes after the start of it. Guard and LiveGuard
// can.
type Follower interface {
	Checker
	Follow(Request) *Following
}

// Following judges one request beyond its start. The middleware uses it.
type Following struct {
	guard       *Guard
	req         Request
	watch       bool
	found, over atomic.Bool
}

// Follow is for a request's size, and for what is in a long one.
func (g *Guard) Follow(req Request) *Following {
	req.Body, req.Method = "", strings.ToUpper(req.Method)
	return &Following{guard: g, req: req}
}

// OnlyWatch makes it report what it finds, whatever the guard's mode.
func (f *Following) OnlyWatch() { f.watch = true }

func (f *Following) limit() int64 { return int64(f.guard.size.MaxMB) << 20 }

// refuses says whether a request over the limit is refused.
func (f *Following) refuses() bool {
	return !f.watch && f.guard.cfg.Mode == "enforce" && f.guard.size.Over == "block"
}

// failOpen ends a call that panicked as if nothing was found.
func (f *Following) failOpen(d **Decision) {
	if recover() != nil {
		*d = nil
		f.guard.stats.errors.Add(1)
	}
}

// size is told how many bytes there were so far. It answers once, when they are too many.
func (f *Following) size(bytes int64) (d *Decision) {
	defer f.failOpen(&d)
	if bytes <= f.limit() || f.over.Swap(true) {
		return nil
	}
	detail := fmt.Sprintf("too_large; over the limit of %d MB", f.guard.size.MaxMB)
	got := f.guard.caught(sizeRule, Decision{Block: true, Status: http.StatusRequestEntityTooLarge}, detail, false, f.watch || f.guard.size.Over == "report", f.req)
	return &got
}

// text is given the next stretch of the text. It answers once, when there is an attack in it.
func (f *Following) text(text string) (d *Decision) {
	defer f.failOpen(&d)
	if f.found.Load() {
		return nil // one event for each request
	}
	ip, ok := parseIP(f.req.IP)
	skip := f.guard.skipped(ip, ok, f.req.Path)
	for _, r := range f.guard.cfg.Rules {
		t := f.guard.trackers[r.ID]
		if t == nil {
			continue
		}
		if v := t.onBody(text, skip); v.block {
			f.found.Store(true)
			got := f.guard.caught(r, Decision{Block: true, Status: http.StatusForbidden, matched: v.matched}, v.detail, false, f.watch, f.req)
			return &got
		}
	}
	return nil
}

type look func(text string) *Decision

// joined joins stretches of text for the patterns. The x keeps a pattern from taking a cut for the start or the end.
type joined struct {
	look   look
	before string
	any    bool
}

func (j *joined) add(text string) *Decision {
	for len(text) > 0 {
		part, start := text[:min(len(text), step)], "" // text that was undone can be longer than what is looked at in one go
		if j.any {
			start = "x" + j.before
		}
		text = text[len(part):]
		d := j.look(start + part + "x")
		j.before, j.any = lastOf(j.before+part, overlap), true
		if d != nil {
			return d
		}
	}
	return nil
}

func (j *joined) end() *Decision {
	if !j.any {
		return nil
	}
	return j.look("x" + j.before)
}

// lastOf is the last n characters.
func lastOf(s string, n int) string {
	at := len(s)
	for ; n > 0 && at > 0; n-- {
		_, size := utf8.DecodeLastRuneInString(s[:at])
		at -= size
	}
	return s[at:]
}

// lap gives each stretch of bytes together with the end of the one before it.
type lap struct{ before []byte }

func (l *lap) add(b []byte) []byte {
	all := append(l.before[:len(l.before):len(l.before)], b...)
	l.before = bytes.Clone(all[max(0, len(all)-overlap):])
	return all
}

// doubtful is the text of what may be a field or a file and comes in stretches. What it looks at again is set apart.
type doubtful struct{ lap }

func (d *doubtful) add(b []byte) []byte { return append([]byte("x\n"), inDoubt(d.lap.add(b))...) }

// encoded undoes base64 or quoted-printable that comes in stretches.
type encoded struct {
	lap
	base64 bool
}

func (e *encoded) add(b []byte, ends bool) (out []byte) {
	all := e.lap.add(b)
	put := func(text []byte) {
		if binary(text) {
			text = inDoubt(text)
		}
		out = append(append(append(out, "x"...), text...), map[bool]string{true: "&\n", false: "x\n"}[ends]...)
	}
	if !e.base64 {
		put(unquoted(all))
		return out
	}
	letters := base64Letters(all)
	for from := 0; from < min(4, len(letters)); from++ { // where a group of four begins isn't known here
		text, _ := base64.RawStdEncoding.DecodeString(string(letters[from : from+(len(letters)-from)&^3]))
		put(text)
	}
	return out
}

// upload is the text of an upload that comes in stretches, without what is inside its files. The rules are those of
// multipartText.
type upload struct {
	mark      []byte
	odd       bool // the boundary isn't clear, so nothing is taken for a file
	text      []byte
	part      int
	going     bool // the headers of this part were read
	afterLine bool
	regular   bool
	file      bool
	doubt     *doubtful
	code      *encoded
}

func newUpload(boundary string, odd bool) *upload {
	return &upload{mark: []byte("--" + boundary), odd: odd, afterLine: true, regular: true}
}

// add gives the text of the next stretch, and apart from it what was encoded in it.
func (u *upload) add(b []byte, last bool) (out, undone []byte) {
	lineEnd := []byte("\r\n")
	u.text = append(u.text, b...)
	for {
		at := bytes.Index(u.text, u.mark)
		if !u.going {
			part := u.text
			if at >= 0 {
				part = u.text[:at]
			}
			end := bytes.Index(part, []byte("\r\n\r\n"))
			if end < 0 && at < 0 && !last && len(part) < maxHead {
				return out, undone // the headers aren't all here yet
			}
			var head []byte
			value := part
			if end >= 0 {
				_, head, _ = bytes.Cut(part[:end], lineEnd)
				value = part[end+4:]
			}
			if u.part == 0 {
				u.regular = !u.odd && (len(part) == 0 || bytes.Equal(part, lineEnd))
			} else {
				u.regular = u.regular && u.afterLine && bytes.HasPrefix(part, lineEnd) && plainHead.Match(head)
			}
			u.file = u.part > 0 && u.regular && isFile(head)
			u.doubt, u.code = nil, nil
			if !u.file && binary(value) {
				u.doubt = &doubtful{}
			}
			if how := transferEncoding.FindSubmatch(part[:min(len(part), maxHead)]); how != nil && !u.file {
				u.code = &encoded{base64: bytes.EqualFold(how[1], []byte("base64"))}
			}
			if u.file {
				out = append(append(out, head...), '\n')
			}
			u.going = true
		}
		to, ends := at, at >= 0 || last
		if at < 0 {
			if to = len(u.text); !last { // the mark may have begun, after a line end
				to = max(0, to-len(u.mark)-2)
			}
		}
		if piece := u.text[:to]; !u.file {
			field := piece
			if ends {
				field = bytes.TrimSuffix(piece, lineEnd)
			}
			if u.doubt != nil {
				field = u.doubt.add(field)
			}
			out = append(out, field...)
			if ends { // a field ends as in any form: one that ends in a quote, before the -- of the mark, would look like SQL
				out = append(out, "&\n"...)
			}
			if u.code != nil {
				undone = append(undone, u.code.add(piece, ends)...)
			}
		}
		if at < 0 {
			u.text = append(u.text[:0], u.text[to:]...)
			return out, undone
		}
		if to > 0 {
			u.afterLine = bytes.HasSuffix(u.text[:to], lineEnd)
		}
		u.text = u.text[to+len(u.mark):]
		u.part++
		u.going = false
	}
}

// looker looks through a request a stretch at a time.
type looker interface {
	add([]byte) *Decision // at most step
	end() *Decision
	idle() bool // nothing in it is text, such as a video
	stop()      // nobody waits for it any more
}

func newLooker(contentType, encoding string, f *Following) looker {
	if how := packing(encoding); how != "" {
		return newCompressed(contentType, how, f)
	}
	return &stretches{contentType: contentType, text: joined{look: f.text}}
}

type stretches struct {
	contentType string
	known       bool
	read        func(b []byte, last bool) (text, undone []byte) // nil for what holds no text
	text        joined
}

var wideStart = regexp.MustCompile(`(?i)^utf-?(16|32)`)

// choose finds how to read the text, going by the type and the first bytes as bodyText does.
func (s *stretches) choose(first []byte) {
	s.known = true
	s.read = func(b []byte, _ bool) ([]byte, []byte) { return b, nil }
	if multipartType.MatchString(s.contentType) {
		if boundary := clearBoundary(s.contentType); boundary != "" {
			s.read = newUpload(boundary, false).add
			return
		}
		real := s.text.look
		s.text.look = func(text string) *Decision { return real(endFields(text)) }
		// Go's own parser may still find one, and undoes what is encoded.
		if _, params, err := mime.ParseMediaType(s.contentType); err == nil && params["boundary"] != "" {
			s.read = newUpload(params["boundary"], true).add
			return
		}
		doubt := &doubtful{}
		s.read = func(b []byte, _ bool) ([]byte, []byte) {
			if binary(b) {
				return doubt.add(b), nil
			}
			doubt.lap.add(b)
			return b, nil
		}
		return
	}
	label := ""
	if m := charset.FindStringSubmatch(s.contentType); m != nil {
		label = m[1]
	}
	switch {
	// The attacks themselves are plain characters, which in these have zeros between them.
	case bytes.HasPrefix(first, []byte{0xff, 0xfe}), bytes.HasPrefix(first, []byte{0xfe, 0xff}), wideStart.MatchString(label):
		s.read = func(b []byte, _ bool) ([]byte, []byte) { return withoutZeros(b), nil }
	case bodyText(first[:min(len(first), 512)], s.contentType) == "":
		s.read = nil
	}
}

func (s *stretches) add(b []byte) *Decision {
	if len(b) == 0 {
		return nil
	}
	if !s.known {
		s.choose(b)
	}
	if s.read == nil {
		return nil
	}
	return s.next(b, false)
}

func (s *stretches) next(b []byte, last bool) *Decision {
	text, undone := s.read(b, last)
	if d := s.text.add(string(text)); d != nil {
		return d
	}
	return (&joined{look: s.text.look}).add(string(undone))
}

func (s *stretches) end() *Decision {
	if s.read == nil {
		return nil
	}
	if d := s.next(nil, true); d != nil {
		return d
	}
	return s.text.end()
}

func (s *stretches) idle() bool { return s.known && s.read == nil }
func (s *stretches) stop()      {}

// compressed judges a compressed request both ways, as in textOf: the readable stretches of it as it came, and unpacked. The
// standard library unpacks by reading, so that goes on beside it, only while add or end waits.
type compressed struct {
	raw      lap
	asItCame joined
	follow   *Following
	inside   looker
	how      string

	b      []byte
	gives  chan []byte   // the next stretch, or closed: that was all
	wants  chan struct{} // it has used all it was given, or closed: it is done
	quit   chan struct{}
	once   sync.Once
	done   bool      // add and end no longer wait for it
	caught *Decision // written before wants says so
}

func newCompressed(contentType, how string, f *Following) *compressed {
	p := &compressed{asItCame: joined{look: f.text}, follow: f, how: how, quit: make(chan struct{})}
	if how != "gzip" && how != "deflate" {
		p.done = true // the standard library can't undo it
		return p
	}
	p.inside = newLooker(contentType, "", f)
	p.gives, p.wants = make(chan []byte), make(chan struct{})
	go p.unpack()
	p.wait()
	return p
}

func (p *compressed) wait() {
	select {
	case _, more := <-p.wants:
		p.done = !more
	case <-p.quit:
		p.done = true
	}
}

// Read gives the unpacking what add was given.
func (p *compressed) Read(to []byte) (int, error) {
	if len(p.b) == 0 {
		select {
		case p.wants <- struct{}{}:
		case <-p.quit:
			return 0, io.EOF
		}
		select {
		case p.b = <-p.gives:
		case <-p.quit:
		}
		if len(p.b) == 0 {
			return 0, io.EOF
		}
	}
	n := copy(to, p.b)
	p.b = p.b[n:]
	return n, nil
}

func (p *compressed) unpack() {
	defer close(p.wants)
	defer func() { _ = recover() }() // here it would end the whole app
	var from io.Reader
	var err error
	if p.how == "gzip" {
		from, err = gzip.NewReader(p)
	} else {
		from, err = zlib.NewReader(p)
	}
	if err != nil {
		return // not packed the way it says
	}
	limit, all := p.follow.limit(), int64(0)
	for b := make([]byte, step); err == nil && all <= limit; {
		var n int
		n, err = from.Read(b) // whatever there is: an app gets no more out of it than this
		select {
		case <-p.quit:
			return
		default:
		}
		// A few bytes can unpack to more than the app could ever hold, so what is inside counts as well.
		if d := p.follow.size(all + int64(n)); d != nil {
			if p.caught = d; d.Block {
				return
			}
		}
		if d := p.inside.add(b[:min(int64(n), limit-all)]); d != nil {
			p.caught = d
			return
		}
		all += int64(n)
	}
	if d := p.inside.end(); d != nil {
		p.caught = d
	}
}

func (p *compressed) add(b []byte) *Decision {
	if len(b) == 0 {
		return nil
	}
	if !p.done {
		select {
		case p.gives <- b:
			p.wait()
		case <-p.quit:
			p.done = true
		}
	}
	return p.either(p.asItCame.add("x\n" + string(readable(p.raw.add(b), 12))))
}

func (p *compressed) end() *Decision {
	for closed := false; !p.done; closed = true {
		if !closed {
			close(p.gives)
		}
		p.wait()
	}
	return p.either(p.asItCame.end())
}

// either is what was found in it: a reason to refuse it first.
func (p *compressed) either(d *Decision) *Decision {
	if p.done && p.caught != nil && (d == nil || p.caught.Block) {
		return p.caught
	}
	return d
}

func (p *compressed) idle() bool { return false }
func (p *compressed) stop()      { p.once.Do(func() { close(p.quit) }) }

// judge decides on a request by what is known before the app gets any of it. What still comes then is judged as the app
// reads it, by the body it also returns. It puts the text it judged in req.Body.
func judge(c Checker, r *http.Request, req *Request) (Decision, *longBody) {
	var f *Following
	if can, ok := c.(Follower); ok {
		f = can.Follow(*req)
	}
	if f == nil {
		req.Body = requestBody(r)
		return c.CheckRequest(*req), nil
	}
	length := r.ContentLength
	if r.Method == http.MethodConnect {
		length = 0
	}
	if f.refuses() && length > f.limit() { // before any of it is read
		d := c.CheckRequest(*req)
		if !d.Block {
			if over := f.size(length); over != nil {
				d = *over
			}
		}
		return d, nil
	}
	back := peek(r)
	if back == nil || len(back.head) == 0 {
		return judgeParsed(c, r, req, f, length), nil
	}
	head, contentType, encoding := back.head, r.Header.Get("Content-Type"), r.Header.Get("Content-Encoding")
	ended := back.err != nil || length > 0 && int64(len(head)) >= length
	req.Body = textOf(head, contentType, encoding)
	d := c.CheckRequest(*req)
	if d.Block || ended && len(head) <= short && packing(encoding) == "" {
		return d, nil
	}
	b := &longBody{follow: f, rest: back, limit: f.limit()}
	if d.Event == nil && d.Allowed == "" { // one event for each request, and of what the owner trusts only the size counts
		b.look = newLooker(contentType, encoding, f)
		b.whole = b.look
	}
	kept := false
	defer func() {
		if !kept {
			b.stop()
		}
	}()
	if over := f.size(max(length, int64(len(head)))); over != nil {
		if over.Block {
			return *over, nil
		}
		d = *over
	}
	if found := b.judge(head, ended); found != nil {
		return *found, nil
	}
	if late := b.late.Load(); late != nil {
		d = *late
	}
	if ended {
		return d, nil
	}
	b.free = len(head)
	b.atOnce = endless(contentType, length > 0)
	r.Body = b
	kept = true
	return d, b
}

// judgeParsed is for a request without anything to read, or whose form something before the guard has read already.
func judgeParsed(c Checker, r *http.Request, req *Request, f *Following, length int64) Decision {
	req.Body = parsedForm(r)
	d := c.CheckRequest(*req)
	if d.Block {
		return d
	}
	done := d.Event != nil || d.Allowed != ""
	if over := f.size(length); over != nil {
		if d = *over; d.Block {
			return d
		}
	}
	if done || len(req.Body) < maxText {
		return d
	}
	var found *Decision
	var waiting strings.Builder
	all, seen := joined{look: f.text}, int64(0)
	eachField(r, func(text string) bool {
		waiting.WriteString(text)
		if seen += int64(len(text)); waiting.Len() >= step {
			found = all.add(waiting.String())
			waiting.Reset()
		}
		return found == nil && seen <= f.limit()
	})
	if found == nil {
		if found = all.add(waiting.String()); found == nil {
			found = all.end()
		}
	}
	if found != nil {
		return *found
	}
	return d
}

// longBody is the body of a request of which the start was judged. It gives that first, and what comes after it only once it
// was looked through.
type longBody struct {
	rest   io.ReadCloser
	follow *Following
	limit  int64
	look   looker // nil: nothing is looked through any more
	whole  looker // the same, for as long as the request lasts
	atOnce bool   // pass on every bit as it comes: a conversation waits for it

	mu     sync.Mutex // for Read; Close does not wait for it
	closed atomic.Bool
	free   int   // how much of what comes was judged already
	n      int64 // how much there was so far
	space  []byte
	ready  []byte // in space
	err    error  // after ready

	late atomic.Pointer[Decision] // what was found since the app began
}

func (b *longBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.ready) == 0 && b.err == nil && len(p) > 0 {
		if b.closed.Load() {
			break
		}
		if b.free > 0 {
			n, err := b.rest.Read(p[:min(len(p), b.free)])
			b.free -= n
			return n, err
		}
		if b.look == nil {
			n, err := b.rest.Read(p)
			if b.judge(p[:max(n, 0)], false) != nil {
				clear(p[:n])
				b.err = io.ErrUnexpectedEOF
				return 0, b.err
			}
			return n, err
		}
		b.fill()
	}
	if b.closed.Load() {
		return b.rest.Read(p) // which says so
	}
	if len(b.ready) > 0 {
		n := copy(p, b.ready)
		b.ready = b.ready[n:]
		return n, nil
	}
	return 0, b.err
}

// fill reads the next stretch and has it judged.
func (b *longBody) fill() {
	if b.space == nil {
		b.space = make([]byte, step)
	}
	part, n, err := b.space, 0, error(nil)
	for n < len(part) && err == nil && (n == 0 || !b.atOnce) {
		var more int
		more, err = b.rest.Read(part[n:])
		n += more
	}
	if b.judge(part[:n], err != nil) != nil {
		part, n, err = nil, 0, io.ErrUnexpectedEOF // to the app it looks as if the visitor had left
	}
	b.ready, b.err = part[:n], err
}

// judge looks through the next stretch, and answers when the request is refused. A fault in it lets everything through.
func (b *longBody) judge(part []byte, last bool) (refused *Decision) {
	defer func() {
		if recover() != nil {
			b.stop()
			b.look, refused = nil, nil
		}
	}()
	b.n += int64(len(part))
	if d := b.follow.size(b.n); d != nil {
		b.late.Store(d)
		if d.Block {
			b.stop()
			return d
		}
	}
	if b.look == nil {
		return nil
	}
	if over := b.n - b.limit; over > 0 {
		part, last = part[:max(0, int64(len(part))-over)], true
	}
	var d *Decision
	for ; len(part) > 0 && d == nil && !b.look.idle(); part = part[min(len(part), step):] {
		d = b.look.add(part[:min(len(part), step)])
	}
	if d == nil && last {
		d = b.look.end()
	}
	if d != nil {
		b.late.Store(d)
	}
	if d != nil || last || b.look.idle() {
		b.stop()
		b.look = nil
	}
	if d != nil && d.Block {
		return d
	}
	return nil
}

// stop ends the looking. The middleware calls it when the app is done.
func (b *longBody) stop() {
	if b.whole != nil {
		b.whole.stop()
	}
}

// Close closes the real body, which then answers any further Read.
func (b *longBody) Close() error {
	b.closed.Store(true)
	return b.rest.Close()
}

// turnAway answers with the block page a visitor who may still be sending.
func turnAway(w http.ResponseWriter, r *http.Request, d Decision) {
	conn := http.NewResponseController(w)
	if !sending(r) {
		writeBlock(w, d)
		return
	}
	if r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(BlockPage(d.Status))))
	_ = conn.EnableFullDuplex() // or the server would first wait for more of the request
	writeBlock(w, d)
	_ = conn.Flush()
}

// sending says whether more of a request than was read may still come.
func sending(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.Method != http.MethodConnect && (r.ContentLength < 0 || r.ContentLength > maxRead)
}

// letFinish reads on for a moment after a refusal, without looking at it.
func letFinish(w http.ResponseWriter, r *http.Request, rest io.Reader) {
	if !sending(r) || r.ProtoMajor != 1 {
		return
	}
	end := time.Now().Add(linger)
	if http.NewResponseController(w).SetReadDeadline(end) != nil {
		return
	}
	b := make([]byte, 32<<10)
	for time.Now().Before(end) {
		if _, err := rest.Read(b); err != nil {
			return
		}
	}
}

// refused writes the block page in place of what the app wants to answer, when the request turned out bad after the app had
// begun to read it and before it had begun to answer. From then on nothing of the app's goes out.
func (a *answer) refused() bool {
	if a.paged || a.long == nil {
		return a.paged
	}
	d := a.long.late.Load()
	if d == nil || !d.Block || a.status != 0 || a.hijacked {
		return false
	}
	a.paged, a.status, a.bytes = true, d.Status, int64(len(BlockPage(d.Status)))
	h := a.ResponseWriter.Header()
	clear(h) // the app may have set how long its own answer is
	maps.Copy(h, a.headers)
	turnAway(a.ResponseWriter, a.r, *d)
	return true
}
