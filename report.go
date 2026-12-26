package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	reportEvery = 5 * time.Second
	reportBatch = 500   // events in one request
	reportQueue = 5_000 // events kept while Doxa cannot be reached
	warnEvery   = time.Minute
)

// Reporter sends what the guard caught to Doxa Cloud, in small batches in the background. Report only adds to a
// list, so a slow or dead Doxa never slows a request. What cannot be sent is dropped, with a warning at most once a
// minute. Events carry no cookies, and of what a request carried only the piece that gives an attack away.
type Reporter struct {
	URL    string
	Client *http.Client
	Warn   func(string) // never given the key

	key      string
	mu       sync.Mutex
	queue    []Event
	dropped  int
	timer    *time.Timer
	lastWarn time.Time
	sending  sync.Mutex
}

// NewReporter reports to url (see CloudEventsURL) with the app key as the bearer. warn may be nil.
func NewReporter(url, key string, warn func(string)) *Reporter {
	return &Reporter{URL: url, key: strings.TrimSpace(key), Warn: warn, Client: &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // the key goes nowhere else
	}}
}

// Report queues one event. Use it as the guard's onEvent.
func (r *Reporter) Report(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.queue) >= reportQueue {
		r.dropped++
	} else {
		r.queue = append(r.queue, e)
	}
	if r.timer == nil {
		r.timer = time.AfterFunc(reportEvery, func() { r.Flush(context.Background()) })
	}
}

// Flush sends what is queued now, and returns when it is sent, dropped, or ctx is done.
func (r *Reporter) Flush(ctx context.Context) {
	r.sending.Lock() // one at a time, so a slow Doxa does not pile up requests
	defer r.sending.Unlock()
	r.mu.Lock()
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	events, lost := r.queue, r.dropped
	r.queue, r.dropped = nil, 0
	r.mu.Unlock()
	why := "too many at once"
	for len(events) > 0 {
		n := min(len(events), reportBatch)
		if err := r.send(ctx, events[:n]); err != nil {
			lost, why = lost+len(events), err.Error()
			break
		}
		events = events[n:]
	}
	if lost > 0 {
		r.warn(fmt.Sprintf("doxa shield: %d events could not be sent to Doxa (%s) and were dropped; the app is still protected", lost, why))
	}
}

func (r *Reporter) send(ctx context.Context, events []Event) error {
	body, err := json.Marshal(map[string][]Event{"events": events})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.key)
	res, err := r.Client.Do(req)
	if err != nil {
		return errors.New("it could not be reached")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return errors.New("it did not accept the key; check DOXA_KEY")
	}
	if res.StatusCode == http.StatusTooManyRequests {
		return errors.New("the limit for today or this minute is used up")
	}
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("it answered %d", res.StatusCode)
	}
	return nil
}

func (r *Reporter) warn(msg string) {
	r.mu.Lock()
	quiet := r.Warn == nil || (!r.lastWarn.IsZero() && time.Since(r.lastWarn) < warnEvery)
	if !quiet {
		r.lastWarn = time.Now()
	}
	r.mu.Unlock()
	if !quiet {
		defer func() { _ = recover() }() // a broken logger must never break the app
		r.Warn(msg)
	}
}
