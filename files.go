package guard

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

const (
	maxEventFile = 10 << 20 // bytes
	checkEvery   = 1_000    // events between looks at the size
	maxWaiting   = 10_000   // lines waiting for a slow disk; more are dropped
)

// fileWriter writes to files away from the requests, one line after another, so that a slow disk holds nobody up.
type fileWriter struct {
	mu      sync.Mutex
	waiting []func()
	idle    chan struct{} // closed when there is nothing left to write; nil when nothing is being written
}

var files fileWriter

func (w *fileWriter) do(write func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.waiting) >= maxWaiting {
		return
	}
	w.waiting = append(w.waiting, write)
	if w.idle == nil {
		w.idle = make(chan struct{})
		go w.run()
	}
}

func (w *fileWriter) run() {
	for {
		w.mu.Lock()
		todo := w.waiting
		w.waiting = nil
		if len(todo) == 0 {
			close(w.idle)
			w.idle = nil
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()
		for _, write := range todo {
			write()
		}
	}
}

// FlushFiles returns when what FileSink and TrafficSink were given is written, or ctx is done. Call it when the app
// stops; shield.Close does.
func FlushFiles(ctx context.Context) {
	files.mu.Lock()
	idle := files.idle
	files.mu.Unlock()
	if idle == nil {
		return
	}
	select {
	case <-idle:
	case <-ctx.Done():
	}
}

func appendLine(path string, v any) {
	open := func() (*os.File, error) { return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) }
	f, err := open()
	if errors.Is(err, os.ErrNotExist) && os.MkdirAll(filepath.Dir(path), 0o700) == nil {
		f, err = open()
	}
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(v)
	_, _ = f.Write(append(b, '\n'))
}

// FileSink appends events as JSON lines, readable by `doxa shield report`. Past 10 MB the file becomes <path>.1, in place
// of the one before, and a new one starts. It writes in the background: see FlushFiles.
func FileSink(path string) func(Event) {
	n := 0 // only the writer touches it
	return func(e Event) {
		files.do(func() {
			appendLine(path, e)
			if n++; n < checkEvery {
				return
			}
			n = 0
			if st, err := os.Stat(path); err == nil && st.Size() > maxEventFile {
				_ = os.Rename(path, path+".1")
			}
		})
	}
}

var trafficFile = regexp.MustCompile(`^traffic-(\d{4}-\d{2}-\d{2})\.jsonl$`)

// TrafficSink writes one file a day (traffic-YYYY-MM-DD.jsonl), readable by `doxa traffic`, and removes only its own
// files older than keepDays. It writes in the background: see FlushFiles.
func TrafficSink(dir string, keepDays int) func(RequestRecord) {
	lastDay := "" // only the writer touches it
	return func(r RequestRecord) {
		day := r.At[:10]
		files.do(func() {
			if day != lastDay {
				lastDay = day
				if d, err := time.Parse(time.DateOnly, day); err == nil {
					cutoff := d.AddDate(0, 0, -keepDays).Format(time.DateOnly)
					entries, _ := os.ReadDir(dir)
					for _, e := range entries {
						if m := trafficFile.FindStringSubmatch(e.Name()); m != nil && m[1] < cutoff {
							_ = os.Remove(filepath.Join(dir, e.Name()))
						}
					}
				}
			}
			appendLine(filepath.Join(dir, "traffic-"+day+".jsonl"), r)
		})
	}
}
