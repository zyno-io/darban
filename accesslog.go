package main

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// accessLogQueueSize bounds the lines waiting for the writer. A line that
// finds the queue full is dropped and counted, so a slow or stuck stdout
// costs log lines and never delays a response.
const accessLogQueueSize = 8192

// accessLogFlushEvery is the longest a written line waits in the buffer
// while the queue stays busy. An idle queue is flushed at once.
const accessLogFlushEvery = time.Second

// accessEntry is what one finished request leaves for the writer. Every
// string is already clipped; the writer goroutine encodes the JSON.
type accessEntry struct {
	at                                          time.Time
	method, host, route, path, service, outcome string
	status                                      int
	bytes                                       int64
	took                                        time.Duration
	clientIP                                    string
	aborted                                     bool
	requestHeaders, identity                    []headerValue

	// flushed, when set, marks a flush request rather than a line: the
	// writer flushes and closes it. Tests use it to wait for output.
	flushed chan struct{}
}

// accessLog is a bounded queue drained by one goroutine into a buffered
// writer. The goroutine starts with the first line, so a process that serves
// nothing, or a gateway built for a one-shot command, runs none.
type accessLog struct {
	out   io.Writer
	queue chan accessEntry

	start   sync.Once
	stop    chan struct{}
	stopped chan struct{}
	closing atomic.Bool
	// sending is read-held by every enqueue across its closing check and
	// send, so close, which write-holds it, knows no line can still arrive
	// once it lets go.
	sending sync.RWMutex
	// lost counts lines a failed write discarded.
	lost func(n int)
}

func newAccessLog(out io.Writer, size int) *accessLog {
	return &accessLog{out: out, queue: make(chan accessEntry, size), stop: make(chan struct{}), stopped: make(chan struct{})}
}

// enqueue queues a line, or drops it and counts the drop when the queue is
// full or the log is closed.
func (o *observer) enqueue(entry accessEntry) {
	a := o.access
	a.sending.RLock()
	defer a.sending.RUnlock()
	if a.closing.Load() {
		o.dropped.Inc()
		return
	}
	a.start.Do(func() { go a.run() })
	select {
	case a.queue <- entry:
	default:
		o.dropped.Inc()
	}
}

// flush waits until every line queued so far has been written out. It is for
// tests.
func (o *observer) flush() {
	a := o.access
	if a.closing.Load() {
		return
	}
	a.start.Do(func() { go a.run() })
	marker := make(chan struct{})
	select {
	case a.queue <- accessEntry{flushed: marker}:
		<-marker
	case <-a.stopped:
	}
}

// close stops accepting lines, writes what is queued and flushes, giving up
// after timeout. The queue channel itself stays open, so a request still
// running past the server's drain deadline cannot panic by sending on it.
func (a *accessLog) close(timeout time.Duration) {
	a.sending.Lock()
	a.closing.Store(true)
	a.sending.Unlock()
	started := true
	a.start.Do(func() { started = false })
	if !started {
		return
	}
	close(a.stop)
	select {
	case <-a.stopped:
	case <-time.After(timeout):
	}
}

func (a *accessLog) run() {
	defer close(a.stopped)
	buffer := bufio.NewWriterSize(a.out, 64<<10)
	logger := slog.New(slog.NewJSONHandler(buffer, nil))
	lastFlush := time.Now()
	// buffered counts the lines written since the last good flush. A
	// bufio.Writer keeps its first error and discards everything after it,
	// so a failed flush counts those lines as lost and starts over.
	buffered := 0
	flush := func() {
		if err := buffer.Flush(); err != nil {
			if a.lost != nil {
				a.lost(buffered)
			}
			buffer.Reset(a.out)
		}
		buffered = 0
		lastFlush = time.Now()
	}
	handle := func(entry accessEntry) {
		if entry.flushed != nil {
			flush()
			close(entry.flushed)
			return
		}
		entry.write(logger)
		buffered++
		if len(a.queue) == 0 || time.Since(lastFlush) >= accessLogFlushEvery {
			flush()
		}
	}
	for {
		select {
		case entry := <-a.queue:
			handle(entry)
		case <-a.stop:
			for {
				select {
				case entry := <-a.queue:
					handle(entry)
				default:
					flush()
					return
				}
			}
		}
	}
}

// write encodes the line. The field set and order are the access log's
// format.
func (e accessEntry) write(logger *slog.Logger) {
	attrs := make([]slog.Attr, 0, 14)
	attrs = append(attrs, slog.String("method", e.method), slog.String("host", e.host))
	if e.route != "" {
		attrs = append(attrs, slog.String("route", e.route))
	} else {
		attrs = append(attrs, slog.String("path", e.path))
	}
	attrs = append(attrs, slog.String("service", e.service), slog.String("outcome", e.outcome), slog.Int("status", e.status),
		slog.Int64("bytes", e.bytes), slog.Float64("duration_ms", float64(e.took.Microseconds())/1000),
		slog.String("client_ip", e.clientIP))
	if e.aborted {
		attrs = append(attrs, slog.Bool("aborted", true))
	}
	if group := headerGroup("request_headers", e.requestHeaders); group.Key != "" {
		attrs = append(attrs, group)
	}
	if group := headerGroup("identity", e.identity); group.Key != "" {
		attrs = append(attrs, group)
	}
	record := slog.NewRecord(e.at, slog.LevelInfo, "request", 0)
	record.AddAttrs(attrs...)
	logger.Handler().Handle(context.Background(), record)
}

// headerGroup returns the headers as a group; the zero Attr when there are
// none.
func headerGroup(key string, headers []headerValue) slog.Attr {
	if len(headers) == 0 {
		return slog.Attr{}
	}
	items := make([]slog.Attr, len(headers))
	for i, header := range headers {
		items[i] = slog.String(header.name, header.value)
	}
	return slog.Attr{Key: key, Value: slog.GroupValue(items...)}
}
