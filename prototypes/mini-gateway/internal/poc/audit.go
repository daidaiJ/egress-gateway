package poc

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

type AuditEvent struct {
	Time       string `json:"ts"`
	Event      string `json:"event"`
	Subject    string `json:"subject,omitempty"`
	Client     string `json:"client,omitempty"`
	OrigDst    string `json:"orig_dst,omitempty"`
	SNI        string `json:"sni,omitempty"`
	Host       string `json:"host,omitempty"`
	Method     string `json:"method,omitempty"`
	Path       string `json:"path,omitempty"`
	Decision   string `json:"decision,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Rule       string `json:"rule,omitempty"`
	Credential string `json:"credential,omitempty"`
	Status     int    `json:"status,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

type AuditLogger struct {
	mu sync.Mutex
	w  io.Writer
}

func NewAuditLogger(w io.Writer) *AuditLogger { return &AuditLogger{w: w} }

func (l *AuditLogger) Log(ev AuditEvent) {
	if ev.Time == "" {
		ev.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	l.mu.Lock()
	_, _ = l.w.Write(append(line, '\n'))
	l.mu.Unlock()
}
