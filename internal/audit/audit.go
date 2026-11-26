// Package audit writes a JSONL audit trail. Events carry metadata only: rule
// IDs, actions and counts. Matched values are never recorded.
package audit

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

type Event struct {
	Time     time.Time `json:"time"`
	Surface  string    `json:"surface"`           // "gateway" | "hook" | "cli"
	Agent    string    `json:"agent,omitempty"`   // e.g. "claude-code"
	Path     string    `json:"path,omitempty"`    // request path or hook event
	Action   string    `json:"action"`            // strongest action detected
	Enforced bool      `json:"enforced"`          // false in dry-run
	Outcome  string    `json:"outcome,omitempty"` // "blocked" | "redacted" | "allowed" | ...
	RuleIDs  []string  `json:"rule_ids,omitempty"`
	Matches  int       `json:"matches"`
}

type Logger struct {
	mu sync.Mutex
	w  io.Writer
	c  io.Closer
}

// New opens the audit log at path (append). An empty path logs to stderr.
func New(path string) (*Logger, error) {
	if path == "" {
		return &Logger{w: os.Stderr}, nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Logger{w: f, c: f}, nil
}

// NewWriter logs to w.
func NewWriter(w io.Writer) *Logger { return &Logger{w: w} }

func (l *Logger) Log(e Event) {
	if l == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(append(b, '\n'))
}

func (l *Logger) Close() error {
	if l == nil || l.c == nil {
		return nil
	}
	return l.c.Close()
}
