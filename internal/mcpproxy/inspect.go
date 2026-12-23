// Package mcpproxy implements a bidirectional DLP proxy for Model Context
// Protocol (MCP) servers over stdio and HTTP/SSE transports.
package mcpproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/pathmatch"
	"scainer/internal/policy"
)

const (
	errCodeRequestBlocked  = -32001
	errCodeResponseBlocked = -32002
)

// Decision is the result of inspecting an MCP JSON-RPC request or response.
type Decision struct {
	Forward    []byte
	BlockReply []byte
	Outcome    string
}

// Inspector enforces policy rules on MCP server selection, tool calls,
// resource reads, and tool outputs.
type Inspector struct {
	policy       *policy.Policy
	eng          *engine.Engine
	log          *audit.Logger
	serverName   string
	blockedPaths *pathmatch.Matcher

	mu      sync.Mutex
	pending map[string]string
}

// NewInspector creates an MCP policy inspector for serverName.
func NewInspector(p *policy.Policy, eng *engine.Engine, log *audit.Logger, serverName string) *Inspector {
	var bm *pathmatch.Matcher
	if p != nil && len(p.BlockedPaths) > 0 {
		bm, _ = pathmatch.Compile(p.BlockedPaths)
	}
	return &Inspector{
		policy:       p,
		eng:          eng,
		log:          log,
		serverName:   serverName,
		blockedPaths: bm,
		pending:      map[string]string{},
	}
}

// CheckServer enforces mcp.blocked_servers and mcp.allowed_servers before
// spawning or proxying to an MCP server.
func (in *Inspector) CheckServer() error {
	if in.policy == nil {
		return nil
	}
	enforced := in.policy.Mode == policy.ModeEnforce

	for _, b := range in.policy.MCP.BlockedServers {
		if strings.EqualFold(strings.TrimSpace(b), in.serverName) {
			outcome := "dry-run"
			if enforced {
				outcome = "blocked"
			}
			in.log.Log(audit.Event{
				Surface: "mcp-server", Agent: in.serverName, Action: policy.ActionBlock,
				Enforced: enforced, Outcome: outcome,
				RuleIDs: []string{"mcp-server-blocked"}, Matches: 1,
			})
			if enforced {
				return fmt.Errorf("mcp-proxy: server %q is blocked by policy", in.serverName)
			}
			return nil
		}
	}

	if len(in.policy.MCP.AllowedServers) > 0 {
		allowed := false
		for _, a := range in.policy.MCP.AllowedServers {
			if strings.EqualFold(strings.TrimSpace(a), in.serverName) {
				allowed = true
				break
			}
		}
		if !allowed {
			outcome := "dry-run"
			if enforced {
				outcome = "blocked"
			}
			in.log.Log(audit.Event{
				Surface: "mcp-server", Agent: in.serverName, Action: policy.ActionBlock,
				Enforced: enforced, Outcome: outcome,
				RuleIDs: []string{"mcp-server-not-allowed"}, Matches: 1,
			})
			if enforced {
				return fmt.Errorf("mcp-proxy: server %q is not in mcp.allowed_servers", in.serverName)
			}
		}
	}
	return nil
}

// reportUnscannable audits a message that could not be decoded for scanning and
// reports whether it must be blocked.
func (in *Inspector) reportUnscannable(surface string) bool {
	enforced := in.policy != nil && in.policy.Mode == policy.ModeEnforce
	outcome := "dry-run"
	if enforced {
		outcome = "blocked"
	}
	in.log.Log(audit.Event{
		Surface: surface, Agent: in.serverName, Action: policy.ActionBlock,
		Enforced: enforced, Outcome: outcome,
		RuleIDs: []string{"mcp-unscannable"}, Matches: 1,
	})
	return enforced
}

// InspectRequest inspects a client -> MCP server JSON-RPC 2.0 frame, which may
// be a batch.
func (in *Inspector) InspectRequest(raw []byte) Decision {
	if items, ok := decodeBatch(raw); ok {
		return in.inspectRequestBatch(raw, items)
	}
	msg, ok := decodeJSONObject(raw)
	if !ok {
		return Decision{Forward: raw, Outcome: "clean"}
	}
	method, _ := msg["method"].(string)
	if method == "" {
		return Decision{Forward: raw, Outcome: "clean"}
	}
	id := msg["id"]
	params, _ := msg["params"].(map[string]any)

	switch method {
	case "tools/call":
		toolName, _ := params["name"].(string)
		in.trackPending(id, toolName)

		if in.isToolBlocked(toolName) {
			enforced := in.policy.Mode == policy.ModeEnforce
			outcome := "dry-run"
			if enforced {
				outcome = "blocked"
			}
			in.log.Log(audit.Event{
				Surface: "mcp-request", Agent: in.serverName, Path: toolName,
				Action: policy.ActionBlock, Enforced: enforced, Outcome: outcome,
				RuleIDs: []string{"mcp-tool-blocked"}, Matches: 1,
			})
			if enforced {
				in.popPending(id)
				return Decision{
					BlockReply: jsonRPCError(id, errCodeRequestBlocked, "Blocked by scainer policy: tool "+toolName+" is disallowed"),
					Outcome:    "blocked",
				}
			}
		}

		if args, exists := params["arguments"]; exists {
			w := &jsonWalker{scan: in.eng.ScanTool}
			params["arguments"] = w.walk(args)
			outcome := resultOutcome(w.res)
			if !w.res.Clean() {
				in.log.Log(audit.Event{
					Surface: "mcp-request", Agent: in.serverName, Path: toolName,
					Action: w.res.Action, Enforced: w.res.Enforced, Outcome: outcome,
					RuleIDs: w.res.RuleIDs(), Matches: len(w.res.Matches),
				})
			}
			switch outcome {
			case "blocked":
				in.popPending(id)
				return Decision{
					BlockReply: jsonRPCError(id, errCodeRequestBlocked, "Blocked by scainer policy. Rules: "+strings.Join(w.res.RuleIDs(), ", ")+"."),
					Outcome:    "blocked",
				}
			case "redacted":
				if w.mutated {
					if rewritten, err := json.Marshal(msg); err == nil {
						return Decision{Forward: rewritten, Outcome: "redacted"}
					}
				}
			default:
				return Decision{Forward: raw, Outcome: outcome}
			}
		}
		return Decision{Forward: raw, Outcome: "clean"}

	case "resources/read":
		in.trackPending(id, "resources/read")
		uri, _ := params["uri"].(string)
		if uri != "" {
			cleanPath := strings.TrimPrefix(uri, "file://")
			if in.blockedPaths != nil && in.blockedPaths.Match(cleanPath, nil) {
				enforced := in.policy.Mode == policy.ModeEnforce
				outcome := "dry-run"
				if enforced {
					outcome = "blocked"
				}
				in.log.Log(audit.Event{
					Surface: "mcp-request", Agent: in.serverName, Path: "resources/read",
					Action: policy.ActionBlock, Enforced: enforced, Outcome: outcome,
					RuleIDs: []string{"blocked_paths"}, Matches: 1,
				})
				if enforced {
					in.popPending(id)
					return Decision{
						BlockReply: jsonRPCError(id, errCodeRequestBlocked, "Blocked by scainer policy: resource path is blocked"),
						Outcome:    "blocked",
					}
				}
			}
			res := in.eng.ScanTool(uri)
			outcome := resultOutcome(res)
			if !res.Clean() {
				in.log.Log(audit.Event{
					Surface: "mcp-request", Agent: in.serverName, Path: "resources/read",
					Action: res.Action, Enforced: res.Enforced, Outcome: outcome,
					RuleIDs: res.RuleIDs(), Matches: len(res.Matches),
				})
			}
			if outcome == "blocked" {
				in.popPending(id)
				return Decision{
					BlockReply: jsonRPCError(id, errCodeRequestBlocked, "Blocked by scainer policy. Rules: "+strings.Join(res.RuleIDs(), ", ")+"."),
					Outcome:    "blocked",
				}
			}
			return Decision{Forward: raw, Outcome: outcome}
		}
	}

	return Decision{Forward: raw, Outcome: "clean"}
}

// inspectRequestBatch inspects each message of a batch. One blocked message
// holds back the whole batch, and every request in it gets an error reply so
// that the client is not left waiting.
func (in *Inspector) inspectRequestBatch(raw []byte, items []json.RawMessage) Decision {
	decs := make([]Decision, len(items))
	outcome := "clean"
	for i, item := range items {
		if _, nested := decodeBatch(item); nested {
			// Not valid JSON-RPC, and recursing would re-parse every level.
			decs[i] = Decision{Forward: item, Outcome: "dry-run"}
			if in.reportUnscannable("mcp-request") {
				decs[i] = Decision{BlockReply: jsonRPCError(nil, errCodeRequestBlocked, "Blocked by scainer policy: nested batches are not allowed"), Outcome: "blocked"}
			}
		} else {
			decs[i] = in.InspectRequest(item)
		}
		outcome = strongerOutcome(outcome, decs[i].Outcome)
	}
	switch outcome {
	case "blocked":
		var replies []json.RawMessage
		for i, item := range items {
			if decs[i].BlockReply != nil {
				replies = append(replies, decs[i].BlockReply)
				continue
			}
			msg, _ := decodeJSONObject(item)
			if method, _ := msg["method"].(string); method == "" || msg["id"] == nil {
				continue
			}
			in.popPending(msg["id"])
			replies = append(replies, jsonRPCError(msg["id"], errCodeRequestBlocked, "Not sent: another message in this batch was blocked by scainer policy"))
		}
		return Decision{BlockReply: marshalBatch(replies), Outcome: outcome}
	case "redacted":
		return Decision{Forward: marshalBatch(forwards(decs)), Outcome: outcome}
	}
	return Decision{Forward: raw, Outcome: outcome}
}

// InspectResponse inspects an MCP server -> client JSON-RPC 2.0 frame, which
// may be a batch. Both results and errors are scanned. A frame that is not JSON
// is scanned as text.
func (in *Inspector) InspectResponse(raw []byte) Decision {
	if items, ok := decodeBatch(raw); ok {
		decs := make([]Decision, len(items))
		outcome := "clean"
		for i, item := range items {
			if _, nested := decodeBatch(item); nested {
				decs[i] = in.inspectErrorBody(item) // not valid JSON-RPC; scan it whole
			} else {
				decs[i] = in.InspectResponse(item)
			}
			outcome = strongerOutcome(outcome, decs[i].Outcome)
		}
		if outcome == "blocked" || outcome == "redacted" {
			return Decision{Forward: marshalBatch(forwards(decs)), Outcome: outcome}
		}
		return Decision{Forward: raw, Outcome: outcome}
	}

	msg, ok := decodeJSONObject(raw)
	if !ok {
		return in.inspectErrorBody(raw)
	}
	_, hasResult := msg["result"]
	_, hasError := msg["error"]
	if !hasResult && !hasError {
		return Decision{Forward: raw, Outcome: "clean"}
	}
	w := &jsonWalker{scan: in.eng.Scan}
	for _, k := range []string{"result", "error"} {
		if v, ok := msg[k]; ok {
			msg[k] = w.walk(v)
		}
	}
	return in.decideResponse(raw, msg["id"], msg, w)
}

// inspectErrorBody scans a whole server -> client body that need not be a
// JSON-RPC message, such as the body of an HTTP error.
func (in *Inspector) inspectErrorBody(raw []byte) Decision {
	w := &jsonWalker{scan: in.eng.Scan}
	v, ok := decodeJSON(raw)
	if !ok {
		redacted, _ := w.walk(string(raw)).(string)
		d := in.decideResponse(raw, nil, nil, w)
		if d.Outcome == "redacted" {
			d.Forward = []byte(redacted)
		}
		return d
	}
	var id any
	if msg, ok := v.(map[string]any); ok {
		id = msg["id"]
	}
	return in.decideResponse(raw, id, w.walk(v), w)
}

// decideResponse audits what w found in a server message and picks the bytes to
// forward: raw, the redacted value, or an error reply.
func (in *Inspector) decideResponse(raw []byte, id, redacted any, w *jsonWalker) Decision {
	toolName := in.popPending(id)
	outcome := resultOutcome(w.res)
	if !w.res.Clean() {
		in.log.Log(audit.Event{
			Surface: "mcp-response", Agent: in.serverName, Path: toolName,
			Action: w.res.Action, Enforced: w.res.Enforced, Outcome: outcome,
			RuleIDs: w.res.RuleIDs(), Matches: len(w.res.Matches),
		})
	}
	switch outcome {
	case "blocked":
		if !in.eng.Scan(idKey(id)).Clean() {
			id = nil // do not echo a sensitive value back as the id
		}
		return Decision{
			Forward: jsonRPCError(id, errCodeResponseBlocked, "Tool output blocked by scainer policy. Rules: "+strings.Join(w.res.RuleIDs(), ", ")+"."),
			Outcome: "blocked",
		}
	case "redacted":
		if w.mutated {
			if rewritten, err := json.Marshal(redacted); err == nil {
				return Decision{Forward: rewritten, Outcome: "redacted"}
			}
		}
	}
	return Decision{Forward: raw, Outcome: outcome}
}

func (in *Inspector) isToolBlocked(toolName string) bool {
	if in.policy == nil || toolName == "" {
		return false
	}
	tLower := strings.ToLower(toolName)
	scoped := strings.ToLower(in.serverName + ":" + toolName)
	for _, pat := range in.policy.MCP.BlockedTools {
		pLower := strings.ToLower(pat)
		if ok, _ := path.Match(pLower, tLower); ok {
			return true
		}
		if ok, _ := path.Match(pLower, scoped); ok {
			return true
		}
	}
	return false
}

func (in *Inspector) trackPending(id any, toolName string) {
	if id == nil {
		return
	}
	k := idKey(id)
	in.mu.Lock()
	in.pending[k] = toolName
	in.mu.Unlock()
}

func (in *Inspector) popPending(id any) string {
	if id == nil {
		return ""
	}
	k := idKey(id)
	in.mu.Lock()
	name := in.pending[k]
	delete(in.pending, k)
	in.mu.Unlock()
	return name
}

func idKey(id any) string {
	b, _ := json.Marshal(id)
	return string(b)
}

// decodeJSON decodes raw if it holds exactly one JSON value.
func decodeJSON(raw []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return v, true
}

func decodeJSONObject(raw []byte) (map[string]any, bool) {
	v, ok := decodeJSON(raw)
	if !ok {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

// decodeBatch splits a JSON-RPC batch into its messages.
func decodeBatch(raw []byte) ([]json.RawMessage, bool) {
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte{'['}) {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, false
	}
	return items, true
}

func marshalBatch(items []json.RawMessage) []byte {
	b, _ := json.Marshal(items)
	return b
}

func forwards(decs []Decision) []json.RawMessage {
	out := make([]json.RawMessage, len(decs))
	for i, d := range decs {
		out[i] = d.Forward
	}
	return out
}

func strongerOutcome(a, b string) string {
	rank := map[string]int{"clean": 0, "allowed": 1, "dry-run": 1, "redacted": 2, "blocked": 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func jsonRPCError(id any, code int, msg string) []byte {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
	return b
}

type jsonWalker struct {
	scan    func(string) engine.Result
	res     engine.Result
	mutated bool
}

func (w *jsonWalker) walk(v any) any {
	switch val := v.(type) {
	case string:
		r := w.scan(val)
		w.res.Enforced = r.Enforced
		if len(r.Matches) == 0 {
			return val
		}
		w.res.Matches = append(w.res.Matches, r.Matches...)
		if actionRank(r.Action) > actionRank(w.res.Action) {
			w.res.Action = r.Action
		}
		if r.Enforced && r.Action == policy.ActionRedact && r.Redacted != val {
			w.mutated = true
			return r.Redacted
		}
		return val
	case []any:
		for i, item := range val {
			val[i] = w.walk(item)
		}
		return val
	case map[string]any:
		for k, item := range val {
			val[k] = w.walk(item)
		}
		return val
	default:
		return v
	}
}

func actionRank(a string) int {
	switch a {
	case policy.ActionBlock:
		return 4
	case policy.ActionRedact:
		return 3
	case policy.ActionWarn:
		return 2
	case policy.ActionLog:
		return 1
	default:
		return 0
	}
}

func resultOutcome(res engine.Result) string {
	switch {
	case res.Clean():
		return "clean"
	case !res.Enforced:
		return "dry-run"
	case res.Action == policy.ActionBlock:
		return "blocked"
	case res.Action == policy.ActionRedact:
		return "redacted"
	default:
		return "allowed"
	}
}
