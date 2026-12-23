// Command scainer enforces one sensitive-data policy across AI coding agents.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"scainer/internal/adapters/claudecode"
	"scainer/internal/adapters/codex"
	"scainer/internal/adapters/cursor"
	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/gateway"
	"scainer/internal/mcpproxy"
	"scainer/internal/policy"
	"scainer/internal/report"
	"scainer/internal/setup"
)

var version = "0.0.1-dev"

const usage = `scainer - one sensitive-data policy for AI coding agents

Usage:
  scainer init     [-policy FILE] [-mode dry-run|enforce] [-agents LIST]
                                                  initialize policy and agent hooks
  scainer doctor   [-policy FILE] [-dir DIR] [-json]
                                                  verify policy, hooks, and gateway health
  scainer report   [-policy FILE] [-format text|md|html|json] [-days N] [-out FILE] [LOG...]
                                                  summarize JSONL audit logs into a risk report
  scainer serve    [-policy FILE]                 run the gateway proxy
  scainer mcp-proxy [-policy FILE] [-name SERVER] -- CMD [ARGS...]
                                                  stdio MCP DLP proxy
  scainer mcp-proxy [-policy FILE] [-name SERVER] -upstream URL [-listen ADDR]
                                                  HTTP/SSE MCP DLP proxy
  scainer check    [-policy FILE] [FILE|-]        scan a file or stdin; exit 1 on block
  scainer hook     claude|codex|cursor [-policy FILE]
                                                  agent hook (reads JSON on stdin)
  scainer gen      cursor [-policy FILE] [-bin PATH]
                                                  print Cursor hooks.json
  scainer gen      claude [-policy FILE] [-gateway URL] [-bin PATH]
                                                  print Claude Code managed settings
  scainer gen      codex -kind config -gateway URL [-policy FILE] [-bin PATH]
                                                  print user-level Codex config.toml fragment
  scainer gen      codex -kind requirements [-require-api-login] [-policy FILE]
                                                  print admin requirements.toml
  scainer gen      mcp -in FILE [-policy FILE] [-bin PATH] [-write]
                                                  wrap stdio MCP servers in mcp.json
  scainer validate [-policy FILE]                 validate a policy file
  scainer version

Policy file defaults to $SCAINER_POLICY, then ./policy.yaml.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	case "report":
		return cmdReport(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stderr)
	case "mcp-proxy":
		return cmdMCPProxy(args[1:], stdin, stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdin, stdout, stderr)
	case "hook":
		return cmdHook(args[1:], stdin, stdout, stderr)
	case "gen":
		return cmdGen(args[1:], stdout, stderr)
	case "validate":
		return cmdValidate(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return 2
}

func defaultPolicyPath() string {
	if v := os.Getenv("SCAINER_POLICY"); v != "" {
		return v
	}
	return "policy.yaml"
}

func newFlags(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs, fs.String("policy", defaultPolicyPath(), "path to policy file")
}

func load(path string, stderr io.Writer) (*policy.Policy, *engine.Engine, bool) {
	p, err := policy.Load(path)
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return nil, nil, false
	}
	eng, err := engine.New(p)
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return nil, nil, false
	}
	return p, eng, true
}

func cmdValidate(args []string, stdout, stderr io.Writer) int {
	fs, path := newFlags("validate", stderr)
	if fs.Parse(args) != nil {
		return 2
	}
	if _, _, ok := load(*path, stderr); !ok {
		return 1
	}
	fmt.Fprintf(stdout, "policy OK\n")
	return 0
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs, path := newFlags("init", stderr)
	dir := fs.String("dir", ".", "workspace directory")
	mode := fs.String("mode", policy.ModeDryRun, "initial policy mode: dry-run | enforce")
	agents := fs.String("agents", "", "comma-separated agents (cursor,claude,codex); default auto-detect")
	gwURL := fs.String("gateway", "http://127.0.0.1:8787", "gateway URL for generated agent configs")
	bin := fs.String("bin", "scainer", "scainer binary path to embed in hook commands")
	force := fs.Bool("force", false, "overwrite existing policy file")
	if fs.Parse(args) != nil {
		return 2
	}

	var agentList []string
	if *agents != "" {
		for _, a := range strings.Split(*agents, ",") {
			if s := strings.TrimSpace(a); s != "" {
				agentList = append(agentList, s)
			}
		}
	}

	res, err := setup.RunInit(setup.InitOptions{
		WorkDir:    *dir,
		PolicyPath: *path,
		Mode:       *mode,
		Agents:     agentList,
		GatewayURL: *gwURL,
		BinPath:    *bin,
		Force:      *force,
	})
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}

	if res.PolicyCreated {
		fmt.Fprintf(stdout, "created policy: %s (mode: %s)\n", res.PolicyPath, res.Mode)
	} else {
		fmt.Fprintf(stdout, "using existing policy: %s (mode: %s)\n", res.PolicyPath, res.Mode)
	}
	for _, f := range res.BackedUpFiles {
		fmt.Fprintf(stdout, "backed up:      %s\n", f)
	}
	for _, f := range res.WrittenFiles {
		fmt.Fprintf(stdout, "wrote config:   %s\n", f)
	}
	for _, f := range res.UnchangedFiles {
		fmt.Fprintf(stdout, "up to date:     %s\n", f)
	}
	for _, n := range res.Notes {
		fmt.Fprintf(stdout, "note: %s\n", n)
	}
	fmt.Fprintln(stdout, "\nNext: run `scainer doctor` to verify, and `scainer serve` to start the gateway.")
	return 0
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs, path := newFlags("doctor", stderr)
	dir := fs.String("dir", ".", "workspace directory")
	gwURL := fs.String("gateway", "", "optional gateway base URL override for /healthz probe")
	asJSON := fs.Bool("json", false, "output JSON report")
	if fs.Parse(args) != nil {
		return 2
	}

	report := setup.RunDoctor(setup.DoctorOptions{
		WorkDir:    *dir,
		PolicyPath: *path,
		GatewayURL: *gwURL,
	})

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		report.FormatText(stdout)
	}
	if report.HasFailures() {
		return 1
	}
	return 0
}

func cmdReport(args []string, stdout, stderr io.Writer) int {
	fs, polPath := newFlags("report", stderr)
	format := fs.String("format", "text", "output format: text | md | html | json")
	days := fs.Int("days", 0, "only include events from the last N days (0 = all)")
	outPath := fs.String("out", "", "optional output file path (default stdout)")
	if fs.Parse(args) != nil {
		return 2
	}

	paths := fs.Args()
	if len(paths) == 0 {
		auditPath := "scainer-audit.jsonl"
		if p, err := policy.Load(*polPath); err == nil && p.Audit.Path != "" {
			auditPath = p.Audit.Path
		}
		paths = []string{auditPath}
	}

	var since time.Time
	if *days > 0 {
		since = time.Now().UTC().AddDate(0, 0, -*days)
	}

	sum, err := report.LoadFiles(paths, since)
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}

	out := stdout
	if *outPath != "" {
		f, err := os.Create(*outPath)
		if err != nil {
			fmt.Fprintln(stderr, "scainer:", err)
			return 1
		}
		defer f.Close()
		out = f
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "text":
		report.RenderText(out, sum)
	case "md", "markdown":
		report.RenderMarkdown(out, sum)
	case "html":
		if err := report.RenderHTML(out, sum); err != nil {
			fmt.Fprintln(stderr, "scainer:", err)
			return 1
		}
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sum); err != nil {
			fmt.Fprintln(stderr, "scainer:", err)
			return 1
		}
	default:
		fmt.Fprintf(stderr, "scainer: unsupported -format %q (want text, md, html, or json)\n", *format)
		return 2
	}
	return 0
}

func cmdServe(args []string, stderr io.Writer) int {
	fs, path := newFlags("serve", stderr)
	if fs.Parse(args) != nil {
		return 2
	}
	p, eng, ok := load(*path, stderr)
	if !ok {
		return 1
	}
	if len(p.Gateway.Routes) == 0 {
		fmt.Fprintln(stderr, "scainer: policy has no gateway.routes; nothing to proxy")
		return 1
	}
	log, err := audit.New(p.Audit.Path)
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}
	defer log.Close()

	gw, err := gateway.New(p, eng, log)
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}
	srv := &http.Server{
		Addr:              p.Gateway.Listen,
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	fmt.Fprintf(stderr, "scainer gateway listening on %s (mode: %s)\n", p.Gateway.Listen, p.Mode)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}
	return 0
}

func cmdMCPProxy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs, path := newFlags("mcp-proxy", stderr)
	serverName := fs.String("name", "", "MCP server name for policy allowlist/denylist and audit logs")
	upstream := fs.String("upstream", "", "remote MCP HTTP/SSE upstream URL (enables HTTP proxy mode)")
	listen := fs.String("listen", "127.0.0.1:8788", "listen address for HTTP/SSE MCP proxy mode")
	if fs.Parse(args) != nil {
		return 2
	}

	p, eng, ok := load(*path, stderr)
	if !ok {
		return 1
	}
	log, err := audit.New(p.Audit.Path)
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}
	defer log.Close()

	if *upstream != "" {
		name := *serverName
		if name == "" {
			name = *upstream
		}
		insp := mcpproxy.NewInspector(p, eng, log, name)
		h, err := mcpproxy.NewHTTPProxy(*upstream, insp)
		if err != nil {
			fmt.Fprintln(stderr, "scainer:", err)
			return 1
		}
		srv := &http.Server{
			Addr:              *listen,
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		}()
		fmt.Fprintf(stderr, "scainer mcp-proxy listening on %s -> %s (mode: %s)\n", *listen, *upstream, p.Mode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(stderr, "scainer:", err)
			return 1
		}
		return 0
	}

	rest := fs.Args()
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "scainer: mcp-proxy requires -upstream URL or -- CMD [ARGS...]")
		return 2
	}
	name := *serverName
	if name == "" {
		name = filepath.Base(rest[0])
	}
	insp := mcpproxy.NewInspector(p, eng, log, name)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := mcpproxy.RunCommand(ctx, insp, stdin, stdout, stderr, rest[0], rest[1:]); err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}
	return 0
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs, path := newFlags("check", stderr)
	if fs.Parse(args) != nil {
		return 2
	}
	_, eng, ok := load(*path, stderr)
	if !ok {
		return 1
	}

	var data []byte
	var err error
	if fs.NArg() == 0 || fs.Arg(0) == "-" {
		data, err = io.ReadAll(stdin)
	} else {
		data, err = os.ReadFile(fs.Arg(0))
	}
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}

	res := eng.Scan(string(data))
	if res.Clean() {
		fmt.Fprintln(stdout, "clean")
		return 0
	}
	// Report rule and offsets only. Never print matched values.
	for _, m := range res.Matches {
		fmt.Fprintf(stdout, "%-8s %s [%d:%d]\n", m.Action, m.RuleID, m.Start, m.End)
	}
	if res.Enforced && res.Action == policy.ActionBlock {
		return 1
	}
	return 0
}

func cmdHook(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	agents := map[string]string{"claude": "claude-code", "codex": "codex", "cursor": "cursor"}
	if len(args) == 0 || agents[args[0]] == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	agent := agents[args[0]]
	fs, path := newFlags("hook "+args[0], stderr)
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	p, eng, ok := load(*path, stderr)
	if !ok {
		return claudecode.ExitBlock // fail closed if the policy cannot load
	}
	log, err := audit.New(p.Audit.Path)
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return claudecode.ExitBlock
	}
	defer log.Close()
	if args[0] == "cursor" {
		return cursor.RunHook(stdin, stdout, stderr, eng, p.BlockedPaths, log)
	}
	return claudecode.RunHook(stdin, stderr, eng, log, agent)
}

func cmdGen(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "claude" && args[0] != "codex" && args[0] != "cursor" && args[0] != "mcp") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	target := args[0]
	fs, path := newFlags("gen "+target, stderr)
	gwURL := fs.String("gateway", "", "gateway base URL (claude: optional; codex config: required)")
	bin := fs.String("bin", "scainer", "scainer binary path to embed in hook commands")
	kind := fs.String("kind", "", "codex only: config | requirements")
	apiLogin := fs.Bool("require-api-login", false, "codex requirements: restrict login to API keys")
	inFile := fs.String("in", "", "mcp only: path to existing mcp.json config file")
	writeInPlace := fs.Bool("write", false, "mcp only: back up (-in).bak and write wrapped config in place")
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	p, _, ok := load(*path, stderr)
	if !ok {
		return 1
	}
	absPolicy, err := filepath.Abs(*path)
	if err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}
	if target == "mcp" {
		if *inFile == "" {
			fmt.Fprintln(stderr, "scainer: gen mcp requires -in FILE")
			return 2
		}
		raw, err := os.ReadFile(*inFile)
		if err != nil {
			fmt.Fprintln(stderr, "scainer:", err)
			return 1
		}
		wrapped, count, err := mcpproxy.WrapMCPConfig(raw, *bin, absPolicy)
		if err != nil {
			fmt.Fprintln(stderr, "scainer:", err)
			return 1
		}
		if *writeInPlace {
			if err := os.WriteFile(*inFile+".bak", raw, 0o600); err != nil {
				fmt.Fprintln(stderr, "scainer: backup:", err)
				return 1
			}
			if err := os.WriteFile(*inFile, wrapped, 0o600); err != nil {
				fmt.Fprintln(stderr, "scainer:", err)
				return 1
			}
			fmt.Fprintf(stdout, "wrapped %d stdio MCP server(s) in %s (backup: %s.bak)\n", count, *inFile, *inFile)
			return 0
		}
		_, _ = stdout.Write(wrapped)
		return 0
	}
	hookCmd := fmt.Sprintf("%s hook %s -policy %s", shellQuote(*bin), target, shellQuote(absPolicy))

	if target == "codex" {
		switch *kind {
		case "config":
			if *gwURL == "" {
				fmt.Fprintln(stderr, "scainer: gen codex -kind config requires -gateway")
				return 2
			}
			fmt.Fprint(stdout, codex.GenerateConfig(p, *gwURL, hookCmd))
		case "requirements":
			fmt.Fprint(stdout, codex.GenerateRequirements(p, codex.RequirementsOptions{RequireAPILogin: *apiLogin}))
		default:
			fmt.Fprintln(stderr, "scainer: gen codex requires -kind config or -kind requirements")
			return 2
		}
		return 0
	}

	if target == "cursor" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(cursor.GenerateHooks(hookCmd)); err != nil {
			fmt.Fprintln(stderr, "scainer:", err)
			return 1
		}
		return 0
	}

	settings := claudecode.GenerateSettings(p, *gwURL, hookCmd)

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(settings); err != nil {
		fmt.Fprintln(stderr, "scainer:", err)
		return 1
	}
	return 0
}

func shellQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`!*?[]{}()<>|&;#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
