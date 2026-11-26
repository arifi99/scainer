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
	"scainer/internal/policy"
)

const version = "0.0.1-dev"

const usage = `scainer - one sensitive-data policy for AI coding agents

Usage:
  scainer serve    [-policy FILE]                 run the gateway proxy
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
	case "serve":
		return cmdServe(args[1:], stderr)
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
	fmt.Fprintln(stdout, "policy OK")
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
	if len(args) == 0 || (args[0] != "claude" && args[0] != "codex" && args[0] != "cursor") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	target := args[0]
	fs, path := newFlags("gen "+target, stderr)
	gwURL := fs.String("gateway", "", "gateway base URL (claude: optional; codex config: required)")
	bin := fs.String("bin", "scainer", "scainer binary path to embed in hook commands")
	kind := fs.String("kind", "", "codex only: config | requirements")
	apiLogin := fs.Bool("require-api-login", false, "codex requirements: restrict login to API keys")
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
	hookCmd := fmt.Sprintf("%s hook %s -policy %s", shellQuote(*bin), target, shellQuote(absPolicy))

	if target == "codex" {
		switch *kind {
		case "config":
			if *gwURL == "" {
				fmt.Fprintln(stderr, "scainer: gen codex -kind config requires -gateway")
				return 2
			}
			fmt.Fprint(stdout, codex.GenerateConfig(*gwURL, hookCmd))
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
