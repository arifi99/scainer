package mcpproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"sync"
)

// ServeStdio proxies newline-delimited JSON-RPC 2.0 frames bidirectionally
// between clientIn/clientOut and serverIn/serverOut, enforcing insp on both
// directions.
func ServeStdio(ctx context.Context, insp *Inspector, clientIn io.Reader, clientOut io.Writer, serverIn io.Writer, serverOut io.Reader) error {
	var outMu sync.Mutex
	writeClient := func(frame []byte) error {
		outMu.Lock()
		defer outMu.Unlock()
		if _, err := clientOut.Write(frame); err != nil {
			return err
		}
		_, err := clientOut.Write([]byte{'\n'})
		return err
	}

	errCh := make(chan error, 2)

	// Client -> Server
	go func() {
		br := bufio.NewReader(clientIn)
		for {
			line, err := br.ReadBytes('\n')
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				dec := insp.InspectRequest(trimmed)
				if dec.BlockReply != nil {
					if werr := writeClient(dec.BlockReply); werr != nil {
						errCh <- werr
						return
					}
				} else if len(dec.Forward) > 0 {
					if _, werr := serverIn.Write(append(dec.Forward, '\n')); werr != nil {
						errCh <- werr
						return
					}
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					errCh <- nil
					return
				}
				errCh <- err
				return
			}
		}
	}()

	// Server -> Client
	go func() {
		br := bufio.NewReader(serverOut)
		for {
			line, err := br.ReadBytes('\n')
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				dec := insp.InspectResponse(trimmed)
				if len(dec.Forward) > 0 {
					if werr := writeClient(dec.Forward); werr != nil {
						errCh <- werr
						return
					}
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					errCh <- nil
					return
				}
				errCh <- err
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errCh:
		return err
	}
}

// RunCommand checks server policy, spawns command args..., and proxies its
// stdio through insp until completion or cancellation.
func RunCommand(ctx context.Context, insp *Inspector, clientIn io.Reader, clientOut, stderr io.Writer, command string, args []string) error {
	if err := insp.CheckServer(); err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stderr = stderr

	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	proxyErr := ServeStdio(ctx, insp, clientIn, clientOut, serverIn, serverOut)
	_ = serverIn.Close()
	waitErr := cmd.Wait()
	if proxyErr != nil {
		return proxyErr
	}
	return waitErr
}
