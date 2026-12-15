package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/kms/internal/config"
	"meshtastic_qkd/kms/internal/link"
)

// The application socket: qkdkms send and qkdkms listen talk to the running service through /run/qkdkms/app.sock, mode 600, and the service
// also checks the caller's credentials, so only root and the service user get in. Plaintext crosses only this socket, never a log or a file

type appRequest struct {
	Op      string `json:"op"` // send or listen
	Text    string `json:"text,omitempty"`
	Channel bool   `json:"channel,omitempty"` // send as plain channel text, which phones read too
}

type appReply struct {
	OK    bool   `json:"ok"`
	Err   string `json:"err,omitempty"`
	Epoch uint32 `json:"epoch,omitempty"`
}

func appSocket(c *config.Config) string { return filepath.Join(filepath.Dir(c.StatusFile), "app.sock") }

func serveApp(ctx context.Context, path string, node *link.Node, log *logx.Logger) error {
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	os.Chmod(path, 0o600)
	go func() { <-ctx.Done(); ln.Close(); os.Remove(path) }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleApp(ctx, c.(*net.UnixConn), node, log)
		}
	}()
	return nil
}

// trusted: root, or the user the service runs as
func trusted(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *syscall.Ucred
	raw.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	return cred != nil && (cred.Uid == 0 || int(cred.Uid) == os.Getuid())
}

func handleApp(ctx context.Context, c *net.UnixConn, node *link.Node, log *logx.Logger) {
	defer c.Close()
	if !trusted(c) {
		log.Warn(logx.TagCfg, "application socket: refused a caller that is neither root nor the service user")
		return
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return
	}
	var req appRequest
	if json.Unmarshal(line, &req) != nil {
		return
	}
	enc := json.NewEncoder(c)
	switch req.Op {
	case "send":
		sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		send := node.SendApp
		if req.Channel {
			send = node.SendText
		}
		epoch, err := send(sctx, req.Text)
		cancel()
		if err != nil {
			enc.Encode(appReply{Err: err.Error()})
			return
		}
		enc.Encode(appReply{OK: true, Epoch: epoch})
	case "listen":
		c.SetReadDeadline(time.Time{})
		msgs, recent, stop := node.Subscribe()
		defer stop()
		for _, m := range recent {
			if enc.Encode(m) != nil {
				return
			}
		}
		gone := make(chan struct{})
		go func() { c.Read(make([]byte, 1)); close(gone) }() // the listener hung up
		for {
			select {
			case m := <-msgs:
				if enc.Encode(m) != nil {
					return
				}
			case <-gone:
				return
			case <-ctx.Done():
				return
			}
		}
	}
}

func dialApp(path string) (*net.UnixConn, error) {
	c, err := net.Dial("unix", path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, errors.New("permission denied: run it with sudo")
		}
		return nil, fmt.Errorf("the service is not running? (%v)", err)
	}
	return c.(*net.UnixConn), nil
}

func cmdSend(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "config file")
	channel := fs.Bool("channel", false, "plain channel text, which phones with the Meshtastic app read too")
	fs.Parse(args)
	text := strings.Join(fs.Args(), " ")
	if text == "" {
		die(`usage: sudo qkdkms send [-channel] "text"`)
	}
	c, err := dialApp(appSocket(load(*path)))
	if err != nil {
		die("%v", err)
	}
	defer c.Close()
	json.NewEncoder(c).Encode(appRequest{Op: "send", Text: text, Channel: *channel})
	var r appReply
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		die("no answer from the service: %v", err)
	}
	if !r.OK {
		die("%s", r.Err)
	}
	if *channel {
		fmt.Printf("sent as channel text under the QKD channel key of epoch %d\n", r.Epoch)
		return
	}
	fmt.Printf("sent, AES-256-GCM under the application key of epoch %d, on the QKD channel\n", r.Epoch)
}

func cmdListen(args []string) {
	fs := flag.NewFlagSet("listen", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "config file")
	fs.Parse(args)
	c, err := dialApp(appSocket(load(*path)))
	if err != nil {
		die("%v", err)
	}
	defer c.Close()
	json.NewEncoder(c).Encode(appRequest{Op: "listen"})
	dec := json.NewDecoder(c)
	fmt.Fprintln(os.Stderr, "listening for application messages, Ctrl-C to stop")
	for {
		var m link.AppMessage
		if err := dec.Decode(&m); err != nil {
			die("service closed the connection: %v", err)
		}
		fmt.Printf("%s  %s  %-7s  %s\n", m.At.Format("15:04:05"), m.From, m.Layer, m.Text)
	}
}
