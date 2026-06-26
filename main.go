// Command ssh-agent-keyfilter proxies an upstream ssh-agent, exposing only a
// whitelisted subset of its keys on a new socket. Requests to sign with, or
// even enumerate, any other key are refused at the filter and never reach the
// upstream agent.
//
// It is intended to share a single hardware-backed key (e.g. one Secure Enclave
// key from Secretive) with a less-trusted user without exposing the rest of the
// agent's keys.
package main

import (
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh/agent"
)

type stringSlice []string

func (s *stringSlice) String() string     { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error { *s = append(*s, v); return nil }

// parseMode parses octal permission bits, tolerating a leading "0o" or "0".
// The setuid/setgid/sticky bits (0o4000/0o2000/0o1000) are mapped to their
// os.FileMode equivalents, which os.Chmod represents as high bits rather than
// as the raw octal value.
func parseMode(s string) (os.FileMode, error) {
	v, err := strconv.ParseUint(strings.TrimPrefix(s, "0o"), 8, 32)
	if err != nil {
		return 0, err
	}
	mode := os.FileMode(v & 0o777)
	if v&0o4000 != 0 {
		mode |= os.ModeSetuid
	}
	if v&0o2000 != 0 {
		mode |= os.ModeSetgid
	}
	if v&0o1000 != 0 {
		mode |= os.ModeSticky
	}
	return mode, nil
}

func main() {
	var allowRules stringSlice
	upstream := flag.String("upstream", os.Getenv("SSH_AUTH_SOCK"), "upstream ssh-agent socket (default $SSH_AUTH_SOCK)")
	listen := flag.String("listen", "", "path of the filtered agent socket to create (required)")
	flag.Var(&allowRules, "allow", "permit keys matching this SHA256 fingerprint or comment substring (repeatable, required)")
	group := flag.String("group", "", "chgrp the listen socket and its parent dir to this group")
	modeStr := flag.String("mode", "0600", "octal permission bits for the listen socket")
	dirModeStr := flag.String("dir-mode", "0700", "octal permission bits for the parent dir (created if missing)")
	verbose := flag.Bool("verbose", false, "log permitted sign requests too (denials are always logged)")
	flag.Parse()

	if *upstream == "" {
		log.Fatal("ssh-agent-keyfilter: -upstream not set and $SSH_AUTH_SOCK is empty")
	}
	if *listen == "" {
		log.Fatal("ssh-agent-keyfilter: -listen is required")
	}
	if len(allowRules) == 0 {
		log.Fatal("ssh-agent-keyfilter: at least one -allow rule is required")
	}
	mode, err := parseMode(*modeStr)
	if err != nil {
		log.Fatalf("ssh-agent-keyfilter: invalid -mode %q: %v", *modeStr, err)
	}
	dirMode, err := parseMode(*dirModeStr)
	if err != nil {
		log.Fatalf("ssh-agent-keyfilter: invalid -dir-mode %q: %v", *dirModeStr, err)
	}

	logf := func(string, ...any) {}
	if *verbose {
		logf = log.Printf
	}
	allow := makeAllow(allowRules)

	// Create the parent dir with the requested perms/group only if it does not
	// already exist. A pre-existing dir is left untouched — we won't chmod a
	// directory (e.g. /tmp, /Users/Shared) that we don't own.
	if dir := filepath.Dir(*listen); dir != "." && dir != "/" {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if err := os.MkdirAll(dir, dirMode); err != nil {
				log.Fatalf("ssh-agent-keyfilter: create dir %s: %v", dir, err)
			}
			// chgrp before the final chmod: chown(2) clears the setuid/setgid
			// bits, so chmod must come last for e.g. -dir-mode 02750 to stick.
			if *group != "" {
				if err := chgrp(dir, *group); err != nil {
					log.Fatalf("ssh-agent-keyfilter: chgrp dir %s: %v", dir, err)
				}
			}
			// MkdirAll honours umask, so set the requested perms explicitly.
			if err := os.Chmod(dir, dirMode); err != nil {
				log.Fatalf("ssh-agent-keyfilter: chmod dir %s: %v", dir, err)
			}
		} else if err != nil {
			log.Fatalf("ssh-agent-keyfilter: stat dir %s: %v", dir, err)
		}
	}

	_ = os.Remove(*listen) // clear any stale socket from a previous run

	ln, err := net.Listen("unix", *listen)
	if err != nil {
		log.Fatalf("ssh-agent-keyfilter: listen %s: %v", *listen, err)
	}
	if *group != "" {
		if err := chgrp(*listen, *group); err != nil {
			log.Fatalf("ssh-agent-keyfilter: chgrp %s: %v", *listen, err)
		}
	}
	// chmod after chgrp: chown(2) clears the setuid/setgid bits.
	if err := os.Chmod(*listen, mode); err != nil {
		log.Fatalf("ssh-agent-keyfilter: chmod %s: %v", *listen, err)
	}

	cleanup := func() {
		ln.Close()
		os.Remove(*listen)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		cleanup()
		os.Exit(0)
	}()

	log.Printf("ssh-agent-keyfilter: listening on %s -> upstream %s (%d allow rule(s))", *listen, *upstream, len(allowRules))

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("ssh-agent-keyfilter: accept: %v", err)
			cleanup()
			return
		}
		go serve(conn, *upstream, allow, logf)
	}
}

// serve handles one downstream connection: it opens a fresh upstream connection
// and serves the filtered agent over the downstream conn.
func serve(conn net.Conn, upstreamPath string, allow allowFunc, logf func(string, ...any)) {
	defer conn.Close()
	up, err := net.Dial("unix", upstreamPath)
	if err != nil {
		log.Printf("ssh-agent-keyfilter: dial upstream %s: %v", upstreamPath, err)
		return
	}
	defer up.Close()

	filtered := newFilteringAgent(agent.NewClient(up), allow, logf)
	if err := agent.ServeAgent(filtered, conn); err != nil && !errors.Is(err, io.EOF) {
		logf("ssh-agent-keyfilter: serve: %v", err)
	}
}

func chgrp(path, group string) error {
	g, err := user.LookupGroup(group)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return err
	}
	return os.Chown(path, -1, gid)
}
