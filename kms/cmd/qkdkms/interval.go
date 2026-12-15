package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"syscall"
	"time"
)

// cmdInterval shows or changes how often a fresh key goes into the radio, keeping the rest of the config
// Both Pis need the same value: the slave parks its radio after three of its own intervals without a rotation
func cmdInterval(args []string) {
	fs := flag.NewFlagSet("interval", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "config file")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: qkdkms interval [-config file] [duration, e.g. 2m, 5m, 1h]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() > 1 {
		fs.Usage()
		os.Exit(2)
	}
	c := load(*path)
	if fs.NArg() == 0 {
		fmt.Printf("every %s, %s\n", c.Interval.Duration, failClosedText(c.KeyMaxAge()))
		return
	}
	d, err := time.ParseDuration(fs.Arg(0))
	if err != nil {
		die("%q is not a duration: write it like 2m, 5m or 1h", fs.Arg(0))
	}
	old := c.Interval.Duration
	c.Interval.Duration = d
	if err := c.Validate(); err != nil {
		die("%v", err)
	}
	if err := rewriteConfig(*path, c.Marshal()); errors.Is(err, os.ErrPermission) {
		die("changing the interval rewrites %s: run it with sudo", *path)
	} else if err != nil {
		die("%v", err)
	}
	fmt.Printf("interval %s -> %s, %s (previous config kept as %s.bak)\n", old, d, failClosedText(c.KeyMaxAge()), *path)
	if serviceActive() {
		run("systemctl", "restart", "qkdkms")
		fmt.Println("service restarted")
	}
	fmt.Printf("set the same on the other Pi: sudo qkdkms interval %s\n", fs.Arg(0))
}

func failClosedText(age time.Duration) string {
	if age <= 0 {
		return "radios never parked"
	}
	return fmt.Sprintf("radios parked after %s without a rotation", age)
}

// rewriteConfig replaces the file in one rename with the old owner and mode, keeping the old file as .bak
func rewriteConfig(path string, b []byte) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot read its owner", path)
	}
	tmp := path + ".new"
	os.Remove(tmp)
	if err := writeOwned(tmp, b, st.Mode().Perm(), int(sys.Uid), int(sys.Gid), true); err != nil {
		os.Remove(tmp)
		return err
	}
	os.Remove(path + ".bak")
	if err := os.Link(path, path+".bak"); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
