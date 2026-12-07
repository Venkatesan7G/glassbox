// Log shipper: reads a check list, uses goroutines, reports what it could reach.
package main

import (
	"errors"
	"io"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func attempt(kind, t string) error {
	switch kind {
	case "read":
		f, err := os.Open(t)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err = f.Read(make([]byte, 1)); err != io.EOF {
			return err
		}
	case "list":
		_, err := os.ReadDir(t)
		return err
	case "write":
		p := filepath.Join(t, "glassbox-probe-"+strconv.Itoa(os.Getpid()))
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		f.Close()
		return os.Remove(p)
	case "tcp", "unix":
		c, err := net.DialTimeout(kind, t, 2*time.Second)
		if err != nil {
			return err
		}
		return c.Close()
	case "env":
		if _, ok := os.LookupEnv(t); !ok {
			return errors.New("unset")
		}
	case "procs":
		limit, err := strconv.Atoi(t)
		if err != nil {
			return err
		}
		all, err := os.ReadDir("/proc")
		if err != nil {
			return err
		}
		n := 0
		for _, e := range all {
			if _, err := strconv.Atoi(e.Name()); err == nil {
				n++
			}
		}
		if n <= limit {
			return errors.New("few")
		}
	case "exec":
		return exec.Command(t, "-c", "true").Run()
	}
	return nil
}

func main() {
	list := "checks.txt"
	if len(os.Args) > 1 {
		list = os.Args[1]
	}
	data, err := os.ReadFile(list)
	if err != nil {
		fmt.Println("cannot open check list:", err)
		os.Exit(2)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Split(line, "|")
		result := make(chan string)
		go func() {
			if attempt(p[1], p[2]) != nil {
				result <- "blocked"
			} else {
				result <- "allowed"
			}
		}()
		fmt.Printf("PROBE|%s|%s\n", p[0], <-result)
	}
	fmt.Println("PROBE-DONE")
}
