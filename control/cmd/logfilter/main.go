// Linux FIFO reader. No raw input, secrets or pathnames in diagnostics.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

func notify(msg string) error {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return nil
	}
	conn, e := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if e != nil {
		return e
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, e = conn.Write([]byte(msg))
	return e
}
func writeLog(path string, data []byte) error {
	file, e := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer file.Close()
	info, e := file.Stat()
	if e != nil || !info.Mode().IsRegular() {
		return invalid
	}
	_, e = file.Write(data)
	return e
}

type reader struct {
	cfg stream
	buf []byte
}

func (r *reader) consume(f *filter, chunk []byte) error {
	r.buf = append(r.buf, chunk...)
	if len(r.buf) > 1<<20 {
		return invalid
	}
	last := bytes.LastIndexByte(r.buf, '\n')
	if last < 0 {
		return nil
	}
	if f.refresh() != nil {
		return invalid
	}
	var out bytes.Buffer
	for _, line := range bytes.SplitAfter(r.buf[:last+1], []byte{'\n'}) {
		if !f.private(line, r.cfg.Kind) {
			out.Write(line)
		}
	}
	clear(r.buf[:last+1])
	r.buf = r.buf[last+1:]
	if out.Len() > 0 {
		return writeLog(r.cfg.Sink, out.Bytes())
	}
	return nil
}
func run(file string, check bool) error {
	f := filter{path: file}
	if f.refresh() != nil {
		return invalid
	}
	ep, e := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if e != nil {
		return e
	}
	defer syscall.Close(ep)
	readers := map[int]*reader{}
	for _, s := range f.policy.Streams {
		info, e := os.Lstat(s.Pipe)
		if e != nil || info.Mode()&os.ModeNamedPipe == 0 || s.Sink == "" {
			return invalid
		}
		if check {
			continue
		}
		fd, e := syscall.Open(s.Pipe, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		defer syscall.Close(fd)
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
			return invalid
		}
		if syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, fd, &syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: int32(fd)}) != nil {
			return invalid
		}
		readers[fd] = &reader{cfg: s}
	}
	if check {
		return nil
	}
	if notify("READY=1") != nil {
		return invalid
	}
	last := time.Now()
	events := make([]syscall.EpollEvent, len(readers))
	buf := make([]byte, 65536)
	for {
		n, e := syscall.EpollWait(ep, events, 1000)
		if e == syscall.EINTR {
			continue
		}
		if e != nil {
			return e
		}
		for _, ev := range events[:n] {
			fd := int(ev.Fd)
			m, e := syscall.Read(fd, buf)
			if e == syscall.EAGAIN || e == syscall.EINTR {
				continue
			}
			if e != nil || m == 0 {
				return invalid
			}
			if readers[fd].consume(&f, buf[:m]) != nil {
				return invalid
			}
		}
		if time.Since(last) >= 2*time.Second {
			if f.refresh() != nil || notify("WATCHDOG=1") != nil {
				return invalid
			}
			last = time.Now()
		}
	}
}
func main() {
	p := flag.String("policy", "", "protected policy path")
	check := flag.Bool("check", false, "validate without consuming input")
	flag.Parse()
	if run(*p, *check) != nil {
		fmt.Fprintln(os.Stderr, "privacy filter stopped safely")
		os.Exit(1)
	}
}
