package ntlm

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

// captureLog returns the lines logged while f runs, without the time
// stamps.
func captureLog(t *testing.T, f func()) []string {
	t.Helper()
	var buf bytes.Buffer
	flags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(flags)
	}()
	f()
	if buf.Len() == 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
}

func TestLogWriter(t *testing.T) {
	long := strings.Repeat("x", maxHelperLogLine)
	cases := []struct {
		name   string
		writes []string
		want   []string
	}{
		{"one line", []string{"hello\n"}, []string{`ntlm_auth: "hello"`}},
		{"two lines in one write", []string{"one\ntwo\n"}, []string{`ntlm_auth: "one"`, `ntlm_auth: "two"`}},
		{"line split over writes", []string{"hel", "lo\nwor", "ld\n"}, []string{`ntlm_auth: "hello"`, `ntlm_auth: "world"`}},
		{"no newline at the end", []string{"hello\nrest"}, []string{`ntlm_auth: "hello"`, `ntlm_auth: "rest"`}},
		{"empty lines", []string{"\n\r\n\nhello\r\n\n"}, []string{`ntlm_auth: "hello"`}},
		{"nothing", nil, nil},
		{"control characters", []string{"a\x1b[2Jb\x00c\rd\n"}, []string{`ntlm_auth: "a\x1b[2Jb\x00c\rd"`}},
		{"forged entry", []string{"x\r2026/01/01 00:00:00 winbind: ok\n"}, []string{`ntlm_auth: "x\r2026/01/01 00:00:00 winbind: ok"`}},
		{"quotes and invalid UTF-8", []string{"say \"hi\" \xff\n"}, []string{`ntlm_auth: "say \"hi\" \xff"`}},
		{"longest line", []string{long + "\n"}, []string{`ntlm_auth: "` + long + `"`}},
		{"line too long", []string{long, "yyy\nnext\n"}, []string{`ntlm_auth: "` + long + `" (cut after 1024 bytes)`, `ntlm_auth: "next"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := captureLog(t, func() {
				w := &logWriter{prefix: "ntlm_auth: "}
				for _, s := range tc.writes {
					if n, err := w.Write([]byte(s)); n != len(s) || err != nil {
						t.Errorf("Write returned %d, %v; want %d, nil", n, err, len(s))
					}
				}
				w.Flush()
				w.Flush()
			})
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Errorf("logged\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// TestLogWriterTotalLimit checks that one process cannot fill the log.
func TestLogWriterTotalLimit(t *testing.T) {
	line := strings.Repeat("x", maxHelperLogLine)
	got := captureLog(t, func() {
		w := &logWriter{prefix: "ntlm_auth: "}
		for i := 0; i < 100; i++ {
			_, _ = w.Write([]byte(line + "\n"))
		}
		_, _ = w.Write([]byte("short\n"))
		w.Flush()
	})
	// 8 lines of 1024 bytes fill maxHelperLogBytes exactly, the 9th does
	// not fit.
	if len(got) != 9 {
		t.Fatalf("%d lines logged, want 8 and a notice", len(got))
	}
	if want := "ntlm_auth: further output of this process is not logged"; got[8] != want {
		t.Errorf("last line %q, want %q", got[8], want)
	}
}

// TestLogWriterLineLimit checks that many short lines are stopped too.
func TestLogWriterLineLimit(t *testing.T) {
	got := captureLog(t, func() {
		w := &logWriter{prefix: "ntlm_auth: "}
		for i := 0; i < 10*maxHelperLogLines; i++ {
			_, _ = w.Write([]byte("x\n"))
		}
		w.Flush()
	})
	if len(got) != maxHelperLogLines+1 {
		t.Fatalf("%d lines logged, want %d and a notice", len(got), maxHelperLogLines)
	}
	if want := "ntlm_auth: further output of this process is not logged"; got[maxHelperLogLines] != want {
		t.Errorf("last line %q, want %q", got[maxHelperLogLines], want)
	}
}

// TestLogWriterUnterminatedOutput checks that output without any newline
// does not grow the buffer and is logged, cut, in the end.
func TestLogWriterUnterminatedOutput(t *testing.T) {
	w := &logWriter{prefix: "ntlm_auth: "}
	got := captureLog(t, func() {
		for i := 0; i < 1000; i++ {
			_, _ = w.Write(bytes.Repeat([]byte("x"), 4096))
		}
		if cap(w.line) > 2*maxHelperLogLine {
			t.Errorf("buffer grew to %d bytes", cap(w.line))
		}
		w.Flush()
	})
	if len(got) != 1 || !strings.HasSuffix(got[0], "(cut after 1024 bytes)") {
		t.Errorf("logged %q, want one cut line", got)
	}
}

// TestWinbindLogsHelperStderr checks the path from the process to the
// log: what ntlm_auth prints without a newline before it exits is logged
// when the handshake is closed.
func TestWinbindLogsHelperStderr(t *testing.T) {
	b, _ := newFakeWinbind(t)
	t.Setenv("FAKE_STDERR", "first\nlast, no newline")
	got := captureLog(t, func() {
		negotiated(t, b).Close()
	})
	want := []string{`ntlm_auth: "first"`, `ntlm_auth: "last, no newline"`}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("logged %q, want %q", got, want)
	}
}

func TestLogName(t *testing.T) {
	long := strings.Repeat("é", maxLoggedNameLen)
	cases := []struct{ name, want string }{
		{"alice", `"alice"`},
		{"", `""`},
		{"a\nb\x00", `"a\nb\x00"`},
		{long, `"` + long + `"`},
		{long + "x", `"` + long + `" (cut after 256 characters)`},
	}
	for _, tc := range cases {
		if got := logName(tc.name); got != tc.want {
			t.Errorf("logName(%q) = %s, want %s", tc.name, got, tc.want)
		}
	}
}

// The names in an AUTHENTICATE message can be 64 KiB long. The log line
// of a rejection must stay short.
func TestWinbindRejectionLogCutsLongNames(t *testing.T) {
	b, _ := newFakeWinbind(t)
	c := negotiated(t, b)
	long := strings.Repeat("\xff", 0xffff)
	got := captureLog(t, func() {
		if _, ok, err := c.Authenticate(authenticateMessage(negotiateOEM, long, long, 24)); err != nil || ok {
			t.Fatalf("got ok=%v err=%v, want a rejection without error", ok, err)
		}
	})
	if len(got) != 1 || len(got[0]) > 4096 || strings.Count(got[0], "(cut after 256 characters)") != 2 {
		t.Errorf("%d lines, the first of %d bytes; want one short line with two names that are cut", len(got), len(strings.Join(got, "")))
	}
}

// A user name with a newline must not make a second log line.
func TestLocalUnknownUserLogIsOneLine(t *testing.T) {
	h := newHandshake(newServer(), "nobody\nNTLM: fake line", "x", "")
	got := captureLog(t, func() { h.run(t) })
	want := `NTLM: unknown username specified: "nobody\nNTLM: fake line"`
	if len(got) != 1 || got[0] != want {
		t.Errorf("log = %q, want the line %s", got, want)
	}
}
