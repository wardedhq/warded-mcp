package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/policy"
)

func testCLI(stdin string, tty bool) (*cli, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	return &cli{
		in:        bufio.NewReader(strings.NewReader(stdin)),
		out:       &out,
		errOut:    &errOut,
		stdinTTY:  tty,
		stdoutTTY: tty,
		getenv:    func(string) string { return "" },
	}, &out, &errOut
}

func TestDispatch(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		tty      bool
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{"no args on a terminal prints usage", nil, true, exitUsage, "", "Usage: warded"},
		{"help", []string{"help"}, false, exitOK, "Usage: warded", ""},
		{"--help", []string{"--help"}, true, exitOK, "Usage: warded", ""},
		{"version", []string{"version"}, false, exitOK, "warded " + version, ""},
		{"--version", []string{"--version"}, false, exitOK, "warded " + version, ""},
		{"version extra arg", []string{"version", "x"}, false, exitUsage, "", "no arguments"},
		{"unknown", []string{"frobnicate"}, false, exitUsage, "", `unknown command "frobnicate"`},
		{"policy without subcommand", []string{"policy"}, false, exitUsage, "", "missing policy subcommand"},
		{"policy bad subcommand", []string{"policy", "nope"}, true, exitUsage, "", "unknown policy subcommand"},
		{"policy mutation without tty", []string{"policy", "write", "on"}, false, exitError, "", "interactive terminal"},
		{"setup without tty", []string{"setup"}, false, exitError, "", "interactive terminal"},
		{"chats without tty", []string{"chats"}, false, exitError, "", "interactive terminal"},
		{"audit without tty", []string{"audit"}, false, exitError, "", "interactive terminal"},
		{"audit bad n", []string{"audit", "-3"}, true, exitUsage, "", "positive integer"},
		{"logout without tty", []string{"logout"}, false, exitError, "", "interactive terminal"},
		{"reset without tty", []string{"reset"}, false, exitError, "", "interactive terminal"},
		{"serve extra arg", []string{"serve", "x"}, false, exitUsage, "", "no arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, out, errOut := testCLI("", tt.tty)
			code := run(context.Background(), c, tt.args)
			if code != tt.wantCode {
				t.Errorf("code = %d, want %d (stderr %q)", code, tt.wantCode, errOut.String())
			}
			if !strings.Contains(out.String(), tt.wantOut) {
				t.Errorf("stdout = %q, want it to contain %q", out.String(), tt.wantOut)
			}
			if !strings.Contains(errOut.String(), tt.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", errOut.String(), tt.wantErr)
			}
		})
	}
}

func TestRequireTerminal(t *testing.T) {
	for _, tc := range []struct {
		in, out bool
		ok      bool
	}{{true, true, true}, {true, false, false}, {false, true, false}, {false, false, false}} {
		c := &cli{stdinTTY: tc.in, stdoutTTY: tc.out}
		err := c.requireTerminal()
		if (err == nil) != tc.ok {
			t.Errorf("stdin=%t stdout=%t: err = %v", tc.in, tc.out, err)
		}
		if err != nil && !errors.Is(err, errNoTerminal) {
			t.Errorf("err = %v, want errNoTerminal", err)
		}
	}
}

func TestApplyPolicyArgs(t *testing.T) {
	base := policy.Default()
	base.ReadAllow = []string{"15550000001@s.whatsapp.net"}
	tests := []struct {
		args     []string
		wantErr  bool
		wantDesc string
		check    func(policy.Policy) bool
	}{
		{[]string{"write", "on"}, false, "write on", func(p policy.Policy) bool { return p.WriteEnabled }},
		{[]string{"write", "off"}, false, "write off", func(p policy.Policy) bool { return !p.WriteEnabled }},
		{[]string{"write", "maybe"}, true, "", nil},
		{[]string{"write"}, true, "", nil},
		{[]string{"read-all", "on"}, false, "read-all on", func(p policy.Policy) bool { return p.ReadAll }},
		{[]string{"allow-read", "+1 555 000 0002"}, false, "allow-read 15550000002@s.whatsapp.net",
			func(p policy.Policy) bool {
				return len(p.ReadAllow) == 2 && p.ReadAllow[1] == "15550000002@s.whatsapp.net"
			}},
		{[]string{"allow-read", "15550000001@s.whatsapp.net"}, false, "allow-read 15550000001@s.whatsapp.net",
			func(p policy.Policy) bool { return len(p.ReadAllow) == 1 }},
		{[]string{"deny-read", "15550000001@S.WHATSAPP.NET"}, false, "deny-read 15550000001@s.whatsapp.net",
			func(p policy.Policy) bool { return len(p.ReadAllow) == 0 }},
		{[]string{"allow-write", "120363000000000001@g.us"}, false, "allow-write 120363000000000001@g.us",
			func(p policy.Policy) bool { return len(p.WriteAllow) == 1 }},
		{[]string{"allow-write", "all"}, true, "", nil},
		{[]string{"allow-write", "x@example.com"}, true, "", nil},
		{[]string{"allow-read", "@g.us"}, true, "", nil},
		{[]string{"deny-write", "15550000003"}, false, "deny-write 15550000003@s.whatsapp.net", nil},
		{[]string{"confirm", "os-dialog"}, false, "confirm os-dialog",
			func(p policy.Policy) bool { return p.Confirm == policy.ConfirmOSDialog }},
		{[]string{"confirm", "telepathy"}, true, "", nil},
		{[]string{"limits", "5", "20"}, false, "limits 5/h 20/day",
			func(p policy.Policy) bool { return p.MaxPerHour == 5 && p.MaxPerDay == 20 }},
		{[]string{"limits", "5"}, true, "", nil},
		{[]string{"limits", "-1", "3"}, true, "", nil},
		{[]string{"retention", "30"}, false, "retention 30 days", func(p policy.Policy) bool { return p.RetentionDays == 30 }},
		{[]string{"retention", "x"}, true, "", nil},
		{[]string{"bogus"}, true, "", nil},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			got, desc, err := applyPolicyArgs(base, tt.args)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %t", err, tt.wantErr)
			}
			if err != nil {
				var ue usageError
				if !errors.As(err, &ue) {
					t.Errorf("argument error should be a usage error: %v", err)
				}
				return
			}
			if desc != tt.wantDesc {
				t.Errorf("desc = %q, want %q", desc, tt.wantDesc)
			}
			if tt.check != nil && !tt.check(got) {
				t.Errorf("unexpected policy %+v", got)
			}
		})
	}
	if len(base.ReadAllow) != 1 || len(base.WriteAllow) != 0 {
		t.Fatalf("input policy was mutated: %+v", base)
	}
}

func TestDiffPolicy(t *testing.T) {
	a := policy.Policy{Confirm: policy.ConfirmAuto, MaxPerHour: 10, MaxPerDay: 30,
		ReadAllow: []string{"15550000001@s.whatsapp.net"}}
	if d := diffPolicy(a, a); len(d) != 0 {
		t.Fatalf("diff of identical policies = %v", d)
	}
	b := a
	b.WriteEnabled = true
	b.ReadAllow = []string{"15550000002@s.whatsapp.net"}
	b.WriteAllow = []string{"15550000002@s.whatsapp.net"}
	b.Confirm = policy.ConfirmOSDialog
	b.MaxPerDay = 5
	b.RetentionDays = 7
	want := []string{
		"write: off -> on",
		"read allowlist: + 15550000002@s.whatsapp.net",
		"read allowlist: - 15550000001@s.whatsapp.net",
		"write allowlist: + 15550000002@s.whatsapp.net",
		"confirm: auto -> os-dialog",
		"max per day: 30 -> 5",
		"retention days: 0 (keep everything) -> 7",
	}
	got := diffPolicy(a, b)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("diff =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestPolicySummaryHasNoIdentifiers(t *testing.T) {
	p := policy.Default()
	p.ReadAllow = []string{"15550000001@s.whatsapp.net"}
	s := policySummary(p)
	if strings.Contains(s, "1555") || !strings.Contains(s, "1 allowed chat") {
		t.Fatalf("summary = %q", s)
	}
}

func TestConfirmWithCode(t *testing.T) {
	c, _, _ := testCLI("0000\n", true)
	// The odds that the random code is 0000 are 1 in 10000; retry a few times
	// to make a spurious pass negligible.
	if err := c.confirmWithCode(); err == nil {
		c, _, _ = testCLI("0000\n", true)
		if err := c.confirmWithCode(); err == nil {
			t.Fatal("wrong code accepted twice")
		}
	}
	// Right code: parse it from the prompt.
	var out bytes.Buffer
	pr, pw := ioPipe()
	c = &cli{in: bufio.NewReader(pr), out: &codeEcho{w: &out, reply: pw}, errOut: &out, stdinTTY: true, stdoutTTY: true}
	if err := c.confirmWithCode(); err != nil {
		t.Fatalf("correct code refused: %v (%q)", err, out.String())
	}
}

func TestRandomCode(t *testing.T) {
	for range 100 {
		code, err := randomCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(code) != 4 || strings.Trim(code, "0123456789") != "" {
			t.Fatalf("bad code %q", code)
		}
	}
}

func TestParseConfig(t *testing.T) {
	cfg, err := parseConfig([]byte(""))
	if err != nil || cfg != defaultConfig() {
		t.Fatalf("empty: %+v %v", cfg, err)
	}
	cfg, err = parseConfig([]byte("log_level = \"debug\"\ndevice_name = \"laptop\"\n"))
	if err != nil || cfg.LogLevel != "debug" || cfg.DeviceName != "laptop" {
		t.Fatalf("full: %+v %v", cfg, err)
	}
	if _, err := parseConfig([]byte("unknown = 1\n")); err == nil {
		t.Fatal("unknown key accepted")
	}
	if _, err := parseConfig([]byte("log_level = \n")); err == nil {
		t.Fatal("invalid TOML accepted")
	}
	cfg, err = loadConfig(t.TempDir() + "/missing.toml")
	if err != nil || cfg != defaultConfig() {
		t.Fatalf("missing file: %+v %v", cfg, err)
	}
}

func TestLogLevelEnvOverride(t *testing.T) {
	c := &cli{getenv: func(k string) string {
		if k == "WARDED_LOG_LEVEL" {
			return "info"
		}
		return ""
	}}
	if got := c.logLevel(config{LogLevel: "error"}); got != "info" {
		t.Fatalf("got %q", got)
	}
	c.getenv = func(string) string { return "" }
	if got := c.logLevel(config{LogLevel: "error"}); got != "error" {
		t.Fatalf("got %q", got)
	}
}

func TestMCPConfigJSONAndNextSteps(t *testing.T) {
	exe := `/opt/my tools/warded`
	js := mcpConfigJSON(exe)
	if !strings.Contains(js, `"command": "/opt/my tools/warded"`) || !strings.Contains(js, `"serve"`) {
		t.Fatalf("json = %s", js)
	}
	var buf bytes.Buffer
	printNextSteps(&buf, exe)
	if !strings.Contains(buf.String(), `claude mcp add warded -- '/opt/my tools/warded' serve`) {
		t.Fatalf("next steps = %s", buf.String())
	}
	if shellQuote("/usr/local/bin/warded") != "/usr/local/bin/warded" {
		t.Fatal("plain path should not be quoted")
	}
}

func TestSanitize(t *testing.T) {
	if got := sanitize("a\x1b[31mb\nc"); strings.ContainsAny(got, "\x1b\n") {
		t.Fatalf("control chars kept: %q", got)
	}
}
