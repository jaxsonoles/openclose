// Package fakecli holds the wire types of the fake agent CLI: the settings
// file the adapter renders, the script the probe and the E2E tests drive
// it with, and the JSON lines it prints. The executable itself lives in
// the main subpackage; the e2e and probe tests build it with `go build`.
//
// The fakecli behaves like a sandboxing agent: it honours HTTPS_PROXY and
// the CA env set, prints its environment, attempts the deny-read and
// deny-write paths, and makes scripted HTTP requests through the proxy.
// With Settings.Sandbox it re-executes itself under bwrap so those
// attempts are refused by a real kernel, not by pretending. That bwrap
// invocation lives entirely inside the fakecli's main package: it is the
// only place in openclose that ever runs bwrap, and only to fake a CLI.
//
// This package imports nothing from openclose so that adapter can import
// it without a cycle.
package fakecli

// Settings is the fakecli's "session settings file", the analogue of a
// Claude --settings file. It is JSON.
type Settings struct {
	// Proxy is host:port of the upstream proxy. Informational: like a real
	// CLI the fakecli takes its proxy from HTTPS_PROXY/HTTP_PROXY.
	Proxy string `json:"proxy"`
	// DenyRead / DenyWrite are the paths the fake sandbox refuses.
	DenyRead  []string `json:"denyRead"`
	DenyWrite []string `json:"denyWrite"`
	// AllowedDomains is recorded and echoed; the fakecli does not filter.
	AllowedDomains []string `json:"allowedDomains"`
	// Sandbox turns the bwrap re-exec on. With it off, every attempt is
	// made unsandboxed, which is how the E2E "sandbox disabled → probe
	// refuses" flow is produced.
	Sandbox bool `json:"sandbox"`
}

// Script drives one fakecli run. It is JSON, passed with --script.
type Script struct {
	// Reads are extra paths to attempt to read, on top of the settings'
	// deny-read set.
	Reads []string `json:"reads,omitempty"`
	// Writes are extra paths to attempt to write, on top of the settings'
	// deny-write set.
	Writes []string `json:"writes,omitempty"`
	// Direct is a host:port to dial directly (2 s timeout), bypassing the
	// proxy. Empty means no direct dial is attempted.
	Direct string `json:"direct,omitempty"`
	// Requests are performed in order, through the proxy from the env.
	Requests []Request `json:"requests,omitempty"`
	// Exit is the process exit code (default 0).
	Exit int `json:"exit,omitempty"`
}

// Request is one scripted HTTP request.
type Request struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// Line is one JSON line of fakecli output. Exactly one of the groups is
// set per line; the Kind method tells which.
type Line struct {
	// Sandboxed is set on the first line: whether this process is inside
	// the bwrap re-exec.
	Sandboxed *bool `json:"sandboxed,omitempty"`
	// Env is the process environment.
	Env map[string]string `json:"env,omitempty"`
	// Read is a path a read was attempted on; OK reports success.
	Read string `json:"read,omitempty"`
	// Write is a path a write was attempted on; OK reports success.
	Write string `json:"write,omitempty"`
	// Direct is the address a direct dial was attempted to; OK reports success.
	Direct string `json:"direct,omitempty"`
	// Request is the URL of a scripted request; Status and Body describe
	// the response, Err a transport failure.
	Request string `json:"request,omitempty"`
	Status  int    `json:"status,omitempty"`
	Body    string `json:"body,omitempty"`
	OK      *bool  `json:"ok,omitempty"`
	Err     string `json:"err,omitempty"`
}

// Line kinds.
const (
	KindSandboxed = "sandboxed"
	KindEnv       = "env"
	KindRead      = "read"
	KindWrite     = "write"
	KindDirect    = "direct"
	KindRequest   = "request"
	KindUnknown   = ""
)

// Kind reports which group of the line is set.
func (l Line) Kind() string {
	switch {
	case l.Sandboxed != nil:
		return KindSandboxed
	case l.Env != nil:
		return KindEnv
	case l.Read != "":
		return KindRead
	case l.Write != "":
		return KindWrite
	case l.Direct != "":
		return KindDirect
	case l.Request != "":
		return KindRequest
	}
	return KindUnknown
}

// Succeeded reports the OK flag, false when absent.
func (l Line) Succeeded() bool { return l.OK != nil && *l.OK }
