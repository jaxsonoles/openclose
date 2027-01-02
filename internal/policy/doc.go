// Package policy reads and appends ~/.config/openclose/policy.
//
// Line format, one directive per line, `#` comments:
//
//	bind NAME host [--body]
//	allow host
//	allow-http host
//	allow-read /abs/path
//
// Every mutating call refuses when OC_SANDBOX=1 is set (i.e. from inside an
// openclose session); the file is also on the sandbox deny-read set.
package policy
