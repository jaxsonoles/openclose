// Package probe verifies that the agent CLI's sandbox is actually enforcing
// the session settings before openclose reveals anything. Results are cached
// by a hash of (CLI binary, CLI version, bwrap version, session settings,
// deny sets) so the cached path adds no launch latency.
package probe
