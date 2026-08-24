// Package settings generates the per-session settings file for the agent
// CLI (via the adapter), hashes the CLI's persistent settings files at
// session start and end, and detects drift between sessions.
package settings
