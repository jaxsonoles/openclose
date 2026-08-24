// Package doctor runs environment checks: bwrap version, user namespaces,
// installed CLI versions, CA presence, a live sandbox probe, settings drift
// (with --ack-drift), git-tracked .env files, URL-with-userinfo values,
// nested .env files, and TLS failures from the last session.
package doctor
