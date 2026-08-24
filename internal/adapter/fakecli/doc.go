// Package fakecli is a test double for an agent CLI. Its binary (built from
// this package's main in cmd form by the e2e tests) honours HTTPS_PROXY and
// the CA env set, reads its environment, attempts .env and state-dir reads,
// attempts a settings write, and makes scripted HTTP requests so the seven
// E2E flows can run under real bwrap without any real agent CLI.
package fakecli
