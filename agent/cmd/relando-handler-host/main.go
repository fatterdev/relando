// Command relando-handler-host is the subprocess handler host child
// (ADR-0010 isolation review §5): a short-lived process that runs one pack
// handler or bundle-engine wasm invocation while every capability call is
// proxied to the parent Agent over framed stdio IPC. It ships and upgrades
// with the Agent binary; the parent requires an exact protocol, Agent API,
// guest ABI, and build id match.
package main

import "github.com/fatterdev/relando/agent/internal/handlerhost"

func main() {
	handlerhost.Main()
}
