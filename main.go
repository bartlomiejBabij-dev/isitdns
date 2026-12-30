// Command isitdns answers the oldest question in operations: is it DNS?
//
// It checks a connection layer by layer (DNS, TCP, TLS, HTTP), names the one
// that is broken, says whose problem that is and what helps.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/bartlomiejBabij-dev/isitdns/internal/cli"
)

// version is set by the release build.
var version = ""

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.New(versionString()).Run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func versionString() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v") // go install …@v1.2.3
	}
	return "dev"
}
