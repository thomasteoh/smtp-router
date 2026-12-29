// Command smtp-router is a small outbound email router.
//
// It accepts mail from your applications over an HTTP JSON API or SMTP,
// applies sender rules and per-account quotas, hands each message to an
// upstream provider (SMTP or HTTP API), records it in an audit log, and fires
// webhooks with the result. It does not receive inbound mail or store
// mailboxes.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/debug"

	"github.com/thomasteoh/smtp-router/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = ""

const usage = `usage: smtp-router <command> [flags]

commands:
  serve     run the router
  admin     manage clients and read the audit log
  health    check a running router
  version   print the version

Run "smtp-router <command> -h" for the flags of a command.`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(os.Stderr, "smtp-router %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func run(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	switch cmd {
	case "serve":
		var o cli.ServeOptions
		fs.StringVar(&o.ConfigPath, "config", "", "JSON config file (default $SMTP_ROUTER_CONFIG)")
		fs.StringVar(&o.Addr, "addr", ":8080", "HTTP listen address")
		fs.StringVar(&o.SMTPAddr, "smtp-addr", "", "SMTP relay listen address (empty disables the relay)")
		fs.StringVar(&o.SMTPTLSCert, "smtp-tls-cert", "", "certificate file, enables and requires STARTTLS on the relay")
		fs.StringVar(&o.SMTPTLSKey, "smtp-tls-key", "", "private key file for -smtp-tls-cert")
		fs.StringVar(&o.DBPath, "db", "smtp-router.db", "SQLite audit database")
		if err := fs.Parse(args); err != nil {
			return err
		}
		return cli.Serve(o)
	case "admin":
		return cli.Admin(os.Stdout, args)
	case "health":
		url := fs.String("url", "", "readiness URL of a running router, such as http://127.0.0.1:8080/readyz")
		db := fs.String("db", "smtp-router.db", "audit database to check when -url is not given")
		if err := fs.Parse(args); err != nil {
			return err
		}
		return cli.Health(os.Stdout, *url, *db)
	case "version", "-version", "--version":
		fmt.Println(buildVersion())
		return nil
	case "help", "-h", "-help", "--help":
		fmt.Println(usage)
		return nil
	}
	return fmt.Errorf("unknown command\n%s", usage)
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "dev"
}
