// Package cli implements the smtp-router commands: serve, admin and health.
package cli

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/thomasteoh/smtp-router/internal/audit"
	"github.com/thomasteoh/smtp-router/internal/auth"
	"github.com/thomasteoh/smtp-router/internal/config"
)

// AdminUsage describes the admin subcommands.
const AdminUsage = `usage: smtp-router admin <subcommand> [flags]

  add-client [-config file] [-note text] [-allowed-from a@x,b@x] <name>
        create an API key and save its hash to the config file.
        Restart a running router afterwards. To avoid the restart, use
        the console or POST /admin/clients instead.
  list-clients [-config file]
  usage        [-db file]    count sends by status and by account
  list-audit   [-db file] [-n 50]`

// Admin runs an admin subcommand, writing its output to w.
func Admin(w io.Writer, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing subcommand\n%s", AdminUsage)
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("admin "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "config file (default $SMTP_ROUTER_CONFIG)")
	dbPath := fs.String("db", "smtp-router.db", "audit database")
	note := fs.String("note", "", "note stored with the client")
	allowedFrom := fs.String("allowed-from", "", "comma-separated from addresses the client may use")
	n := fs.Int("n", 50, "number of rows")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch sub {
	case "add-client":
		if fs.NArg() != 1 {
			return fmt.Errorf("add-client needs exactly one name, after any flags\n%s", AdminUsage)
		}
		return addClient(w, *cfgPath, config.Client{Name: fs.Arg(0), Note: *note, AllowedFrom: splitList(*allowedFrom)})
	case "list-clients":
		return listClients(w, *cfgPath)
	case "usage":
		return usage(w, *dbPath)
	case "list-audit":
		return listAudit(w, *dbPath, *n)
	}
	return fmt.Errorf("unknown admin subcommand %q\n%s", sub, AdminUsage)
}

func addClient(w io.Writer, cfgPath string, c config.Client) error {
	path := config.ResolvePath(cfgPath)
	if path == "" {
		return fmt.Errorf("add-client needs -config or SMTP_ROUTER_CONFIG")
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if _, ok := cfg.Clients[c.Name]; ok {
		return fmt.Errorf("client %q already exists", c.Name)
	}
	key, err := auth.New().Generate(c.Name)
	if err != nil {
		return err
	}
	c.Key = auth.HashHex(key)
	if cfg.Clients == nil {
		cfg.Clients = map[string]config.Client{}
	}
	cfg.Clients[c.Name] = c
	if err := cfg.Save(path); err != nil {
		return err
	}
	fmt.Fprintf(w, "client=%s key=%s\n", c.Name, key)
	return nil
}

func listClients(w io.Writer, cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Clients)) {
		fmt.Fprintln(w, name)
	}
	return nil
}

func usage(w io.Writer, dbPath string) error {
	rows, err := auditRows(dbPath, 0)
	if err != nil {
		return err
	}
	byStatus, byFrom := map[string]int{}, map[string]int{}
	for _, r := range rows {
		byStatus[r.Status]++
		byFrom[r.From]++
	}
	for _, g := range []struct {
		title  string
		counts map[string]int
	}{{"by status", byStatus}, {"by account", byFrom}} {
		fmt.Fprintln(w, g.title+":")
		for _, k := range slices.Sorted(maps.Keys(g.counts)) {
			fmt.Fprintf(w, "  %-24s %d\n", k, g.counts[k])
		}
	}
	return nil
}

func listAudit(w io.Writer, dbPath string, n int) error {
	rows, err := auditRows(dbPath, n)
	if err != nil {
		return err
	}
	for _, r := range rows {
		fmt.Fprintf(w, "%s %-10s %-24s %-12s %-12s %s\n", r.TS, r.Client, r.From, r.Status, r.Provider, r.Error)
	}
	return nil
}

func auditRows(dbPath string, n int) ([]audit.Row, error) {
	ad, err := audit.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer ad.Close()
	return ad.List(n)
}

// Health checks a running router at url, or only the audit database when url
// is empty. The container image has no shell or curl, so its health check runs
// this.
func Health(w io.Writer, url, dbPath string) error {
	if url != "" {
		client := &http.Client{Timeout: 4 * time.Second}
		resp, err := client.Get(url)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s returned %s", url, resp.Status)
		}
	} else {
		ad, err := audit.Open(dbPath)
		if err != nil {
			return err
		}
		defer ad.Close()
		if _, err := ad.Count(""); err != nil {
			return err
		}
	}
	fmt.Fprintln(w, "ok")
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
