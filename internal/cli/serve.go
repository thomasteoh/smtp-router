package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/thomasteoh/smtp-router/internal/audit"
	"github.com/thomasteoh/smtp-router/internal/auth"
	"github.com/thomasteoh/smtp-router/internal/config"
	"github.com/thomasteoh/smtp-router/internal/oidc"
	"github.com/thomasteoh/smtp-router/internal/portal"
	"github.com/thomasteoh/smtp-router/internal/queue"
	"github.com/thomasteoh/smtp-router/internal/ratelimit"
	"github.com/thomasteoh/smtp-router/internal/rules"
	"github.com/thomasteoh/smtp-router/internal/server"
	"github.com/thomasteoh/smtp-router/internal/smtprelay"
	"github.com/thomasteoh/smtp-router/internal/webhook"
)

// shutdownTimeout is how long a stopping router waits for sends in progress.
const shutdownTimeout = 25 * time.Second

// ServeOptions are the settings of the serve command.
type ServeOptions struct {
	ConfigPath  string
	Addr        string // HTTP listen address
	SMTPAddr    string // SMTP relay listen address (empty = no relay)
	SMTPTLSCert string // certificate and key files that enable STARTTLS
	SMTPTLSKey  string
	DBPath      string
}

// Serve runs the HTTP API and, when an address is given, the SMTP relay. It
// returns after SIGINT or SIGTERM, once sends in progress have finished.
func Serve(o ServeOptions) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return serve(ctx, o)
}

func serve(ctx context.Context, o ServeOptions) error {
	cfg, err := config.Load(o.ConfigPath)
	if err != nil {
		return err
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	for _, w := range cfg.Warnings() {
		log.Printf("config: warning: %s", w)
	}

	ad, err := audit.Open(o.DBPath)
	if err != nil {
		return err
	}
	defer ad.Close()

	// The config holds hashed keys, which is what Add expects.
	au := auth.New()
	for name, c := range cfg.Clients {
		au.Add(name, c.Key)
	}

	// Quota counters live in memory. Restore them from the audit log, or a
	// restart would hand every account a fresh quota.
	lim := ratelimit.New()
	usage, err := ad.UsageAt(time.Now())
	if err != nil {
		return err
	}
	for from, u := range usage {
		lim.Seed(from, u.Day, u.Month)
	}

	hook := webhook.New(cfg.Webhooks)
	var verifier *oidc.Verifier
	if cfg.OIDC != nil {
		verifier = oidc.New(oidc.Config{
			Issuer:     cfg.OIDC.Issuer,
			ClientID:   cfg.OIDC.ClientID,
			AdminRole:  cfg.OIDC.AdminRole,
			RolesClaim: cfg.OIDC.RolesClaim,
		})
	}
	s, err := server.New(cfg, au, ad, lim, rules.New(cfg.Allowlist, cfg.Denylist), hook, verifier)
	if err != nil {
		return err
	}
	s.SetConfigPath(config.ResolvePath(o.ConfigPath))
	if cfg.OIDC != nil {
		s.SetPortal(portal.New(portal.Config{
			ClientID:     cfg.OIDC.ClientID,
			ClientSecret: cfg.OIDC.ClientSecret,
			Scopes:       cfg.OIDC.Scopes,
			RedirectURL:  cfg.OIDC.RedirectURL,
			Brand:        cfg.Brand,
		}, verifier))
	}

	// Background work stops when runCtx is cancelled, and wg waits for it.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	fatal := make(chan error, 2)

	prune := []func(time.Time) (int, error){ad.Prune}
	if cfg.Queue.Enabled {
		path := cfg.Queue.DBPath
		if path == "" {
			path = o.DBPath + ".queue"
		}
		store, err := queue.Open(path)
		if err != nil {
			return err
		}
		defer store.Close()
		pool := queue.NewPool(store, queue.Config{
			Workers:    cfg.Queue.Workers,
			Batch:      cfg.Queue.Batch,
			MaxSize:    cfg.Queue.MaxSize,
			MaxRetries: cfg.Queue.MaxRetries,
			RetryBase:  time.Duration(cfg.Queue.RetryBase) * time.Second,
		}, s.DeliverJob)
		if _, err := pool.Recover(); err != nil {
			return err
		}
		s.SetQueue(pool)
		prune = append(prune, store.Prune)
		wg.Go(func() { pool.Run(runCtx) })
	}
	if cfg.RetentionDays > 0 {
		wg.Go(func() { pruneDaily(runCtx, cfg.RetentionDays, prune) })
	}

	var relay *smtprelay.Server
	if o.SMTPAddr != "" {
		tlsConfig, err := relayTLS(o.SMTPTLSCert, o.SMTPTLSKey)
		if err != nil {
			return err
		}
		relay = smtprelay.New(smtprelay.Config{
			Addr:     o.SMTPAddr,
			Hostname: cfg.Hostname,
			Auth:     s,
			Deliver:  s,
			TLS:      tlsConfig,
		})
		if err := relay.Listen(); err != nil {
			return err
		}
		if tlsConfig == nil {
			log.Printf("smtp relay: no certificate configured, client keys are sent unencrypted. Only expose %s on a trusted network", o.SMTPAddr)
		}
		log.Printf("smtp relay listening on %s", relay.Addr())
		go func() {
			if err := relay.Serve(runCtx); err != nil {
				fatal <- err
			}
		}()
	}

	srv := &http.Server{
		Addr:              o.Addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		// Covers reading the body plus the 60s a delivery may take.
		WriteTimeout: 130 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	go func() {
		log.Printf("http listening on %s (db %s)", o.Addr, o.DBPath)
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			fatal <- err
		}
	}()

	var result error
	select {
	case <-ctx.Done():
		log.Printf("shutting down")
	case result = <-fatal:
	}

	// Stop taking work, let current sends finish, then flush their webhooks.
	cancel()
	stopCtx, stopCancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer stopCancel()
	var stopping sync.WaitGroup
	stopping.Go(func() { _ = srv.Shutdown(stopCtx) })
	if relay != nil {
		stopping.Go(func() { relay.Shutdown(stopCtx) })
	}
	stopping.Go(func() { waitFor(stopCtx, &wg) })
	stopping.Wait()
	hook.Close(stopCtx)
	return result
}

func waitFor(ctx context.Context, wg *sync.WaitGroup) {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// relayTLS builds the STARTTLS config, or nil when no certificate is given.
// The files are read again for every handshake, so a renewed certificate is
// used without a restart.
func relayTLS(cert, key string) (*tls.Config, error) {
	if cert == "" && key == "" {
		return nil, nil
	}
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		return nil, fmt.Errorf("smtp relay certificate: %w", err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(cert, key)
			return &c, err
		},
	}, nil
}

// pruneDaily deletes old rows at startup and then once a day.
func pruneDaily(ctx context.Context, days int, prune []func(time.Time) (int, error)) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		cutoff := time.Now().AddDate(0, 0, -days)
		for _, f := range prune {
			if _, err := f(cutoff); err != nil {
				log.Printf("retention: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
