package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/notifier"
)

// Rotator manages automated background TLS certificate rotation.
type Rotator struct {
	mu       sync.RWMutex
	cert     *tls.Certificate
	ca       *CA
	certPath string
	keyPath  string
	logger   *slog.Logger
	notifier *notifier.Notifier
}

// NewRotator creates a new TLS certificate rotator.
func NewRotator(ca *CA, certPath, keyPath string, logger *slog.Logger, notif *notifier.Notifier) (*Rotator, error) {
	r := &Rotator{
		ca:       ca,
		certPath: certPath,
		keyPath:  keyPath,
		logger:   logger,
		notifier: notif,
	}
	if err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

// load reads the certificate from disk and stores it in memory safely.
func (r *Rotator) load() error {
	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return err
	}

	r.mu.Lock()
	r.cert = &cert
	r.mu.Unlock()
	return nil
}

// GetCertificateFunc provides the dynamic lookup closure for tls.Config.
func (r *Rotator) GetCertificateFunc() func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		r.mu.RLock()
		defer r.mu.RUnlock()
		return r.cert, nil
	}
}

// Start begins the background check loop to rotate certificates before they expire.
func (r *Rotator) Start(ctx context.Context) {
	// Check every day
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()

	// Initial check on boot (in case it expired while gateway was offline)
	r.checkAndRotate()

	for {
		select {
		case <-ctx.Done():
			r.logger.Info("shutting down TLS certificate rotator")
			return
		case <-ticker.C:
			r.checkAndRotate()
		}
	}
}

func (r *Rotator) checkAndRotate() {
	r.mu.RLock()
	cert := r.cert
	r.mu.RUnlock()

	if cert == nil || len(cert.Certificate) == 0 {
		return
	}

	x509Cert, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		r.logger.Error("failed to parse stored cert for rotation check", "error", err)
		return
	}

	// If the cert expires within 7 days, rotate it immediately
	timeUntilExpiry := time.Until(x509Cert.NotAfter)
	if timeUntilExpiry < 7*24*time.Hour {
		r.logger.Info("server certificate is near expiration, rotating...", "expires_in", timeUntilExpiry)
		_, _, err := r.ca.IssueServerCert()
		if err != nil {
			r.logger.Error("failed to remotely overwrite server certificate", "error", err)
			if r.notifier != nil {
				r.notifier.Alert("critical", fmt.Sprintf("📜 <b>System Alert</b>\nScheduled TLS Certificate rotation failed.\n%s until expiration.", timeUntilExpiry.Round(time.Hour).String()))
			}
			return
		}

		if err := r.load(); err != nil {
			r.logger.Error("failed to reload rotated server certificate into memory", "error", err)
			return
		}

		r.logger.Info("server certificate successfully rotated and loaded into live TLS config")
	}
}
