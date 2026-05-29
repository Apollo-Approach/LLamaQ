package tls

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/notifier"
)

// ConfigureServer sets up TLS on the HTTP server based on the config mode.
// Modes:
//   - "off":      plain HTTP, no TLS
//   - "optional": TLS enabled, client certs accepted but not required
//   - "strict":   full mTLS, client cert required
func ConfigureServer(server *http.Server, cfg config.TLSConfig, dataDir string, logger *slog.Logger, notif *notifier.Notifier) (*Rotator, error) {
	if cfg.Mode == "off" {
		logger.Info("TLS disabled — running plain HTTP")
		return nil, nil
	}

	// Load or create CA
	ca, err := LoadOrCreateCA(dataDir)
	if err != nil {
		return nil, fmt.Errorf("initializing CA: %w", err)
	}
	logger.Info("CA loaded", "path", dataDir)

	// Ensure server cert exists
	if !fileExists(cfg.Cert) || !fileExists(cfg.Key) {
		certPath, keyPath, err := ca.IssueServerCert()
		if err != nil {
			return nil, fmt.Errorf("issuing server cert: %w", err)
		}
		cfg.Cert = certPath
		cfg.Key = keyPath
		logger.Info("server certificate issued", "cert", certPath)
	}

	// Initialize the Autocyling Rotator
	rotator, err := NewRotator(ca, cfg.Cert, cfg.Key, logger, notif)
	if err != nil {
		return nil, fmt.Errorf("initializing TLS rotator: %w", err)
	}

	// Build CA cert pool for client verification
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(ca.CertPEM())

	// Determine client auth mode
	clientAuth := tls.NoClientCert
	switch cfg.Mode {
	case "strict":
		clientAuth = tls.RequireAndVerifyClientCert
		logger.Info("TLS mode: strict (mTLS required)")
	case "optional":
		clientAuth = tls.VerifyClientCertIfGiven
		logger.Info("TLS mode: optional (mTLS accepted, not required)")
	}

	// Issue default client cert if none exist
	if cfg.Mode != "off" {
		clientsDir := dataDir + "/clients"
		if !fileExists(clientsDir) {
			_, _, err := ca.IssueClientCert("default", 90)
			if err != nil {
				logger.Warn("failed to issue default client cert", "error", err)
			} else {
				logger.Info("default client certificate issued (90 day validity)")
			}
		}
	}

	tlsConfig := &tls.Config{
		GetCertificate: rotator.GetCertificateFunc(),
		ClientAuth:     clientAuth,
		ClientCAs:      caPool,
		MinVersion:     tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_CHACHA20_POLY1305_SHA256,
		},
	}

	server.TLSConfig = tlsConfig
	return rotator, nil
}
