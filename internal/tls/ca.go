// Package tls implements LlamaQ's built-in Certificate Authority and
// TLS configuration for mTLS client authentication.
package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// CA is LlamaQ's built-in ephemeral Certificate Authority.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	dataDir string
}

// LoadOrCreateCA loads an existing CA from disk, or generates a new one.
func LoadOrCreateCA(dataDir string) (*CA, error) {
	certPath := filepath.Join(dataDir, "ca.pem")
	keyPath := filepath.Join(dataDir, "ca-key.pem")

	// Try loading existing CA
	if fileExists(certPath) && fileExists(keyPath) {
		return loadCA(certPath, keyPath, dataDir)
	}

	// Generate new CA
	return generateCA(certPath, keyPath, dataDir)
}

func loadCA(certPath, keyPath, dataDir string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("reading CA cert: %w", err)
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("reading CA key: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("failed to decode CA cert PEM")
	}

	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing CA cert: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("failed to decode CA key PEM")
	}

	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing CA key: %w", err)
	}

	return &CA{cert: cert, key: key, certPEM: certPEM, dataDir: dataDir}, nil
}

func generateCA(certPath, keyPath, dataDir string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating CA key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generating serial: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"LlamaQ"},
			CommonName:   "LlamaQ Root CA",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour), // 10 years
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("creating CA cert: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parsing generated cert: %w", err)
	}

	// Write cert PEM
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return nil, fmt.Errorf("writing CA cert: %w", err)
	}

	// Write key PEM (restricted permissions)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshaling CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, fmt.Errorf("writing CA key: %w", err)
	}

	return &CA{cert: cert, key: key, certPEM: certPEM, dataDir: dataDir}, nil
}

// IssueServerCert generates a TLS server certificate for the gateway.
func (ca *CA) IssueServerCert() (certPath, keyPath string, err error) {
	certPath = filepath.Join(ca.dataDir, "server.pem")
	keyPath = filepath.Join(ca.dataDir, "server-key.pem")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generating server key: %w", err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	
	// Dynamically append all local interface IPs to the certificate's SAN pool
	// to ensure remote nodes connecting via a local network IP aren't rejected.
	if addrs, nerr := net.InterfaceAddrs(); nerr == nil {
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				ips = append(ips, ipnet.IP)
			}
		}
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"LlamaQ"},
			CommonName:   "LlamaQ Gateway",
		},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().Add(365 * 24 * time.Hour), // 1 year
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		DNSNames:    []string{"localhost", "llamaq"},
		IPAddresses: ips,
	}

	return ca.issueCert(template, key, certPath, keyPath)
}

// IssueClientCert generates a client certificate for mTLS authentication.
func (ca *CA) IssueClientCert(commonName string, validDays int) (certPath, keyPath string, err error) {
	if validDays <= 0 {
		validDays = 90
	}

	certsDir := filepath.Join(ca.dataDir, "clients")
	if err := os.MkdirAll(certsDir, 0700); err != nil {
		return "", "", fmt.Errorf("creating clients dir: %w", err)
	}

	certPath = filepath.Join(certsDir, commonName+".pem")
	keyPath = filepath.Join(certsDir, commonName+"-key.pem")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generating client key: %w", err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"LlamaQ"},
			CommonName:   commonName,
		},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
		},
	}

	return ca.issueCert(template, key, certPath, keyPath)
}

func (ca *CA) issueCert(template *x509.Certificate, key *ecdsa.PrivateKey, certPath, keyPath string) (string, string, error) {
	certDER, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return "", "", fmt.Errorf("creating certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return "", "", fmt.Errorf("writing cert: %w", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("marshaling key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return "", "", fmt.Errorf("writing key: %w", err)
	}

	return certPath, keyPath, nil
}

// CertPEM returns the CA certificate in PEM format (for client distribution).
func (ca *CA) CertPEM() []byte {
	return ca.certPEM
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
