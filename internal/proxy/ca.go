package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	caCommonName = "openclose local CA"
	caValidity   = 10 * 365 * 24 * time.Hour
	leafValidity = 24 * time.Hour
	// leafRenewBefore: regenerate a cached leaf when less than this remains.
	leafRenewBefore = time.Hour
)

// systemBundleCandidates are the usual locations of the system CA bundle.
var systemBundleCandidates = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// EnsureCA loads the openclose CA from keyFile/certFile, generating an
// ECDSA P-256 CA (10-year, IsCA, KeyUsageCertSign) if either is missing.
// It always rewrites bundleFile as the system CA bundle plus the openclose
// CA so tools whose CA env var replaces the trust store still reach the
// public internet. Key is 0600, cert and bundle 0644.
func EnsureCA(keyFile, certFile, bundleFile string) (tls.Certificate, error) {
	ca, err := loadCA(keyFile, certFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return tls.Certificate{}, err
		}
		ca, err = generateCA(keyFile, certFile)
		if err != nil {
			return tls.Certificate{}, err
		}
	}
	if bundleFile != "" {
		if err := writeBundle(bundleFile, ca.Leaf.Raw); err != nil {
			return tls.Certificate{}, err
		}
	}
	return ca, nil
}

func loadCA(keyFile, certFile string) (tls.Certificate, error) {
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	ca, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("proxy: load CA: %w", err)
	}
	if ca.Leaf == nil {
		ca.Leaf, err = x509.ParseCertificate(ca.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("proxy: parse CA: %w", err)
		}
	}
	if !ca.Leaf.IsCA {
		return tls.Certificate{}, fmt.Errorf("proxy: %s is not a CA certificate", certFile)
	}
	return ca, nil
}

func generateCA(keyFile, certFile string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caCommonName, Organization: []string{"openclose"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if keyFile != "" {
		if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
			return tls.Certificate{}, err
		}
		if err := writeFileAtomic(keyFile, keyPEM, 0o600); err != nil {
			return tls.Certificate{}, fmt.Errorf("proxy: write CA key: %w", err)
		}
		if err := writeFileAtomic(certFile, certPEM, 0o644); err != nil {
			return tls.Certificate{}, fmt.Errorf("proxy: write CA cert: %w", err)
		}
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// writeBundle writes the system bundle (if one is found) followed by the
// openclose CA certificate.
func writeBundle(bundleFile string, caDER []byte) error {
	var out []byte
	for _, cand := range systemBundleCandidates {
		b, err := os.ReadFile(cand)
		if err == nil && len(b) > 0 {
			out = append(out, b...)
			if out[len(out)-1] != '\n' {
				out = append(out, '\n')
			}
			break
		}
	}
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	if err := os.MkdirAll(filepath.Dir(bundleFile), 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(bundleFile, out, 0o644); err != nil {
		return fmt.Errorf("proxy: write CA bundle: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// issueLeaf signs an ECDSA P-256 leaf for host (DNS name or IP) with ca.
func issueLeaf(ca *tls.Certificate, host string, validity time.Duration) (*tls.Certificate, error) {
	return issueCert(ca, []string{host}, validity)
}

// issueCert signs a leaf whose SANs are hosts (DNS names or IPs).
func issueCert(ca *tls.Certificate, hosts []string, validity time.Duration) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
	}
	caKey, ok := ca.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("proxy: CA key is not ECDSA")
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Leaf, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{
		Certificate: [][]byte{der, ca.Leaf.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

// leafCache issues and caches per-host leaf certificates.
type leafCache struct {
	ca    *tls.Certificate
	mu    sync.Mutex
	certs map[string]*tls.Certificate
}

func newLeafCache(ca *tls.Certificate) *leafCache {
	return &leafCache{ca: ca, certs: map[string]*tls.Certificate{}}
}

// get returns a valid leaf for host, issuing one if none is cached or the
// cached one is close to expiry.
func (c *leafCache) get(host string) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cert, ok := c.certs[host]; ok && time.Until(cert.Leaf.NotAfter) > leafRenewBefore {
		return cert, nil
	}
	cert, err := issueLeaf(c.ca, host, leafValidity)
	if err != nil {
		return nil, err
	}
	c.certs[host] = cert
	return cert, nil
}
