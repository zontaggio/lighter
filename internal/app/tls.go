package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/store"
)

const caName = "Coolify CA Certificate"

// CA returns the certificate authority of a server. It signs the certificates of the databases there.
func CA(d *store.DB, server int64) *store.Row {
	return d.One("ssl_certificates", "server_id = ? AND is_ca_certificate = 1", server)
}

// CreateCA makes the authority of a server and replaces an older one.
func CreateCA(d *store.DB, server int64) (*store.Row, error) {
	cert, key, err := certificate(caName, nil, 10*365*24*time.Hour, nil, nil)
	if err != nil {
		return nil, err
	}
	d.Exec("DELETE FROM ssl_certificates WHERE server_id = ? AND resource_id IS NULL", server)
	return d.Create("ssl_certificates", map[string]any{"ssl_certificate": cert, "ssl_private_key": key, "server_id": server, "common_name": caName,
		"is_ca_certificate": true, "subject_alternative_names": []string{}, "valid_until": store.Now().AddDate(0, 0, 10*365)}), nil
}

// CreateCertificate makes the certificate of a database, signed by the authority of its server, and stores its files
// as mounts of the database: server.pem, or server.crt and server.key.
func CreateCertificate(d *store.DB, resource, server *store.Row, name string, names []string, dir, mount string, onePEM bool) (*store.Row, error) {
	ca := CA(d, server.ID())
	if ca == nil {
		return nil, errors.New("SSL Certificate generation failed: the server has no CA certificate.")
	}
	kind := "DNS:"
	if net.ParseIP(server.Str("ip")) != nil {
		kind = "IP:"
	}
	all := []string{}
	for _, n := range append(append([]string{"DNS:" + name}, names...), kind+server.Str("ip")) {
		if !slices.Contains(all, n) {
			all = append(all, n)
		}
	}
	caCert, _ := pem.Decode([]byte(ca.Str("ssl_certificate")))
	caKey, _ := pem.Decode([]byte(ca.Str("ssl_private_key")))
	if caCert == nil || caKey == nil {
		return nil, errors.New("SSL Certificate generation failed: the CA certificate of the server is damaged.")
	}
	const days = 365
	cert, key, err := certificate(name, all, days*24*time.Hour, caCert.Bytes, caKey.Bytes)
	if err != nil {
		return nil, fmt.Errorf("SSL Certificate generation failed: %w", err)
	}
	class := Class(resource.T.Name)
	d.Exec("DELETE FROM ssl_certificates WHERE resource_type = ? AND resource_id = ? AND server_id = ?", class, resource.ID(), server.ID())
	row := d.Create("ssl_certificates", map[string]any{"ssl_certificate": cert, "ssl_private_key": key, "resource_type": class, "resource_id": resource.ID(), "server_id": server.ID(),
		"configuration_dir": dir, "mount_path": mount, "common_name": name, "subject_alternative_names": all, "valid_until": store.Now().AddDate(0, 0, days)})
	d.Exec("DELETE FROM local_file_volumes WHERE resource_type = ? AND resource_id = ? AND mount_path IN (?)", class, resource.ID(),
		[]string{mount + "/server.crt", mount + "/server.key", mount + "/server.pem"})
	file := func(name, content, mode string) {
		d.Create("local_file_volumes", map[string]any{"fs_path_hash": fmt.Sprintf("%x", sha256.Sum256([]byte(dir+"/ssl/"+name))), "fs_path": dir + "/ssl/" + name, "mount_path": mount + "/" + name, "content": content, "is_directory": false, "chmod": mode,
			"resource_type": class, "resource_id": resource.ID()})
	}
	if onePEM {
		file("server.pem", cert+"\n"+key, "600")
	} else {
		file("server.crt", cert, "644")
		file("server.key", key, "600")
	}
	return row, nil
}

var commonName = regexp.MustCompile(`^[A-Za-z0-9*_][A-Za-z0-9 ._*-]{0,63}$`)
var dnsName = regexp.MustCompile(`^DNS:[A-Za-z0-9*_][A-Za-z0-9._*-]{0,252}$`)

// certificate signs itself when there is no authority.
func certificate(name string, names []string, valid time.Duration, caCert, caKey []byte) (string, string, error) {
	if !commonName.MatchString(name) {
		return "", "", errors.New("Invalid certificate common name.")
	}
	for _, san := range names {
		if ip, ok := strings.CutPrefix(san, "IP:"); !dnsName.MatchString(san) && (!ok || net.ParseIP(ip) == nil) {
			return "", "", errors.New("Invalid subject alternative name.")
		}
	}
	curve := elliptic.P256() // some clients cannot use a P-521 server key
	if caCert == nil {
		curve = elliptic.P521()
	}
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return "", "", err
	}
	now := store.Now()
	t := &x509.Certificate{SerialNumber: serial, SignatureAlgorithm: x509.ECDSAWithSHA512, NotBefore: now, NotAfter: now.Add(valid), BasicConstraintsValid: true,
		Subject: pkix.Name{CommonName: name, Organization: []string{"Coolify"}, Country: []string{"XX"}, Province: []string{"Default"}}}
	parent, signer := t, any(key)
	if caCert == nil {
		t.IsCA, t.MaxPathLenZero, t.KeyUsage = true, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
	} else {
		t.KeyUsage, t.ExtKeyUsage = x509.KeyUsageDigitalSignature|x509.KeyUsageKeyAgreement, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		for _, n := range names {
			if ip, ok := strings.CutPrefix(n, "IP:"); ok {
				t.IPAddresses = append(t.IPAddresses, net.ParseIP(ip))
			} else {
				t.DNSNames = append(t.DNSNames, strings.TrimPrefix(n, "DNS:"))
			}
		}
		if parent, err = x509.ParseCertificate(caCert); err != nil {
			return "", "", err
		}
		if signer, err = x509.ParsePKCS8PrivateKey(caKey); err != nil {
			if signer, err = x509.ParseECPrivateKey(caKey); err != nil {
				return "", "", err
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, &key.PublicKey, signer)
	if err != nil {
		return "", "", err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})), nil
}
