// Checks CRLs with Go's crypto/x509, for tests: each argument is ca,crl (PEM files), and each line of output is
// "ok <CRL number in hex> <serial numbers in hex, comma-separated>" or the error Go gave. Not part of the package.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

func block(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	found, _ := pem.Decode(data)
	if found == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	return found.Bytes, nil
}

func check(paths []string) (string, error) {
	caDer, err := block(paths[0])
	if err != nil {
		return "", err
	}
	ca, err := x509.ParseCertificate(caDer)
	if err != nil {
		return "", err
	}
	crlDer, err := block(paths[1])
	if err != nil {
		return "", err
	}
	crl, err := x509.ParseRevocationList(crlDer)
	if err != nil {
		return "", err
	}
	if err := crl.CheckSignatureFrom(ca); err != nil {
		return "", err
	}
	serials := []string{}
	for _, entry := range crl.RevokedCertificateEntries {
		serials = append(serials, entry.SerialNumber.Text(16))
	}
	return fmt.Sprintf("ok %s %s", crl.Number.Text(16), strings.Join(serials, ",")), nil
}

func main() {
	for _, pair := range os.Args[1:] {
		result, err := check(strings.Split(pair, ","))
		if err != nil {
			fmt.Println(err)
		} else {
			fmt.Println(strings.TrimSpace(result))
		}
	}
}
