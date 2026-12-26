// Verifies certificates with Go's crypto/x509, for tests: each argument is root,intermediate,leaf (PEM files, the
// intermediate may be empty), and each line of output is "ok" or the error Go gave. Not part of the package.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

func load(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func verify(paths []string) error {
	root, err := load(paths[0])
	if err != nil {
		return err
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	if paths[1] != "" {
		intermediate, err := load(paths[1])
		if err != nil {
			return err
		}
		intermediates.AddCert(intermediate)
	}
	leaf, err := load(paths[2])
	if err != nil {
		return err
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

func main() {
	for _, chain := range os.Args[1:] {
		if err := verify(strings.Split(chain, ",")); err != nil {
			fmt.Println(err)
		} else {
			fmt.Println("ok")
		}
	}
}
