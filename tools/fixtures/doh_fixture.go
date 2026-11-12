// Synthetic loopback-only DoH endpoint for the independent acceptance harness.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const hostname = "doh.synthetic.test"

var ledger struct {
	sync.Mutex
	count int
}

func event(value any) {
	ledger.Lock()
	defer ledger.Unlock()
	if ledger.count >= 512 {
		return
	}
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) > 2048 {
		return
	}
	ledger.count++
	_, _ = os.Stdout.Write(append(encoded, '\n'))
}

func rootCertificate(name string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	return certificate, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), err
}

func certificates(directory string) (string, string, error) {
	root, rootKey, rootPEM, err := rootCertificate("Synthetic DoH Root")
	if err != nil {
		return "", "", err
	}
	_, _, wrongRoot, err := rootCertificate("Unrelated Synthetic DoH Root")
	if err != nil {
		return "", "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: hostname},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{hostname}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leaf, err := x509.CreateCertificate(rand.Reader, template, root, &key.PublicKey, rootKey)
	if err != nil {
		return "", "", err
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	for name, body := range map[string][]byte{
		"root.pem": rootPEM, "wrong-root.pem": wrongRoot,
		"certificate.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		"key.pem":         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}),
	} {
		if err := os.WriteFile(filepath.Join(directory, name), body, 0600); err != nil {
			return "", "", err
		}
	}
	return filepath.Join(directory, "certificate.pem"), filepath.Join(directory, "key.pem"), nil
}

func question(wire []byte) (string, uint16, uint16, int, error) {
	if len(wire) < 17 || len(wire) > 65535 || binary.BigEndian.Uint16(wire[4:6]) != 1 {
		return "", 0, 0, 0, errors.New("invalid question")
	}
	var labels []string
	position := 12
	for len(labels) < 128 {
		if position >= len(wire) {
			break
		}
		size := int(wire[position])
		position++
		if size == 0 {
			if position+4 > len(wire) {
				break
			}
			name := strings.Join(labels, ".")
			if len(name) == 0 || len(name) > 253 {
				break
			}
			return name, binary.BigEndian.Uint16(wire[position:]), binary.BigEndian.Uint16(wire[position+2:]), position + 4, nil
		}
		if size > 63 || position+size > len(wire) {
			break
		}
		for _, character := range wire[position : position+size] {
			if character < 0x21 || character > 0x7e {
				return "", 0, 0, 0, errors.New("invalid name")
			}
		}
		labels = append(labels, string(wire[position:position+size]))
		position += size
	}
	return "", 0, 0, 0, errors.New("invalid question")
}

func answer(wire []byte, kind, class uint16, end int) []byte {
	response := append([]byte(nil), wire[:end]...)
	flags := uint16(0x8480) | (binary.BigEndian.Uint16(wire[2:4]) & 0x0110)
	binary.BigEndian.PutUint16(response[2:4], flags)
	for offset := 6; offset < 12; offset += 2 {
		binary.BigEndian.PutUint16(response[offset:offset+2], 0)
	}
	var data []byte
	if class == 1 && kind == 1 {
		data = []byte{127, 0, 0, 1}
	} else if class == 1 && kind == 16 {
		data = append([]byte{9}, []byte("synthetic")...)
	}
	if data != nil {
		binary.BigEndian.PutUint16(response[6:8], 1)
		response = append(response, 0xc0, 0x0c, byte(kind>>8), byte(kind), 0, 1, 0, 0, 0, 60, 0, byte(len(data)))
		response = append(response, data...)
	}
	return response
}

func run() error {
	directory := flag.String("directory", "", "owned temporary certificate directory")
	protocol := flag.String("protocol", "h2", "h1 or h2")
	status := flag.Int("status", 200, "200 or 500")
	flag.Parse()
	if *directory == "" || (*protocol != "h1" && *protocol != "h2") || (*status != 200 && *status != 500) {
		return errors.New("invalid fixture arguments")
	}
	metadata, err := os.Stat(*directory)
	if err != nil || !metadata.IsDir() {
		return errors.New("invalid fixture directory")
	}
	certificate, key, err := certificates(*directory)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	if *protocol == "h2" {
		tlsConfig.NextProtos = []string{"h2", "http/1.1"}
	}
	tlsConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		name := hello.ServerName
		if name != hostname && name != "wrong.synthetic.test" && name != "" {
			name = "unsupported"
		}
		event(map[string]any{"kind": "hello", "sni": name})
		return nil, nil
	}
	server := &http.Server{
		TLSConfig: tlsConfig, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second,
		IdleTimeout: 3 * time.Second, MaxHeaderBytes: 128 * 1024,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if *protocol == "h1" {
		server.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	}
	server.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != "GET" || request.URL.Path != "/dns-query" || len(request.RequestURI) > 128*1024 {
			writer.WriteHeader(400)
			return
		}
		values := request.URL.Query()
		if len(values) != 1 || len(values["dns"]) != 1 || len(values["dns"][0]) > 87380 {
			writer.WriteHeader(400)
			return
		}
		wire, err := base64.RawURLEncoding.DecodeString(values["dns"][0])
		if err != nil {
			writer.WriteHeader(400)
			return
		}
		name, kind, class, end, err := question(wire)
		if err != nil {
			writer.WriteHeader(400)
			return
		}
		literalAuthority := request.Host == fmt.Sprintf("127.0.0.1:%d", port)
		if (request.Host != fmt.Sprintf("%s:%d", hostname, port) && request.Host != fmt.Sprintf("wrong.synthetic.test:%d", port) && !literalAuthority) || request.TLS == nil {
			writer.WriteHeader(400)
			return
		}
		if literalAuthority && request.TLS.ServerName != "" {
			writer.WriteHeader(400)
			return
		}
		body, err := io.ReadAll(io.LimitReader(request.Body, 1))
		if err != nil || len(body) != 0 {
			writer.WriteHeader(400)
			return
		}
		event(map[string]any{"kind": "request", "method": request.Method, "path": request.URL.Path,
			"authority": request.Host, "sni": request.TLS.ServerName, "protocol": request.ProtoMajor,
			"id": binary.BigEndian.Uint16(wire[:2]), "name": name, "qtype": kind, "qclass": class,
			"accept": request.Header.Get("Accept"), "body_bytes": len(body), "status": *status})
		writer.Header()["Date"] = nil
		if *status != 200 {
			writer.WriteHeader(500)
			return
		}
		writer.Header().Set("Content-Type", "application/dns-message")
		writer.WriteHeader(200)
		_, _ = writer.Write(answer(wire, kind, class, end))
	})
	stopped := make(chan os.Signal, 1)
	signal.Notify(stopped, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(stopped)
	result := make(chan error, 1)
	go func() { result <- server.ServeTLS(listener, certificate, key) }()
	event(map[string]any{"kind": "ready", "port": port, "root": "root.pem", "wrong_root": "wrong-root.pem"})
	select {
	case err := <-result:
		return err
	case <-stopped:
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			return err
		}
		if err := <-result; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func main() {
	if err := run(); err != nil {
		event(map[string]string{"kind": "error", "error": "DoH fixture failed"})
		os.Exit(1)
	}
}
