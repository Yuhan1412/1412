package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Test PKI / servers / client helpers
// ---------------------------------------------------------------------------

type testPKI struct {
	rootCert *x509.Certificate
	rootDER  []byte
	rootKey  *ecdsa.PrivateKey
	pool     *x509.CertPool
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "RELOC Test Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testPKI{rootCert: cert, rootDER: der, rootKey: key, pool: pool}
}

// issue returns a leaf certificate chain [leaf, root] valid for dnsName.
func (p *testPKI) issue(t *testing.T, dnsName string, serial int64) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.rootCert, &key.PublicKey, p.rootKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der, p.rootDER}, PrivateKey: key}
}

func startTLSServer(t *testing.T, cert tls.Certificate, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func mappedDial(m map[string]string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if to, ok := m[addr]; ok {
			addr = to
		}
		return d.DialContext(ctx, network, addr)
	}
}

type pathRecorder struct {
	mu    sync.Mutex
	paths []string
}

func (p *pathRecorder) add(s string) {
	p.mu.Lock()
	p.paths = append(p.paths, s)
	p.mu.Unlock()
}

func (p *pathRecorder) contains(substr string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.paths {
		if strings.Contains(s, substr) {
			return true
		}
	}
	return false
}

func proxyClient(t *testing.T, proxyAddr string) *http.Client {
	t.Helper()
	u, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	tr := &http.Transport{
		Proxy:              http.ProxyURL(u),
		TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
		DisableCompression: true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func startProxyServer(t *testing.T, srv *server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleProxyConn(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

func startTransparentServer(t *testing.T, srv *server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen transparent: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleTransparentConn(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

func discardLogger() *log.Logger { return log.New(io.Discard, "", 0) }

func floatPtr(v float64) *float64 { return &v }

func decodeJSONBody(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode json %q: %v", string(body), err)
	}
	return out
}

// testEnv bundles a fake Apple RELOC origin, a fake "other" TLS site and a
// proxy server wired to reach them through mapped dialing.
type testEnv struct {
	pki        *testPKI
	originAddr string
	tunnelAddr string
	recorder   *pathRecorder
	origFrame  []byte
	origGzip   []byte
	dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	server     *server
	store      *stateStore
	proxyAddr  string
	statePath  string
}

func newTestEnv(t *testing.T, transparent bool) *testEnv {
	t.Helper()
	pki := newTestPKI(t)

	origLoc := testLocation(10.5, 20.5, 100)
	origFrame := testFrame(nil, testPayload(testWiFiEntry("aa:bb:cc:dd:ee:ff", origLoc), nil, nil), nil)
	origGzip := gzipBytes(t, origFrame)

	rec := &pathRecorder{}
	originMux := http.NewServeMux()
	originMux.HandleFunc("/clls/wloc", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.URL.RequestURI())
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", fmt.Sprint(len(origGzip)))
			_, _ = w.Write(origGzip)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(origFrame)))
		_, _ = w.Write(origFrame)
	})
	originMux.HandleFunc("/other", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.URL.RequestURI())
		_, _ = io.WriteString(w, "origin-other")
	})
	originMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.URL.RequestURI())
		http.NotFound(w, r)
	})
	originAddr := startTLSServer(t, pki.issue(t, "gs-loc.apple.com", 100), originMux)

	tunnelMux := http.NewServeMux()
	tunnelMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tunneled-ok")
	})
	tunnelAddr := startTLSServer(t, pki.issue(t, "example.test", 200), tunnelMux)

	dial := mappedDial(map[string]string{
		"gs-loc.apple.com:443":    originAddr,
		"gs-loc-cn.apple.com:443": originAddr,
		"example.test:443":        tunnelAddr,
	})

	statePath := filepath.Join(t.TempDir(), "reloc-state.json")
	store := newStateStore(statePath, t.Logf)
	srv, err := newServer(serverConfig{
		transparent: transparent,
		control:     true, // parseable leaf so Go's TLS test client can parse it
		dial:        dial,
		rootCAs:     pki.pool,
		logger:      discardLogger(),
	}, store)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.lanIP = "192.168.50.10"

	env := &testEnv{
		pki: pki, originAddr: originAddr, tunnelAddr: tunnelAddr, recorder: rec,
		origFrame: origFrame, origGzip: origGzip, dial: dial, server: srv,
		store: store, statePath: statePath,
	}
	if transparent {
		env.proxyAddr = startTransparentServer(t, srv)
	} else {
		env.proxyAddr = startProxyServer(t, srv)
	}
	return env
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestProxyEndToEnd(t *testing.T) {
	env := newTestEnv(t, false)
	client := proxyClient(t, env.proxyAddr)

	// 1. Non-RELOC path on an intercepted host is passed through.
	resp, err := client.Get("https://gs-loc.apple.com/other")
	if err != nil {
		t.Fatalf("GET /other via proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "origin-other" {
		t.Fatalf("GET /other body = %q", body)
	}
	if !env.recorder.contains("/other") {
		t.Fatalf("origin did not receive /other")
	}

	// 2. Inspect the TLS chain presented for an intercepted host: malformed
	// (in control mode: parseable) attacker leaf followed by the real origin
	// chain fetched from the origin.
	t.Run("certificate chain composition", func(t *testing.T) {
		raw, err := net.Dial("tcp", env.proxyAddr)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer raw.Close()
		fmt.Fprintf(raw, "CONNECT gs-loc.apple.com:443 HTTP/1.1\r\nHost: gs-loc.apple.com:443\r\n\r\n")
		br := bufio.NewReader(raw)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "200") {
			t.Fatalf("CONNECT response: %q err=%v", line, err)
		}
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read CONNECT headers: %v", err)
			}
			if l == "\r\n" {
				break
			}
		}
		tc := tls.Client(&bufConn{Conn: raw, r: br}, &tls.Config{InsecureSkipVerify: true, ServerName: "gs-loc.apple.com"})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS handshake through proxy: %v", err)
		}
		defer tc.Close()
		peers := tc.ConnectionState().PeerCertificates
		if len(peers) != 3 {
			t.Fatalf("server sent %d certificates, want 3 (attacker + origin leaf + root)", len(peers))
		}
		if peers[0].Subject.CommonName != "CVE-2026-114015 attacker" {
			t.Fatalf("cert[0] CN = %q, want attacker placeholder leaf", peers[0].Subject.CommonName)
		}
		if len(peers[1].DNSNames) == 0 || peers[1].DNSNames[0] != "gs-loc.apple.com" {
			t.Fatalf("cert[1] DNSNames = %v, want gs-loc.apple.com", peers[1].DNSNames)
		}
		if peers[2].Subject.CommonName != "RELOC Test Root" {
			t.Fatalf("cert[2] CN = %q, want RELOC Test Root", peers[2].Subject.CommonName)
		}
	})

	// 3. Settings save is handled locally via the settings URL and is
	// never forwarded to the origin.
	resp, err = client.Get("https://gs-loc.apple.com/reloc-settings/save?lon=114.25&lat=22.75&acc=30&randomRadius=0")
	if err != nil {
		t.Fatalf("save settings: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("save status = %d", resp.StatusCode)
	}
	saved := decodeJSONBody(t, resp)
	if saved["success"] != true {
		t.Fatalf("save response: %v", saved)
	}
	if saved["longitude"] != 114.25 || saved["latitude"] != 22.75 || saved["accuracy"] != float64(30) {
		t.Fatalf("save response values: %v", saved)
	}
	if env.recorder.contains("reloc-settings") {
		t.Fatalf("settings request must not reach the origin")
	}
	tgt, ok := env.store.Target()
	if !ok || tgt.Longitude != 114.25 || tgt.Latitude != 22.75 || tgt.Accuracy != 30 {
		t.Fatalf("stored target = %+v ok=%v", tgt, ok)
	}

	// 4. A gzip-compressed RELOC response is decompressed, patched, and returned
	// without Content-Encoding.
	req, _ := http.NewRequest(http.MethodPost, "https://gs-loc.apple.com/clls/wloc", strings.NewReader("request-body"))
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("POST /clls/wloc: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if got := resp.Header.Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding after patching = %q, want empty", got)
	}
	if isGzip(body) {
		t.Fatalf("patched body is still gzip; expected plain protobuf frame")
	}
	if resp.ContentLength != int64(len(body)) {
		t.Fatalf("ContentLength = %d, body len = %d", resp.ContentLength, len(body))
	}
	wifiLocs, _ := decodeFrameLocations(t, body, 0)
	if len(wifiLocs) != 1 {
		t.Fatalf("patched frame has %d wifi locations, want 1", len(wifiLocs))
	}
	got := wifiLocs[0]
	if !approx(got[0], 22.75) || !approx(got[1], 114.25) || int(got[2]) != 30 {
		t.Fatalf("patched location = %v, want [22.75 114.25 30]", got)
	}

	// 5. Query returns the stored target.
	resp, err = client.Get("https://gs-loc.apple.com/reloc-settings/save?action=query")
	if err != nil {
		t.Fatalf("query settings: %v", err)
	}
	q := decodeJSONBody(t, resp)
	if q["success"] != true || q["longitude"] != 114.25 || q["latitude"] != 22.75 || q["accuracy"] != float64(30) {
		t.Fatalf("query response: %v", q)
	}
	if _, has := q["updatedAt"]; !has {
		t.Fatalf("query response missing updatedAt: %v", q)
	}
	if ts, _ := q["updatedAt"].(string); !updatedAtRe.MatchString(ts) {
		t.Fatalf("updatedAt %q does not match wloc-settings.js format", ts)
	}

	// 6. Clear returns to passthrough: the next RELOC response is the original
	// gzip body from the origin, untouched.
	t.Run("clear restores passthrough", func(t *testing.T) {
		resp, err := client.Get("https://gs-loc.apple.com/reloc-settings/save?action=clear")
		if err != nil {
			t.Fatalf("clear settings: %v", err)
		}
		c := decodeJSONBody(t, resp)
		if c["success"] != true {
			t.Fatalf("clear response: %v", c)
		}
		if _, ok := env.store.Target(); ok {
			t.Fatalf("target still present after clear")
		}
		req, _ := http.NewRequest(http.MethodPost, "https://gs-loc.apple.com/clls/wloc", strings.NewReader("x"))
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err = client.Do(req)
		if err != nil {
			t.Fatalf("POST /clls/wloc after clear: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("Content-Encoding") != "gzip" {
			t.Fatalf("Content-Encoding after clear = %q, want gzip", resp.Header.Get("Content-Encoding"))
		}
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("response after clear is not valid gzip: %v", err)
		}
		plain, _ := io.ReadAll(zr)
		zr.Close()
		wifiLocs, _ := decodeFrameLocations(t, plain, 0)
		if len(wifiLocs) != 1 || !approx(wifiLocs[0][0], 10.5) || !approx(wifiLocs[0][1], 20.5) || int(wifiLocs[0][2]) != 100 {
			t.Fatalf("unexpected original location after clear: %v", wifiLocs)
		}
		resp, err = client.Get("https://gs-loc.apple.com/reloc-settings/save?action=query")
		if err != nil {
			t.Fatalf("query after clear: %v", err)
		}
		c = decodeJSONBody(t, resp)
		if c["success"] != false {
			t.Fatalf("query after clear: %v", c)
		}
	})

	// 7. Non-intercepted hosts are blind-tunnelled to the origin.
	resp, err = client.Get("https://example.test/hello")
	if err != nil {
		t.Fatalf("GET example.test via proxy: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "tunneled-ok" {
		t.Fatalf("tunnelled response = %q", body)
	}

	// 8. Plain HTTP requests to the page host serve the settings page and API.
	t.Run("page host via proxy", func(t *testing.T) {
		resp, err := client.Get("http://reloc.setup/")
		if err != nil {
			t.Fatalf("GET page host: %v", err)
		}
		page, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !bytes.Contains(page, []byte("Reloc(SSL By Pass)")) || !bytes.Contains(page, []byte("/reloc-settings/save")) {
			t.Fatalf("unexpected page response: status=%d len=%d", resp.StatusCode, len(page))
		}
		resp, err = client.Get("http://192.168.50.10:8464/reloc-settings/save?lon=113.5&lat=22.6&acc=25&randomRadius=12")
		if err != nil {
			t.Fatalf("GET page host API: %v", err)
		}
		d := decodeJSONBody(t, resp)
		if d["success"] != true || d["longitude"] != 113.5 || d["latitude"] != 22.6 || d["randomRadius"] != float64(12) {
			t.Fatalf("page host API response: %v", d)
		}
		gotTarget, ok := env.store.Target()
		if !ok || gotTarget.Longitude != 113.5 || gotTarget.Latitude != 22.6 || gotTarget.RandomRadius != 12 {
			t.Fatalf("stored target after page host API = %+v ok=%v", gotTarget, ok)
		}
	})
}

var updatedAtRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}\+08:00$`)

func TestUIHandlerAndStatePersistence(t *testing.T) {
	env := newTestEnv(t, false)
	ts := httptest.NewServer(env.server.uiHandler())
	defer ts.Close()

	// Page
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET UI: %v", err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(page, []byte("Reloc(SSL By Pass)")) {
		t.Fatalf("UI page status=%d len=%d", resp.StatusCode, len(page))
	}

	// Save, invalid input, CORS preflight
	resp, err = http.Get(ts.URL + "/reloc-settings/save?lon=113.9&lat=22.5&acc=20")
	if err != nil {
		t.Fatalf("GET save: %v", err)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("missing CORS header")
	}
	d := decodeJSONBody(t, resp)
	if d["success"] != true || d["accuracy"] != float64(20) {
		t.Fatalf("save via UI: %v", d)
	}
	req, _ := http.NewRequest(http.MethodOptions, ts.URL+"/reloc-settings/save", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("OPTIONS: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d", resp.StatusCode)
	}
	resp, err = http.Get(ts.URL + "/reloc-settings/save?lon=999&lat=22")
	if err != nil {
		t.Fatalf("GET invalid save: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if d["success"] != false || d["error"] != "缺少 lon/lat 参数" {
		t.Fatalf("out-of-range save response: %v", d)
	}
	resp, err = http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	resp.Body.Close()

	// Legacy /wloc-settings/save alias is removed.
	resp, err = http.Get(ts.URL + "/wloc-settings/save?action=query")
	if err != nil {
		t.Fatalf("GET legacy path: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("legacy /wloc-settings/save status = %d, want 404", resp.StatusCode)
	}

	// State store persists across instances.
	store2 := newStateStore(env.statePath, t.Logf)
	tgt, ok := store2.Target()
	if !ok || tgt.Longitude != 113.9 || tgt.Latitude != 22.5 || tgt.Accuracy != 20 {
		t.Fatalf("reloaded target = %+v ok=%v", tgt, ok)
	}
	if err := store2.Save(0, 91, 25, nil); err == nil {
		t.Fatalf("expected error saving latitude 91")
	}
	if err := store2.Save(181, 0, 25, nil); err == nil {
		t.Fatalf("expected error saving longitude 181")
	}
	if err := store2.Save(113.9, 22.5, 25, floatPtr(10)); err != nil {
		t.Fatalf("save radius: %v", err)
	}
	store3 := newStateStore(env.statePath, t.Logf)
	tgt, ok = store3.Target()
	if !ok || tgt.RandomRadius != 10 {
		t.Fatalf("reloaded radius target = %+v ok=%v", tgt, ok)
	}
	if err := store3.Clear(); err != nil {
		t.Fatalf("clear: %v", err)
	}
	store4 := newStateStore(env.statePath, t.Logf)
	if _, ok := store4.Target(); ok {
		t.Fatalf("target present after clear persistence")
	}
}

func TestTransparentMode(t *testing.T) {
	env := newTestEnv(t, true)
	if err := env.store.Save(113.95, 22.55, 25, nil); err != nil {
		t.Fatalf("save target: %v", err)
	}

	// Intercepted SNI: full MITM with patched response.
	raw, err := net.Dial("tcp", env.proxyAddr)
	if err != nil {
		t.Fatalf("dial transparent: %v", err)
	}
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "gs-loc.apple.com"})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("transparent handshake: %v", err)
	}
	peers := tc.ConnectionState().PeerCertificates
	if len(peers) != 3 || peers[0].Subject.CommonName != "CVE-2026-114015 attacker" {
		t.Fatalf("unexpected transparent cert chain: %d certs, first CN %q", len(peers), peers[0].Subject.CommonName)
	}
	if _, err := io.WriteString(tc, "GET /clls/wloc HTTP/1.1\r\nHost: gs-loc.apple.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	tc.Close()
	wifiLocs, _ := decodeFrameLocations(t, body, 0)
	if len(wifiLocs) != 1 || !approx(wifiLocs[0][0], 22.55) || !approx(wifiLocs[0][1], 113.95) || int(wifiLocs[0][2]) != 25 {
		t.Fatalf("transparent patched location = %v, want [22.55 113.95 25]", wifiLocs)
	}

	// Non-intercepted SNI: tunnel raw TLS bytes to the real origin based on SNI.
	raw2, err := net.Dial("tcp", env.proxyAddr)
	if err != nil {
		t.Fatalf("dial transparent 2: %v", err)
	}
	tc2 := tls.Client(raw2, &tls.Config{InsecureSkipVerify: true, ServerName: "example.test"})
	if err := tc2.Handshake(); err != nil {
		t.Fatalf("transparent tunnel handshake: %v", err)
	}
	if _, err := io.WriteString(tc2, "GET /hello HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write tunnel request: %v", err)
	}
	resp2, err := http.ReadResponse(bufio.NewReader(tc2), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read tunnel response: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	tc2.Close()
	if string(body2) != "tunneled-ok" {
		t.Fatalf("transparent tunnel response = %q", body2)
	}
}

func TestSplitTargetAndNormalizeHost(t *testing.T) {
	cases := []struct {
		in, host, port string
		wantErr        bool
	}{
		{"gs-loc.apple.com:443", "gs-loc.apple.com", "443", false},
		{"gs-loc.apple.com", "gs-loc.apple.com", "443", false},
		{"[::1]:8443", "::1", "8443", false},
		{":443", "", "", true},
		{"", "", "", true},
	}
	for _, c := range cases {
		h, p, err := splitTarget(c.in)
		if (err != nil) != c.wantErr || h != c.host || p != c.port {
			t.Fatalf("splitTarget(%q) = %q,%q,%v; want %q,%q,err=%v", c.in, h, p, err, c.host, c.port, c.wantErr)
		}
	}
	if normalizeHost("GS-LOC.Apple.COM.") != "gs-loc.apple.com" {
		t.Fatalf("normalizeHost failed")
	}
	if hostOnly("Reloc.Setup:8464") != "reloc.setup" {
		t.Fatalf("hostOnly failed")
	}
}

func TestParseSNIUnit(t *testing.T) {
	// Craft a minimal ClientHello body and check parseSNI.
	body := []byte{0x03, 0x03} // legacy version
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                                                                 // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01)                                            // cipher suites
	body = append(body, 0x01, 0x00)                                                        // compression
	ext := []byte{0x00, 0x00}                                                              // server_name ext type
	sni := []byte{0x00, 0x00, 0x0b, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'} // placeholder overwritten below
	_ = sni
	name := []byte("gs-loc.apple.com")
	list := []byte{0x00, byte(len(name) >> 8), byte(len(name))}
	list = append(list, name...)
	extData := append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	ext = append(ext, byte(len(extData)>>8), byte(len(extData)))
	ext = append(ext, extData...)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	if got := parseSNI(body); got != "gs-loc.apple.com" {
		t.Fatalf("parseSNI = %q", got)
	}
	// Malformed body must not panic.
	_ = parseSNI(nil)
	_ = parseSNI([]byte{0x03, 0x03})
	_ = parseSNI(body[:len(body)-3])
}
