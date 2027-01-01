package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// guard is a local proxy that outside tools must use. It gives them the same
// limits as Daredevil itself: scope, GET only, nothing that looks like it
// changes something, one shared speed, and a budget. It opens HTTPS with a
// throwaway certificate; the tools it serves do not check certificates.
type guard struct {
	c    *Client
	addr string
	ln   net.Listener
	srv  *http.Server
	key  *ecdsa.PrivateKey

	mu      sync.Mutex
	ctx     context.Context
	stop    context.CancelFunc // stops the tool that is running
	left    int                // requests it may still send
	used    int
	blocked int
	short   bool // it was cut off, so its job is not finished
	strip   bool // drop risky parameters instead of refusing the request
	certs   map[string]*tls.Certificate
}

func newGuard(c *Client) (*guard, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	g := &guard{c: c, addr: "http://" + ln.Addr().String(), ln: ln, key: key, certs: map[string]*tls.Certificate{}}
	g.srv = &http.Server{Handler: http.HandlerFunc(g.serve), ReadHeaderTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)}
	go g.srv.Serve(ln)
	return g, nil
}

func (g *guard) Close() { g.srv.Close() }

// begin gives the next tool its limits. The context ends when they are used up.
func (g *guard) begin(ctx context.Context, requests int, strip bool) context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ctx, g.stop = context.WithCancel(ctx)
	g.left, g.used, g.blocked, g.short, g.strip = requests, 0, 0, false, strip
	return g.ctx
}

// end reports what the tool did. After it, nothing is sent any more.
func (g *guard) end() (used, blocked int, short bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stop()
	g.left = 0
	return g.used, g.blocked, g.short
}

var errRefused = errors.New("refused by daredevil")

func (g *guard) fetch(method string, u *url.URL, hdr http.Header) (*Resp, error) {
	g.mu.Lock()
	ctx, strip := g.ctx, g.strip
	if strip {
		q, cut := u.Query(), false
		for k, vs := range q {
			if risky(&url.URL{RawQuery: url.Values{k: vs}.Encode()}) {
				delete(q, k)
				cut = true
			}
		}
		if cut {
			u.RawQuery = q.Encode()
		}
	}
	if ctx == nil || ctx.Err() != nil || method != http.MethodGet && method != http.MethodHead || !g.c.scope.AllowsURL(u) || risky(u) {
		g.blocked++
		g.mu.Unlock()
		return nil, errRefused
	}
	if g.left <= 0 {
		g.short = true
		g.stop()
		g.mu.Unlock()
		return nil, errBudget
	}
	g.left--
	g.used++
	g.mu.Unlock()

	h := map[string]string{}
	for k := range hdr {
		switch k {
		case "Connection", "Proxy-Connection", "Proxy-Authorization", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding",
			"Upgrade", "Accept-Encoding", "Content-Length", "User-Agent":
		default:
			h[k] = hdr.Get(k)
		}
	}
	r, err := g.c.send(ctx, method, u.String(), h, 5<<20)
	if errors.Is(err, errBackoff) || errors.Is(err, errBudget) {
		g.mu.Lock()
		g.short = true
		g.stop()
		g.mu.Unlock()
	}
	return r, err
}

// answer turns a reply into one for the tool, or nil if there is none. Then
// the connection is closed: an invented error page could look like a result.
func (g *guard) answer(req *http.Request, u *url.URL) *http.Response {
	r, err := g.fetch(req.Method, u, req.Header)
	if err != nil {
		return nil
	}
	h := r.Header.Clone()
	for _, k := range []string{"Connection", "Keep-Alive", "Transfer-Encoding", "Trailer", "Upgrade", "Content-Length"} {
		h.Del(k)
	}
	h.Set("Content-Length", strconv.Itoa(len(r.Body)))
	return &http.Response{StatusCode: r.Status, ProtoMajor: 1, ProtoMinor: 1, Header: h, Request: req,
		ContentLength: int64(len(r.Body)), Body: io.NopCloser(bytes.NewReader(r.Body))}
}

func (g *guard) serve(w http.ResponseWriter, r *http.Request) {
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Minute))
	if r.Method != http.MethodConnect {
		if res := g.answer(r, r.URL); res != nil {
			res.Close = true
			res.Write(conn)
		}
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || !g.c.scope.Allows(host) {
		g.mu.Lock()
		g.blocked++
		g.mu.Unlock()
		io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return
	}
	io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
	scheme, in := "http", net.Conn(&peeked{conn, rw.Reader})
	if b, err := rw.Reader.Peek(1); err != nil {
		return
	} else if b[0] == 0x16 { // a TLS handshake
		t := tls.Server(in, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return g.cert(host) }})
		defer t.Close()
		scheme, in = "https", t
	}
	if scheme == "https" && port != "443" || scheme == "http" && port != "80" {
		host = net.JoinHostPort(host, port)
	}
	br := bufio.NewReader(in)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.Copy(io.Discard, req.Body)
		// The tunnel decides the host, whatever the request says.
		u := *req.URL
		u.Scheme, u.Host, u.User = scheme, host, nil
		res := g.answer(req, &u)
		if res == nil || res.Write(in) != nil || req.Close {
			return
		}
	}
}

type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p *peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

func (g *guard) cert(host string) (*tls.Certificate, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if c := g.certs[host]; c != nil {
		return c, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: "daredevil"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	if ip := net.ParseIP(host); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else {
		t.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &g.key.PublicKey, g.key)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	g.certs[host] = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: g.key}
	return g.certs[host], nil
}
