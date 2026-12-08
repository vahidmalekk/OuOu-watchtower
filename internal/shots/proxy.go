// Package shots takes screenshots of web pages with a headless browser.
//
// A browser follows redirects and loads whatever a page references, so "only in-scope URLs are
// given to it" protects nothing: a scanned page could send it to the host's own network or to a
// cloud metadata service. Every connection the browser makes therefore goes through the proxy in
// this file, which resolves the name itself, refuses addresses that are not public (unless internal
// probing was explicitly allowed) and connects to exactly the address it checked.
package shots

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Permit decides whether the browser may connect to an address.
type Permit func(addr netip.Addr) error

// Proxy is a forward proxy (HTTP and CONNECT) that only reaches permitted addresses.
type Proxy struct {
	Permit   Permit
	Resolver *net.Resolver
	ln       net.Listener
	srv      *http.Server
}

// StartProxy listens on a loopback port and serves until Close.
func StartProxy(permit Permit) (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{Permit: permit, Resolver: net.DefaultResolver, ln: ln}
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 15 * time.Second}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

// Addr is the proxy's host:port.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// Close stops the proxy.
func (p *Proxy) Close() { _ = p.srv.Close() }

// dial resolves hostport, checks every address and connects to the first permitted one.
func (p *Proxy) dial(ctx context.Context, hostport string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, errors.New("invalid address")
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		if addrs, err = p.Resolver.LookupNetIP(ctx, "ip", host); err != nil {
			return nil, errors.New("name does not resolve")
		}
	}
	var last error = errors.New("no address")
	d := net.Dialer{Timeout: 10 * time.Second}
	for _, a := range addrs {
		a = a.Unmap()
		if err := p.Permit(a); err != nil {
			last = err
			continue
		}
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "unsupported request", http.StatusBadRequest)
		return
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return p.dial(ctx, addr)
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 20 * time.Second,
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "Keep-Alive", "Te", "Trailer", "Upgrade"} {
		out.Header.Del(h)
	}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, "blocked or unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 64<<20))
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	up, err := p.dial(r.Context(), r.Host)
	if err != nil {
		http.Error(w, "blocked or unreachable", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		http.Error(w, "cannot tunnel", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	deadline := time.Now().Add(2 * time.Minute) // a screenshot never needs a tunnel for longer
	_ = up.SetDeadline(deadline)
	_ = client.SetDeadline(deadline)
	var once sync.Once
	closeBoth := func() { once.Do(func() { up.Close(); client.Close() }) }
	go func() { _, _ = io.Copy(up, client); closeBoth() }()
	go func() { _, _ = io.Copy(client, up); closeBoth() }()
}
