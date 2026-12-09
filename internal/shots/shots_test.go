package shots

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func publicOnly(a netip.Addr) error {
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return errors.New("not a public address")
	}
	return nil
}

func allowAll(netip.Addr) error { return nil }

func TestProxyOnlyReachesPermittedAddresses(t *testing.T) {
	hit := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit++
		_, _ = w.Write([]byte("internal page"))
	}))
	defer target.Close()
	tu, _ := url.Parse(target.URL)

	via := func(p *Proxy) *http.Client {
		pu, _ := url.Parse("http://" + p.Addr())
		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 10 * time.Second}
	}
	// Public addresses only: a page on loopback (standing in for any internal address) is refused,
	// by plain HTTP and by CONNECT, by IP and by a name that resolves to it.
	strict, err := StartProxy(publicOnly)
	if err != nil {
		t.Fatal(err)
	}
	defer strict.Close()
	for _, u := range []string{target.URL + "/", "http://localhost:" + tu.Port() + "/"} {
		resp, err := via(strict).Get(u)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || strings.Contains(string(body), "internal page") {
			t.Errorf("%s through the strict proxy: %d %q", u, resp.StatusCode, body)
		}
	}
	conn, err := net.Dial("tcp", strict.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("CONNECT " + tu.Host + " HTTP/1.1\r\nHost: " + tu.Host + "\r\n\r\n"))
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ := conn.Read(buf)
	conn.Close()
	if !strings.Contains(string(buf[:n]), "502") {
		t.Errorf("CONNECT to an internal address: %q", buf[:n])
	}
	if hit != 0 {
		t.Errorf("the internal server was reached %d times through the strict proxy", hit)
	}
	// With the address permitted (an operator listed the network) the same requests pass.
	open, err := StartProxy(allowAll)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	resp, err := via(open).Get(target.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "internal page" || hit != 1 {
		t.Errorf("permitted request: %d %q hits=%d", resp.StatusCode, body, hit)
	}
	conn, _ = net.Dial("tcp", open.Addr())
	_, _ = conn.Write([]byte("CONNECT " + tu.Host + " HTTP/1.1\r\nHost: " + tu.Host + "\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ = conn.Read(buf)
	conn.Close()
	if !strings.Contains(string(buf[:n]), "200") {
		t.Errorf("CONNECT to a permitted address: %q", buf[:n])
	}
}

func TestValidURL(t *testing.T) {
	for _, ok := range []string{"http://a.example.com", "https://a.example.com:8443/login?x=1"} {
		if _, err := ValidURL(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a.example.com", "file:///etc/passwd", "chrome://settings", "javascript:alert(1)", "http://", "http://user:pw@a.example.com/",
		"http://a.example.com/ --remote-debugging-port=9222", "--screenshot=/etc/x", "http://a.example.com/\"x", "ftp://a.example.com/", "http://a.example.com/" + strings.Repeat("a", 3000)} {
		if _, err := ValidURL(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

// fakeBrowser is a script that behaves like Chromium for the two things the agent asks of it.
func fakeBrowser(t *testing.T, mode string) string {
	t.Helper()
	dir := t.TempDir()
	var buf bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 64, 40))
	for i := range img.Pix {
		img.Pix[i] = 200
	}
	img.Set(1, 1, color.RGBA{255, 0, 0, 255})
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "page.png"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
dir=$(dirname "$0")
[ "$1" = "--version" ] && { echo "Chromium 158.0.8127.107 Alpine Linux"; exit 0; }
echo "$*" > "$dir/argv"
out=""
for a in "$@"; do case "$a" in --screenshot=*) out="${a#--screenshot=}";; esac; done
case "` + mode + `" in
  hang) sleep 60 ;;
  fail) exit 1 ;;
  closed) echo "[1:1:ERROR:headless_command_handler.cc:403] Page load failed: net::ERR_CONNECTION_CLOSED" >&2 ;;
  *) cp "$dir/page.png" "$out" ;;
esac
`
	path := filepath.Join(dir, "chromium")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAgentTakesAPictureThroughTheProxy(t *testing.T) {
	chrome := fakeBrowser(t, "ok")
	a := &Agent{Chrome: chrome, Permit: publicOnly}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	srv := httptest.NewServer(a.Handler())
	defer srv.Close()
	c := Client{BaseURL: srv.URL}
	if v, err := c.Version(context.Background()); err != nil || v != "158.0.8127.107" {
		t.Errorf("version: %q %v", v, err)
	}
	img, err := c.Shot(context.Background(), Request{URL: "https://shop.example.com/", Width: 1280, Height: 800, TimeoutSeconds: 10})
	if err != nil || !bytes.HasPrefix(img, []byte{0xFF, 0xD8}) {
		t.Fatalf("shot: %v (%d bytes)", err, len(img))
	}
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(img)); err != nil || cfg.Width != 64 {
		t.Errorf("the picture is re-encoded as JPEG: %v %+v", err, cfg)
	}
	argv, _ := os.ReadFile(filepath.Join(filepath.Dir(chrome), "argv"))
	for _, want := range []string{"--headless=new", "--proxy-server=http://" + a.proxy.Addr(), "--proxy-bypass-list=<-loopback>", "--window-size=1280,800", "https://shop.example.com/"} {
		if !strings.Contains(string(argv), want) {
			t.Errorf("browser arguments lack %q: %s", want, argv)
		}
	}
	// Anything that is not a plain web address never reaches the browser.
	os.Remove(filepath.Join(filepath.Dir(chrome), "argv"))
	for _, bad := range []string{"file:///etc/passwd", "http://x.example.com/ --remote-debugging-port=9", "chrome://version"} {
		if _, err := c.Shot(context.Background(), Request{URL: bad}); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(chrome), "argv")); err == nil {
		t.Error("the browser was started for a refused address")
	}
	if _, err := (Client{}).Version(context.Background()); err == nil {
		t.Error("no service configured must be an error")
	}

	// A page that never finishes is cut off, and a browser that fails is reported.
	for mode, want := range map[string]string{"hang": "did not finish loading in time", "fail": "could not open the page", "closed": "did not serve the page to the browser (connection_closed)"} {
		b := &Agent{Chrome: fakeBrowser(t, mode), Permit: publicOnly}
		if err := b.Start(); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		_, err := b.Shot(context.Background(), Request{URL: "http://slow.example.com/", TimeoutSeconds: 5})
		b.Close()
		if err == nil || !strings.Contains(err.Error(), want) || time.Since(started) > 20*time.Second {
			t.Errorf("%s: %v after %s", mode, err, time.Since(started))
		}
	}
}
