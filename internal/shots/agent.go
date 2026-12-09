package shots

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Agent runs the browser. It is a small HTTP service of its own, in a container that has outbound
// access but no route to the database or the API: the worker asks it for one picture at a time.
type Agent struct {
	// Chrome is the path of a Chromium binary.
	Chrome string
	// Permit decides which addresses the browser may reach (see Proxy).
	Permit Permit
	// Slots bounds the browsers running at once.
	Slots int

	proxy *Proxy
	sem   chan struct{}
}

// Request is one screenshot order.
type Request struct {
	URL            string `json:"url"`
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

const maxShotBytes = 8 << 20

// Start prepares the agent: it starts the filtering proxy the browser is forced through.
func (a *Agent) Start() error {
	p, err := StartProxy(a.Permit)
	if err != nil {
		return err
	}
	a.proxy = p
	if a.Slots <= 0 {
		a.Slots = 2
	}
	a.sem = make(chan struct{}, a.Slots)
	return nil
}

// Close stops the proxy.
func (a *Agent) Close() {
	if a.proxy != nil {
		a.proxy.Close()
	}
}

// Version asks the browser for its version, for example "158.0.8127.107".
func (a *Agent) Version(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, a.Chrome, "--version").Output()
	if err != nil {
		return "", errors.New("the browser could not be started")
	}
	for _, f := range strings.Fields(string(out)) {
		if len(f) > 0 && f[0] >= '0' && f[0] <= '9' && strings.Count(f, ".") >= 2 {
			return f, nil
		}
	}
	return "", errors.New("the browser did not report a version")
}

// ValidURL checks that raw is a plain http(s) URL with a hostname and nothing that could be read as a
// browser option.
func ValidURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || len(raw) > 2000 {
		return nil, errors.New("not an http(s) URL")
	}
	if strings.ContainsAny(raw, " \t\r\n\"'<>\\") {
		return nil, errors.New("the URL contains characters that are not allowed")
	}
	return u, nil
}

// Shot opens the URL and returns a JPEG of the page as first rendered.
func (a *Agent) Shot(ctx context.Context, req Request) ([]byte, error) {
	u, err := ValidURL(req.URL)
	if err != nil {
		return nil, err
	}
	w, h := clamp(req.Width, 320, 1920, 1280), clamp(req.Height, 240, 1600, 800)
	timeout := time.Duration(clamp(req.TimeoutSeconds, 5, 120, 40)) * time.Second
	select {
	case a.sem <- struct{}{}:
		defer func() { <-a.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	dir, err := os.MkdirTemp("", "shot-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	png := filepath.Join(dir, "shot.png")
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{
		"--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--mute-audio", "--no-first-run",
		"--disable-extensions", "--disable-background-networking", "--disable-sync", "--disable-default-apps",
		"--disable-dev-shm-usage", "--disable-crash-reporter", "--no-default-browser-check", "--disable-features=Translate,MediaRouter",
		// Pages are photographed as they are, also behind a certificate that does not validate.
		"--ignore-certificate-errors",
		// Everything goes through the filtering proxy, loopback names included.
		"--proxy-server=http://" + a.proxy.Addr(), "--proxy-bypass-list=<-loopback>",
		"--user-data-dir=" + filepath.Join(dir, "profile"),
		"--window-size=" + strconv.Itoa(w) + "," + strconv.Itoa(h),
		// How long the page's own timers and animations may run after it loaded, in the page's time
		// (the browser fast-forwards it). The time limit above covers the network.
		"--virtual-time-budget=5000",
		"--screenshot=" + png,
		u.String(),
	}
	cmd := exec.CommandContext(ctx, a.Chrome, args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	// The browser starts helper processes: on timeout the whole group is killed, not just the parent.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 3 * time.Second
	var diag limitedBuffer
	cmd.Stdout, cmd.Stderr = io.Discard, &diag
	runErr := cmd.Run()
	// The browser leaves helper processes behind even after a clean exit. Left alone they pile up until
	// the container may not start another process (seen in the first real run: 14 pictures, then
	// nothing), so the whole group is killed after every page.
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	f, err := os.Open(png)
	if err != nil {
		// The browser says why a page did not load, for example net::ERR_CONNECTION_CLOSED when the
		// site (or a firewall in front of it) drops the connection.
		if m := loadFailedRe.FindSubmatch(diag.Bytes()); m != nil {
			return nil, fmt.Errorf("the site did not serve the page to the browser (%s)", strings.ToLower(strings.TrimPrefix(string(m[1]), "ERR_")))
		}
		switch {
		case ctx.Err() != nil:
			return nil, errors.New("the page did not finish loading in time")
		case runErr != nil:
			return nil, errors.New("the browser could not open the page")
		}
		return nil, errors.New("the browser produced no picture")
	}
	defer f.Close()
	img, _, err := image.Decode(io.LimitReader(f, 64<<20))
	if err != nil {
		return nil, errors.New("the browser's picture could not be read")
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: 78}); err != nil {
		return nil, err
	}
	if out.Len() > maxShotBytes {
		return nil, errors.New("the picture is too large")
	}
	return out.Bytes(), nil
}

var loadFailedRe = regexp.MustCompile(`Page load failed: net::(ERR_[A-Z0-9_]{3,60})`)

// limitedBuffer keeps the first 64 KiB written to it: enough for the browser's own error lines.
type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := 64<<10 - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func clamp(v, lo, hi, def int) int {
	if v == 0 {
		return def
	}
	return max(lo, min(hi, v))
}

// Handler serves GET /health and POST /shot.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		v, err := a.Version(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"browser": "Chromium", "version": v})
	})
	mux.HandleFunc("POST /shot", func(w http.ResponseWriter, r *http.Request) {
		var req Request
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		img, err := a.Shot(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(img)
	})
	return mux
}

// Client is the worker's side of the agent.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

func (c Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 2 * time.Minute}
}

// Version returns the agent's browser version.
func (c Client) Version(ctx context.Context) (string, error) {
	if c.BaseURL == "" {
		return "", errors.New("no screenshot service is configured")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+"/health", nil)
	if err != nil {
		return "", errors.New("the screenshot service address is not valid")
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return "", errors.New("the screenshot service does not answer")
	}
	defer resp.Body.Close()
	var out struct {
		Version string `json:"version"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out) != nil || out.Version == "" {
		return "", errors.New("the screenshot service's browser does not start")
	}
	return out.Version, nil
}

// Shot asks the agent for a picture of one URL.
func (c Client) Shot(ctx context.Context, r Request) ([]byte, error) {
	raw, _ := json.Marshal(r)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+"/shot", bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("the screenshot service address is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, errors.New("the screenshot service does not answer")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxShotBytes+1))
	if err != nil || len(body) > maxShotBytes {
		return nil, errors.New("the screenshot service's answer could not be read")
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 || msg == "" {
			msg = fmt.Sprintf("the screenshot service answered %d", resp.StatusCode)
		}
		return nil, errors.New(msg)
	}
	if !bytes.HasPrefix(body, []byte{0xFF, 0xD8}) {
		return nil, errors.New("the screenshot service did not return a picture")
	}
	return body, nil
}
