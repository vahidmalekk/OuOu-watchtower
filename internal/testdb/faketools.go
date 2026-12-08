package testdb

import (
	"encoding/json"
	"strings"
	"sync"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// The pipeline tests replace the real tool binaries with these scripts, which replay output that
// was captured from the real Subfinder and dnsx. The real binaries are exercised by scripts/e2e.sh.
const fakeSubfinder = `#!/bin/sh
dir=$(dirname "$0")
case " $* " in
  *" -version "*) echo "[INF] Current Version: v2.17.0" >&2; exit 0 ;;
  *" -ls "*) echo '{"name":"shodan","default":true,"recursive":false,"keyRequirement":"required"}'; echo '{"name":"crtsh","default":true,"recursive":false,"keyRequirement":"none"}'; exit 0 ;;
esac
echo "$*" > "$dir/subfinder.argv"
env > "$dir/subfinder.env"
prev=""
for a in "$@"; do
  [ "$prev" = "-pc" ] && cp "$a" "$dir/provider-config.seen" && stat -c '%a' "$a" > "$dir/provider-config.mode"
  prev="$a"
done
[ -f "$dir/subfinder.stderr" ] && cat "$dir/subfinder.stderr" >&2
[ -f "$dir/subfinder.fail" ] && exit 2
cat "$dir/subfinder.jsonl" 2>/dev/null
exit 0
`

// fakeAmass replays amass.txt (relationship lines captured from Amass v4.2.0).
const fakeAmass = `#!/bin/sh
dir=$(dirname "$0")
case " $* " in
  *" -version "*) echo "v4.2.0" >&2; exit 0 ;;
esac
echo "$*" > "$dir/amass.argv"
env > "$dir/amass.env"
[ -f "$dir/amass.fail" ] && exit 1
cat "$dir/amass.txt" 2>/dev/null
echo >&2; echo "The enumeration has finished" >&2
exit 0
`

const fakeDnsx = `#!/bin/sh
dir=$(dirname "$0")
case " $* " in
  *" -version "*) echo "[INF] Current Version: 1.3.1" >&2; exit 0 ;;
esac
echo "$*" >> "$dir/dnsx.argv"
[ -f "$dir/dnsx.sleep" ] && sleep 60
if [ -f "$dir/dnsx.fail" ]; then echo "[WRN] could not reach any resolver" >&2; exit 1; fi
case " $* " in
  *" -w "*) cat "$dir/brute.jsonl" 2>/dev/null; exit 0 ;;
  *" -rcode "*) f=nxdomain.jsonl ;;
  *) f=records.jsonl ;;
esac
while read -r h; do
  case "$h" in
    wt-*) [ -f "$dir/wildcard.jsonl" ] && sed "s/HOST/$h/" "$dir/wildcard.jsonl" ;;
    *) grep -F "\"host\":\"$h\"" "$dir/$f" 2>/dev/null ;;
  esac
done
exit 0
`

const fakeNaabu = `#!/bin/sh
dir=$(dirname "$0")
case " $* " in
  *" -version "*) echo "[INF] Current Version: 2.8.0" >&2; exit 0 ;;
esac
echo "$*" >> "$dir/naabu.argv"
prev=""; list=""
for a in "$@"; do [ "$prev" = "-list" ] && list="$a"; prev="$a"; done
cp "$list" "$dir/naabu.targets"
[ -f "$dir/naabu.fail" ] && exit 1
while read -r h; do grep -F "\"ip\":\"$h\"" "$dir/naabu.jsonl" 2>/dev/null; done < "$list"
exit 0
`

const fakeHttpx = `#!/bin/sh
dir=$(dirname "$0")
case " $* " in
  *" -version "*) echo "[INF] Current Version: v1.13.1" >&2; exit 0 ;;
esac
echo "$*" >> "$dir/httpx.argv"
prev=""; list=""
for a in "$@"; do [ "$prev" = "-l" ] && list="$a"; prev="$a"; done
cp "$list" "$dir/httpx.targets"
while read -r t; do
  grep -F "\"input\":\"$t\"" "$dir/httpx.jsonl" 2>/dev/null || echo "{\"input\":\"$t\",\"url\":\"http://$t\",\"status_code\":0,\"failed\":true}"
done < "$list"
exit 0
`

// fakeNuclei replays findings in the format Nuclei v3.11.1 printed in the lab, and mimics its
// template bookkeeping in $HOME.
const fakeNuclei = `#!/bin/sh
dir=$(dirname "$0")
case " $* " in
  *" -version "*) echo "[INF] Nuclei Engine Version: v3.11.1" >&2; exit 0 ;;
  *" -ut "*)
    echo update >> "$dir/nuclei.calls"
    echo "$HOME" > "$dir/nuclei.home"
    if [ -f "$dir/nuclei.update-fail" ]; then echo "[ERR] could not download templates" >&2; exit 1; fi
    mkdir -p "$HOME/nuclei-templates" "$HOME/.config/nuclei"
    v=$(cat "$dir/nuclei.templates-version" 2>/dev/null || echo v10.5.4)
    echo "{\"nuclei-templates-version\":\"$v\"}" > "$HOME/.config/nuclei/.templates-config.json"
    echo "[INF] No new updates found for nuclei templates" >&2; exit 0 ;;
esac
echo scan >> "$dir/nuclei.calls"
echo "$*" > "$dir/nuclei.argv"
env > "$dir/nuclei.env"
prev=""; list=""
for a in "$@"; do [ "$prev" = "-l" ] && list="$a"; prev="$a"; done
cp "$list" "$dir/nuclei.targets"
[ -d "$HOME/nuclei-templates" ] || { echo "no templates installed" >&2; exit 1; }
[ -f "$dir/nuclei.fail" ] && exit 1
while read -r t; do grep -F "\"url\":\"$t\"" "$dir/nuclei.jsonl" 2>/dev/null; done < "$list"
cat "$dir/nuclei.extra.jsonl" 2>/dev/null
exit 0
`

// FakeTools installs the replay scripts in a temporary directory and returns it.
func FakeTools(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"subfinder": fakeSubfinder, "amass": fakeAmass, "dnsx": fakeDnsx, "naabu": fakeNaabu, "httpx": fakeHttpx, "nuclei": fakeNuclei} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// FakeCrtsh starts a stand-in for crt.sh that answers with dir/crtsh.json (an empty list when the
// file is absent) and, while dir/crtsh.fail exists, with HTTP 503. It returns its address.
func FakeCrtsh(t *testing.T, dir string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = os.WriteFile(filepath.Join(dir, "crtsh.query"), []byte(r.URL.RawQuery), 0o644)
		if _, err := os.Stat(filepath.Join(dir, "crtsh.fail")); err == nil {
			http.Error(w, "overloaded", http.StatusServiceUnavailable)
			return
		}
		body, err := os.ReadFile(filepath.Join(dir, "crtsh.json"))
		if err != nil {
			body = []byte("[]")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// FakeWayback starts a stand-in for the Wayback Machine's index that answers with dir/wayback.txt (an
// empty list when the file is absent) and, while dir/wayback.fail exists, with HTTP 503.
func FakeWayback(t *testing.T, dir string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = os.WriteFile(filepath.Join(dir, "wayback.query"), []byte(r.URL.Path+"?"+r.URL.RawQuery), 0o644)
		if _, err := os.Stat(filepath.Join(dir, "wayback.fail")); err == nil {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		body, _ := os.ReadFile(filepath.Join(dir, "wayback.txt"))
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// FakeScreenshots starts a stand-in for the screenshot service. It answers every order with a tiny
// JPEG, records the ordered URLs in dir/shots.urls and, for a URL containing "broken", with an error.
func FakeScreenshots(t *testing.T, dir string) string {
	t.Helper()
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"browser":"Chromium","version":"158.0.8127.107"}`))
			return
		}
		var in struct {
			URL string `json:"url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		mu.Lock()
		f, _ := os.OpenFile(filepath.Join(dir, "shots.urls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		_, _ = f.WriteString(in.URL + "\n")
		f.Close()
		mu.Unlock()
		if strings.Contains(in.URL, "broken") {
			http.Error(w, "the page did not finish loading in time", http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, []byte("fake-jpeg "+in.URL)...))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// Put writes (or, with empty content, removes) a replay data file.
func Put(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if content == "" {
		os.Remove(p)
		return
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
