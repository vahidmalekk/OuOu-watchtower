package ai

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLiveProviders talks to the real providers, through the same network-restricted client the
// worker uses. It runs only with WATCHTOWER_AI_LIVE=1, because it needs internet access:
//
//	WATCHTOWER_AI_LIVE=1 go test -run TestLiveProviders -v ./internal/ai/
//
// Without keys it proves what can be proved for free: each hosted provider answers at the address
// Watchtower uses and refuses an invalid key with HTTP 401, and the two public model lists have the
// shape the check reads. With a real key in WATCHTOWER_AI_LIVE_<PROVIDER>_KEY (CLAUDE, OPENROUTER,
// VENICE) it also runs the whole check for that provider; with WATCHTOWER_AI_LIVE_OLLAMA_URL, for
// an Ollama server.
func TestLiveProviders(t *testing.T) {
	if os.Getenv("WATCHTOWER_AI_LIVE") != "1" {
		t.Skip("set WATCHTOWER_AI_LIVE=1 to talk to the real providers")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	const invalid = "sk-watchtower-connection-test-not-a-real-key"

	for _, id := range []string{"claude", "openrouter", "venice"} {
		d := provider(t, id)
		t.Run(id+"/invalid key is refused", func(t *testing.T) {
			_, err := Check(ctx, Client(d, 30*time.Second), d, d.DefaultBaseURL, invalid)
			t.Logf("%s answered: %v", d.DefaultBaseURL, err)
			wantErr(t, err, "HTTP 401")
		})
		t.Run(id+"/a question with an invalid key is refused", func(t *testing.T) {
			_, err := Chat(ctx, Client(d, 30*time.Second), d, d.DefaultBaseURL, invalid, "any-model", "Answer briefly.", []Message{{Role: "user", Content: "Say OK."}}, 16)
			t.Logf("%s answered: %v", d.DefaultBaseURL, err)
			wantErr(t, err, "HTTP 401")
		})
		// WATCHTOWER_AI_LIVE_<PROVIDER>_MODEL together with the key asks one real, tiny question.
		if key, model := os.Getenv("WATCHTOWER_AI_LIVE_"+strings.ToUpper(id)+"_KEY"), os.Getenv("WATCHTOWER_AI_LIVE_"+strings.ToUpper(id)+"_MODEL"); key != "" && model != "" {
			t.Run(id+"/a real question", func(t *testing.T) {
				res, err := Chat(ctx, Client(d, 60*time.Second), d, d.DefaultBaseURL, key, model, "Answer in one word.", []Message{{Role: "user", Content: "Reply with the word OK."}}, 64)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("answer %q, tokens in/out %v/%v", res.Text, res.InputTokens, res.OutputTokens)
			})
		}
		if key := os.Getenv("WATCHTOWER_AI_LIVE_" + strings.ToUpper(id) + "_KEY"); key != "" {
			t.Run(id+"/real key", func(t *testing.T) {
				res, err := Check(ctx, Client(d, 30*time.Second), d, d.DefaultBaseURL, key)
				if err != nil {
					t.Fatal(err)
				}
				if len(res.Models) == 0 {
					t.Fatal("no models listed")
				}
				t.Logf("%s (first: %s)", res.Detail, res.Models[0])
			})
		}
	}

	public := map[string]string{"openrouter": "/models", "venice": "/models?type=text"}
	for id, path := range public {
		d := provider(t, id)
		t.Run(id+"/public model list", func(t *testing.T) {
			models, err := listIDs(ctx, Client(d, 30*time.Second), d.DefaultBaseURL+path, bearer(""), "data", "id")
			if err != nil {
				t.Fatal(err)
			}
			kept := tidy(models)
			if len(kept) == 0 {
				t.Fatal("the list is empty")
			}
			if len(kept) != len(models) {
				t.Logf("%d of %d names were dropped (duplicates or characters outside the accepted set)", len(models)-len(kept), len(models))
			}
			t.Logf("%d models, for example %s", len(kept), kept[0])
		})
	}

	if u := os.Getenv("WATCHTOWER_AI_LIVE_OLLAMA_URL"); u != "" {
		d := provider(t, "ollama")
		t.Run("ollama", func(t *testing.T) {
			res, err := Check(ctx, Client(d, 30*time.Second), d, u, "")
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s %v", res.Detail, res.Models)
		})
	}
}
