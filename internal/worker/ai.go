package worker

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/ai"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// aiCheckTimeout bounds one connection check, all of its requests together.
const aiCheckTimeout = 45 * time.Second

// aiCheckLoop runs the AI provider connection checks an administrator asked for. The API server has
// no internet access; workers do.
func (w *Worker) aiCheckLoop(ctx context.Context) {
	t := time.NewTicker(w.cfg.Worker.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for i := 0; i < 4 && ctx.Err() == nil; i++ {
				if !w.safely("an AI provider check", func() bool { return w.aiCheckOne(ctx) }) {
					break
				}
			}
		}
	}
}

// aiCheck asks the provider of one stored configuration whether it answers.
func (w *Worker) aiCheck(ctx context.Context, row db.AiProvider) (state, detail string, models []string) {
	models = []string{}
	d, ok := ai.Lookup(row.Provider)
	if !ok {
		return "FAILED", "Unknown provider.", models
	}
	key := ""
	if row.Secret != nil {
		plain, err := w.box.Open(row.Secret, "ai:"+row.Provider)
		if err != nil {
			return "FAILED", "The stored key could not be decrypted on this worker (master key missing or changed). Store the key again.", models
		}
		key = string(plain)
	}
	cctx, cancel := context.WithTimeout(ctx, aiCheckTimeout)
	defer cancel()
	res, err := ai.Check(cctx, w.aiClient(d, aiCheckTimeout), d, d.BaseURL(row.BaseUrl), key)
	if err != nil {
		var e *ai.Error
		if errors.As(err, &e) {
			return "FAILED", e.Msg, models
		}
		return "FAILED", "The check failed.", models
	}
	return "OK", res.Detail, res.Models
}

// aiCheckOne claims and runs one queued check; false when there was none.
func (w *Worker) aiCheckOne(ctx context.Context) bool {
	row, err := w.q.ClaimAICheck(ctx)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
			w.log.Warn("ai check claim failed", "error", err.Error())
		}
		return false
	}
	state, detail, models := w.aiCheck(ctx, row)
	if ctx.Err() != nil {
		return false // shutting down: the lease expires and another worker runs the check
	}
	raw, _ := json.Marshal(models)
	if err := w.q.FinishAICheck(context.WithoutCancel(ctx), db.FinishAICheckParams{CheckState: state, CheckDetail: detail,
		Models: raw, Provider: row.Provider, CheckRequestedAt: row.CheckRequestedAt}); err != nil {
		w.log.Error("could not record ai check", "provider", row.Provider, "error", err.Error())
	}
	w.log.Info("ai provider checked", "provider", row.Provider, "state", state, "models", len(models))
	return true
}
