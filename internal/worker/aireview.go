package worker

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/ai"
	"github.com/watchtower-easm/watchtower/internal/aichat"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// aiReviewConcurrency is how many AI opinions one worker writes at the same time.
const aiReviewConcurrency = 2

// aiReviewLoop writes the AI opinions users asked for: on a finding, or on a host's service scan.
func (w *Worker) aiReviewLoop(ctx context.Context) {
	t := time.NewTicker(w.cfg.Worker.PollInterval)
	defer t.Stop()
	slots := make(chan struct{}, aiReviewConcurrency)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		claim:
			for ctx.Err() == nil {
				select {
				case slots <- struct{}{}:
				default:
					break claim
				}
				r, err := w.q.ClaimAIReview(ctx)
				if err != nil {
					<-slots
					if !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
						w.log.Warn("ai review claim failed", "error", err.Error())
					}
					break claim
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-slots }()
					w.safely("an AI review", func() bool { w.aiReviewOne(ctx, r); return true })
				}()
			}
		}
	}
}

func (w *Worker) aiReviewOne(ctx context.Context, r db.AiReview) {
	started := time.Now()
	bg := context.WithoutCancel(ctx)
	reply, errMsg := w.aiReview(ctx, r)
	if ctx.Err() != nil {
		if err := w.q.ReleaseAIReview(bg, r.ID); err != nil {
			w.log.Error("could not hand back ai review", "review_id", r.ID.String(), "error", err.Error())
		}
		return
	}
	p := db.FinishAIReviewParams{ID: r.ID, RequestedAt: r.RequestedAt, State: "FAILED", Error: errMsg}
	if errMsg == "" {
		verdict, body := aichat.ParseVerdict(r.Kind, reply.Text)
		if reply.Truncated {
			body += "\n\n(The answer was cut off at the length limit.)"
		}
		p = db.FinishAIReviewParams{ID: r.ID, RequestedAt: r.RequestedAt, State: "DONE", Verdict: verdict, Content: body,
			InputTokens: reply.InputTokens, OutputTokens: reply.OutputTokens}
	}
	if err := w.q.FinishAIReview(bg, p); err != nil {
		w.log.Error("could not record ai review", "review_id", r.ID.String(), "error", err.Error())
	}
	w.log.Info("ai review written", "review_id", r.ID.String(), "kind", r.Kind, "provider", r.Provider, "model", r.Model, "state", p.State,
		"verdict", p.Verdict, "duration_ms", time.Since(started).Milliseconds(), "input_tokens", reply.InputTokens, "output_tokens", reply.OutputTokens)
}

// aiReview asks the provider. It returns the reply, or a message for the user when there is none.
func (w *Worker) aiReview(ctx context.Context, r db.AiReview) (ai.Reply, string) {
	d, ok := ai.Lookup(r.Provider)
	if !ok {
		return ai.Reply{}, "The AI provider chosen for this check is not known."
	}
	row, err := w.q.GetAIProvider(ctx, r.Provider)
	if err != nil || !row.Enabled {
		return ai.Reply{}, "The AI provider chosen for this check (" + d.Label + ") is no longer enabled. Ask again."
	}
	key := ""
	if row.Secret != nil {
		plain, err := w.box.Open(row.Secret, "ai:"+row.Provider)
		if err != nil {
			return ai.Reply{}, "The stored API key could not be decrypted on this worker (master key missing or changed). An administrator has to store the key again."
		}
		key = string(plain)
	}
	var prompt aichat.ReviewPrompt
	switch {
	case r.Kind == aichat.KindFinding && r.VulnerabilityID != nil:
		prompt, err = aichat.FindingPrompt(ctx, w.q, *r.VulnerabilityID)
	case r.Kind == aichat.KindServices && r.AssetID != nil:
		prompt, err = aichat.ServicesPrompt(ctx, w.q, *r.AssetID, d)
	default:
		return ai.Reply{}, "This check has nothing to look at."
	}
	switch {
	case errors.Is(err, aichat.ErrNothingToReview):
		return ai.Reply{}, "The service scan of this host has no results to read."
	case errors.Is(err, pgx.ErrNoRows):
		return ai.Reply{}, "What this check was about no longer exists."
	case err != nil:
		if ctx.Err() == nil {
			w.log.Error("ai review could not read its subject", "review_id", r.ID.String(), "error", err.Error())
		}
		return ai.Reply{}, "The data for this check could not be read. Try again."
	}
	cctx, cancel := context.WithTimeout(ctx, aichat.AnswerTimeout)
	defer cancel()
	reply, err := ai.Chat(cctx, w.aiClient(d, aichat.AnswerTimeout), d, d.BaseURL(row.BaseUrl), key, r.Model, prompt.System,
		[]ai.Message{{Role: "user", Content: prompt.User}}, aichat.MaxReviewTokens)
	if err != nil {
		var e *ai.Error
		if errors.As(err, &e) {
			return ai.Reply{}, e.Msg
		}
		return ai.Reply{}, "The check could not be completed."
	}
	return reply, ""
}
