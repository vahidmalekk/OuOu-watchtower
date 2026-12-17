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

// aiChatConcurrency is how many assistant answers one worker writes at the same time.
const aiChatConcurrency = 3

// aiChatLoop writes the assistant's answers. The API server stores a question with an empty answer;
// a worker, which has internet access, asks the provider and fills the answer in.
func (w *Worker) aiChatLoop(ctx context.Context) {
	t := time.NewTicker(w.cfg.Worker.PollInterval)
	defer t.Stop()
	slots := make(chan struct{}, aiChatConcurrency)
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
					break claim // all slots busy; look again at the next tick
				}
				m, err := w.q.ClaimAIMessage(ctx)
				if err != nil {
					<-slots
					if !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
						w.log.Warn("assistant claim failed", "error", err.Error())
					}
					break claim
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-slots }()
					w.safely("an assistant answer", func() bool { w.aiChatOne(ctx, m); return true })
				}()
			}
		}
	}
}

// aiChatOne writes one answer and records it.
func (w *Worker) aiChatOne(ctx context.Context, m db.AiMessage) {
	started := time.Now()
	bg := context.WithoutCancel(ctx)
	reply, errMsg := w.aiAnswer(ctx, m)
	if ctx.Err() != nil {
		// Shutting down: hand the answer back so that another worker writes it straight away.
		if err := w.q.ReleaseAIMessage(bg, m.ID); err != nil {
			w.log.Error("could not hand back assistant answer", "message_id", m.ID.String(), "error", err.Error())
		}
		return
	}
	p := db.FinishAIMessageParams{ID: m.ID, State: "DONE", Content: reply.Text, InputTokens: reply.InputTokens, OutputTokens: reply.OutputTokens}
	if errMsg != "" {
		p = db.FinishAIMessageParams{ID: m.ID, State: "FAILED", Error: errMsg}
	} else if reply.Truncated {
		p.Content += "\n\n(The answer was cut off at the length limit. Ask for the rest, or ask a narrower question.)"
	}
	if err := w.q.FinishAIMessage(bg, p); err != nil {
		w.log.Error("could not record assistant answer", "message_id", m.ID.String(), "error", err.Error())
	}
	// Never the question or the answer: only who answered and how long it took.
	w.log.Info("assistant answered", "message_id", m.ID.String(), "provider", m.Provider, "model", m.Model, "state", p.State,
		"duration_ms", time.Since(started).Milliseconds(), "input_tokens", reply.InputTokens, "output_tokens", reply.OutputTokens)
}

// aiAnswer asks the provider. It returns the reply, or a message for the user when there is none.
func (w *Worker) aiAnswer(ctx context.Context, m db.AiMessage) (ai.Reply, string) {
	d, ok := ai.Lookup(m.Provider)
	if !ok {
		return ai.Reply{}, "The AI provider chosen for this question is not known."
	}
	row, err := w.q.GetAIProvider(ctx, m.Provider)
	if err != nil || !row.Enabled {
		return ai.Reply{}, "The AI provider chosen for this question (" + d.Label + ") is no longer enabled. Ask again."
	}
	key := ""
	if row.Secret != nil {
		plain, err := w.box.Open(row.Secret, "ai:"+row.Provider)
		if err != nil {
			return ai.Reply{}, "The stored API key could not be decrypted on this worker (master key missing or changed). An administrator has to store the key again."
		}
		key = string(plain)
	}
	conv, err := w.q.GetAIConversationForWorker(ctx, m.ConversationID)
	if err != nil {
		return ai.Reply{}, "The conversation no longer exists."
	}
	bud := aichat.BudgetFor(d)
	// A conversation without a project is about all of them.
	var summary string
	system := aichat.System
	about := "all"
	if conv.ProjectID == nil {
		summary, err = aichat.SummaryAll(ctx, w.q, bud)
		system = aichat.SystemAll
	} else {
		about = conv.ProjectID.String()
		summary, err = aichat.Summary(ctx, w.q, *conv.ProjectID, bud)
	}
	if err != nil {
		if ctx.Err() == nil {
			w.log.Error("assistant could not read the project", "project_id", about, "error", err.Error())
		}
		return ai.Reply{}, "The project's data could not be read. Try again."
	}
	all, err := w.q.ListAIMessages(ctx, m.ConversationID)
	if err != nil {
		return ai.Reply{}, "The conversation could not be read. Try again."
	}
	var earlier []db.AiMessage
	for _, x := range all {
		if x.ID == m.ID {
			break
		}
		earlier = append(earlier, x)
	}
	history := aichat.History(earlier, bud.History)
	cctx, cancel := context.WithTimeout(ctx, aichat.AnswerTimeout)
	defer cancel()
	reply, err := ai.Chat(cctx, w.aiClient(d, aichat.AnswerTimeout), d, d.BaseURL(row.BaseUrl), key, m.Model,
		system(summary, time.Now()), history, aichat.MaxAnswerTokens)
	if err != nil {
		var e *ai.Error
		if errors.As(err, &e) {
			return ai.Reply{}, e.Msg
		}
		return ai.Reply{}, "The question could not be answered."
	}
	return reply, ""
}
