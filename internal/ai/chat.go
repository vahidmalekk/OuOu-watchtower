package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Message is one turn of a conversation. Role is "user" or "assistant".
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Reply is a provider's answer.
type Reply struct {
	Text string
	// Truncated: the provider stopped at the length limit, so the answer is incomplete.
	Truncated bool
	// Token counts as the provider reports them; nil when it does not.
	InputTokens, OutputTokens *int32
}

// OllamaContext is the context window asked of Ollama. Its default is a few thousand tokens and it
// drops whatever does not fit without saying so, which would silently lose the project data.
const OllamaContext = 16384

const maxReplyBody = 4 << 20

// Chat sends a conversation to provider d and returns its answer. system is the instruction text;
// msgs alternate user and assistant and end with a user message. client must enforce the outbound
// network policy.
func Chat(ctx context.Context, client *http.Client, d Descriptor, baseURL, key, model, system string, msgs []Message, maxTokens int) (Reply, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	switch {
	case baseURL == "":
		return Reply{}, &Error{"No address is configured for this provider."}
	case d.NeedsKey && key == "":
		return Reply{}, &Error{"No API key is stored for this provider."}
	case model == "":
		return Reply{}, &Error{"No model is chosen for this provider."}
	case len(msgs) == 0 || msgs[len(msgs)-1].Role != "user":
		return Reply{}, &Error{"There is no question to answer."}
	}
	var (
		reply Reply
		err   error
	)
	switch d.ID {
	case "claude":
		reply, err = claudeChat(ctx, client, baseURL, key, model, system, msgs, maxTokens)
	case "openrouter", "venice", "deepseek":
		reply, err = openAIChat(ctx, client, baseURL, key, model, system, msgs, maxTokens)
	case "ollama":
		reply, err = ollamaChat(ctx, client, baseURL, key, model, system, msgs, maxTokens)
	default:
		return Reply{}, &Error{"Unknown provider."}
	}
	if err != nil {
		return Reply{}, err
	}
	reply.Text = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(reply.Text, "\x00", ""), ""))
	if reply.Text == "" {
		return Reply{}, &Error{"The model returned an empty answer. Ask again, or choose another model."}
	}
	return reply, nil
}

// claudeChat uses the Anthropic Messages API (POST /v1/messages).
func claudeChat(ctx context.Context, client *http.Client, baseURL, key, model, system string, msgs []Message, maxTokens int) (Reply, error) {
	body := map[string]any{"model": model, "max_tokens": maxTokens, "messages": msgs}
	if system != "" {
		body["system"] = system
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens  *int32 `json:"input_tokens"`
			OutputTokens *int32 `json:"output_tokens"`
		} `json:"usage"`
	}
	auth := func(r *http.Request) {
		r.Header.Set("X-Api-Key", key)
		r.Header.Set("Anthropic-Version", claudeVersion)
	}
	if err := postJSON(ctx, client, baseURL+"/v1/messages", auth, body, &res); err != nil {
		return Reply{}, err
	}
	var text strings.Builder
	for _, c := range res.Content {
		if c.Type == "text" {
			text.WriteString(c.Text)
		}
	}
	if res.StopReason == "refusal" && strings.TrimSpace(text.String()) == "" {
		return Reply{}, &Error{"The model declined to answer this question."}
	}
	return Reply{Text: text.String(), Truncated: res.StopReason == "max_tokens", InputTokens: res.Usage.InputTokens, OutputTokens: res.Usage.OutputTokens}, nil
}

// openAIChat uses the chat-completions format that OpenRouter, Venice AI and DeepSeek serve.
func openAIChat(ctx context.Context, client *http.Client, baseURL, key, model, system string, msgs []Message, maxTokens int) (Reply, error) {
	all := make([]Message, 0, len(msgs)+1)
	if system != "" {
		all = append(all, Message{Role: "system", Content: system})
	}
	all = append(all, msgs...)
	body := map[string]any{"model": model, "messages": all, "max_tokens": maxTokens, "stream": false}
	var res struct {
		Choices []struct {
			Message struct {
				Content *string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     *int32 `json:"prompt_tokens"`
			CompletionTokens *int32 `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := postJSON(ctx, client, baseURL+"/chat/completions", bearer(key), body, &res); err != nil {
		return Reply{}, err
	}
	if len(res.Choices) == 0 {
		return Reply{}, &Error{"The provider's answer contained no reply."}
	}
	c := res.Choices[0]
	text := ""
	if c.Message.Content != nil {
		text = *c.Message.Content
	}
	return Reply{Text: text, Truncated: c.FinishReason == "length", InputTokens: res.Usage.PromptTokens, OutputTokens: res.Usage.CompletionTokens}, nil
}

// ollamaChat uses Ollama's own API (POST /api/chat), which lets the request set the context window.
func ollamaChat(ctx context.Context, client *http.Client, baseURL, key, model, system string, msgs []Message, maxTokens int) (Reply, error) {
	all := make([]Message, 0, len(msgs)+1)
	if system != "" {
		all = append(all, Message{Role: "system", Content: system})
	}
	all = append(all, msgs...)
	body := map[string]any{"model": model, "messages": all, "stream": false,
		"options": map[string]any{"num_ctx": OllamaContext, "num_predict": maxTokens}}
	var res struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		DoneReason      string `json:"done_reason"`
		PromptEvalCount *int32 `json:"prompt_eval_count"`
		EvalCount       *int32 `json:"eval_count"`
	}
	if err := postJSON(ctx, client, baseURL+"/api/chat", bearer(key), body, &res); err != nil {
		return Reply{}, err
	}
	return Reply{Text: res.Message.Content, Truncated: res.DoneReason == "length", InputTokens: res.PromptEvalCount, OutputTokens: res.EvalCount}, nil
}

// postJSON sends body as JSON and decodes a 200 answer into into. Like the connection check, it
// never repeats what the other side answered in an error.
func postJSON(ctx context.Context, client *http.Client, rawURL string, auth authFn, body, into any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return &Error{"The request could not be built."}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(raw))
	if err != nil {
		return &Error{"The address is not valid."}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Watchtower")
	auth(req)
	resp, err := client.Do(req)
	if err != nil {
		return transportError(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return chatStatusError(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBody+1))
	if err != nil {
		return transportError(ctx, err)
	}
	if len(data) > maxReplyBody {
		return &Error{"The answer was larger than Watchtower accepts."}
	}
	if json.Unmarshal(data, into) != nil {
		return &Error{"The answer was not the JSON this provider's API returns."}
	}
	return nil
}

// chatStatusError words the statuses that mean something different for a question than for a
// connection check; the rest are shared.
func chatStatusError(code int) error {
	switch code {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return &Error{fmt.Sprintf("The provider did not accept the request (HTTP %d). The model name may be wrong, or the conversation is too long for this model: start a new conversation or choose another model.", code)}
	case http.StatusNotFound:
		return &Error{"The provider does not know this model (HTTP 404). Choose a model on the AI Providers page; a connection test lists the ones available."}
	case http.StatusRequestEntityTooLarge:
		return &Error{"The question and the project data together are too large for this provider (HTTP 413). Start a new conversation."}
	case 529:
		return &Error{"The provider is overloaded right now (HTTP 529). Try again in a minute."}
	}
	return statusError(code)
}
