package noticed

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticewire"
	"github.com/denyfirst/borte/internal/outside"
)

// telegramHost is the one host the bot is reached at.
const telegramHost = "api.telegram.org"

const (
	// maxAnswer bounds an answer's body. joinBatch of the longest messages
	// there are fit in half of it, each with one it replies to: were there
	// more than fit, a stranger could keep Join from ever reading on.
	maxAnswer = 1 << 20
	// joinWait is how long one Join waits for the chat, and pollWait how
	// long Telegram may hold one of its questions open.
	joinWait = 25 * time.Second
	pollWait = 10 * time.Second
	// joinBatch is how many messages to the bot are read at once, and
	// joinReads how often one Join asks, however fast the answers come.
	joinBatch = 5
	joinReads = 20
	// maxTelegram is the longest message Telegram takes, in UTF-16 units.
	maxTelegram = 4096
)

// telegram asks one method of the bot's API and reads its result into into.
// The token is part of the address, so no error is kept: the Result is all.
func (s *Sender) telegram(ctx context.Context, token, method string, ask, into any) notice.Result {
	if !notice.ValidToken(token) {
		return notice.SignInRefused
	}
	body, err := json.Marshal(ask)
	if err != nil {
		return notice.Refused
	}
	transport := &http.Transport{
		Proxy: nil,
		// Whatever address this is given, the way goes to Telegram.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return s.dial(ctx, telegramHost, 443, maxAnswer+maxHeard)
		},
		TLSClientConfig:        s.tls(telegramHost, tls.VersionTLS13),
		TLSHandshakeTimeout:    outside.Wait,
		ResponseHeaderTimeout:  pollWait + 15*time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: sendWait,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+telegramHost+"/bot"+token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return notice.Refused
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "borte")
	resp, err := client.Do(req)
	if err != nil {
		return failed(err)
	}
	defer resp.Body.Close()
	switch code := resp.StatusCode; {
	case code == http.StatusOK:
	case code == http.StatusUnauthorized, code == http.StatusNotFound:
		return notice.SignInRefused // a token Telegram does not know
	case code == http.StatusBadRequest, code == http.StatusForbidden:
		return notice.RecipientRefused // no such chat, or the bot is not in it
	case code == http.StatusConflict:
		return notice.InUse
	case code == http.StatusTooManyRequests, code >= 500:
		return notice.Busy
	default:
		return notice.Refused
	}
	// An answer cut here is no longer JSON. The bound under TLS would not do
	// alone: a small answer may unpack to a very large one.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return notice.Unreachable
	}
	answer := struct {
		OK     bool `json:"ok"`
		Result any  `json:"result"`
	}{Result: into}
	if json.Unmarshal(data, &answer) != nil || !answer.OK {
		return notice.Unreachable
	}
	return notice.Sent
}

// entity marks a part of a message, by its place in UTF-16 units.
type entity struct {
	Type   string `json:"type"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
}

type sendMessage struct {
	Chat     int64    `json:"chat_id"`
	Text     string   `json:"text"`
	Entities []entity `json:"entities"`
	Preview  struct {
		Off bool `json:"is_disabled"`
	} `json:"link_preview_options"`
}

// Telegram sends t to the bot's chat.
func (s *Sender) Telegram(ctx context.Context, b notice.Bot, t notice.Text) notice.Result {
	if !b.Valid() {
		return notice.Refused
	}
	m := sendMessage{Chat: b.Chat}
	m.Text, m.Entities = telegramText(t)
	m.Preview.Off = true
	if units(m.Text) > maxTelegram {
		return notice.Refused
	}
	ctx, cancel := context.WithTimeout(ctx, sendWait)
	defer cancel()
	var sent struct{}
	return s.telegram(ctx, b.Token, "sendMessage", m, &sent)
}

// telegramText writes t as Telegram takes it. The gate's name is marked as
// code, so Telegram makes no link of it.
func telegramText(t notice.Text) (string, []entity) {
	var b strings.Builder
	var marks []entity
	at := 0
	write := func(s, mark string) {
		if mark != "" {
			marks = append(marks, entity{Type: mark, Offset: at, Length: units(s)})
		}
		b.WriteString(s)
		at += units(s)
	}
	write("borte", "bold")
	write(" · ", "")
	write(t.Gate, "code")
	for _, l := range t.Lines {
		write("\n\n", "")
		mark := ""
		if l.Strong {
			mark = "bold"
		}
		write(l.Text, mark)
	}
	return b.String(), marks
}

func units(s string) int { return len(utf16.Encode([]rune(s))) }

// Bot says which bot a token is for.
func (s *Sender) Bot(ctx context.Context, token string) (string, notice.Result) {
	ctx, cancel := context.WithTimeout(ctx, sendWait)
	defer cancel()
	var me struct {
		Bot  bool   `json:"is_bot"`
		Name string `json:"username"`
	}
	if r := s.telegram(ctx, token, "getMe", struct{}{}, &me); r != notice.Sent {
		return "", r
	}
	if !me.Bot || !notice.ValidBotName(me.Name) {
		return "", notice.Unreachable
	}
	return me.Name, notice.Sent
}

// update is one message to the bot, as far as Join reads it.
type update struct {
	ID      int64 `json:"update_id"`
	Message struct {
		Text string `json:"text"`
		Chat struct {
			ID    int64  `json:"id"`
			Type  string `json:"type"`
			Title string `json:"title"`
			First string `json:"first_name"`
			Last  string `json:"last_name"`
		} `json:"chat"`
	} `json:"message"`
}

// Join waits a while for the chat that sends the bot the one-time code, as
// Telegram does when somebody opens the link root got and presses Start. It
// returns chat 0 when none did yet. Every other message to the bot is passed
// over, whoever wrote it.
func (s *Sender) Join(ctx context.Context, token string, code noticewire.Code) (int64, string, notice.Result) {
	if !code.Valid() {
		return 0, "", notice.Refused
	}
	ctx, cancel := context.WithTimeout(ctx, joinWait+sendWait)
	defer cancel()
	end, offset := time.Now().Add(joinWait), int64(0)
	for range joinReads {
		wait := max(0, min(pollWait, time.Until(end)))
		ask := map[string]any{"limit": joinBatch, "timeout": int(wait / time.Second), "allowed_updates": []string{"message"}}
		if offset != 0 {
			ask["offset"] = offset
		}
		var got []update
		if r := s.telegram(ctx, token, "getUpdates", ask, &got); r != notice.Sent {
			return 0, "", r
		}
		for _, u := range got {
			if joins(u.Message.Text, code) && u.Message.Chat.ID != 0 {
				c := u.Message.Chat
				if c.Type == "private" {
					return c.ID, notice.Title(c.First + " " + c.Last), notice.Sent
				}
				return c.ID, notice.Title(c.Title), notice.Sent
			}
			offset = max(offset, u.ID+1)
		}
		if time.Until(end) < time.Second {
			break
		}
	}
	// What was read last is read again by the next Join, and passed over
	// again; so many strangers' messages delay a chat and never hide it.
	return 0, "", notice.Sent
}

// joins reports whether a message is the one Telegram sends for the link:
// "/start CODE", or "/start@bot CODE" in a group.
func joins(text string, code noticewire.Code) bool {
	command, said, ok := strings.Cut(text, " ")
	start, _, _ := strings.Cut(command, "@")
	return ok && start == "/start" && said == string(code)
}
