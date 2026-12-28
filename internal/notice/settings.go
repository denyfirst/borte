package notice

import (
	"encoding/binary"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/hostname"
)

// Bounds of what root gives.
const (
	// MaxTitle bounds a chat's name, in bytes.
	MaxTitle = 128
	// MaxSecret bounds a mail server's user name, and its password.
	MaxSecret = 256
	// MaxAddress bounds a mail address (RFC 5321 allows a path of 256
	// with its brackets).
	MaxAddress = 254
	// MaxRecipients is the most addresses a notice goes to.
	MaxRecipients = 10
	// MaxSettings bounds a channel's settings as they are kept.
	MaxSettings = 4 << 10
)

// ErrSettings is a channel's settings that Borte does not take. It never
// says more, since they hold a secret.
var ErrSettings = errors.New("notice: not the settings of a channel")

// Bot is a Telegram bot and the one chat it writes to.
type Bot struct {
	Token string // the secret @BotFather gave
	Name  string // the bot's user name, without the @
	Chat  int64  // the chat's number; negative for a group
	Title string // the chat's name, or the person's
}

// Account is a mail server, how to sign in there, and who gets the mail.
type Account struct {
	Host     string // the server's name
	Port     uint16 // 465 or 587
	User     string
	Password string
	From     string
	To       []string
}

var (
	botToken = regexp.MustCompile(`^[0-9]{5,16}:[A-Za-z0-9_-]{30,64}$`)
	botName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{3,31}$`)
	mailbox  = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+)*$`)
)

// ValidToken reports whether s has a bot token's shape. It becomes part of an
// address, so nothing that could change the address is in it.
func ValidToken(s string) bool { return botToken.MatchString(s) }

// ValidBotName reports whether s can be a bot's user name.
func ValidBotName(s string) bool { return botName.MatchString(s) }

// Title makes a chat's name fit to keep and show: a stranger may have chosen
// it, so only what can be read stays, on one line. A name with nothing left
// is "a chat with no name".
func Title(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsPrint(r):
			return r
		}
		return -1
	}, s)), " ")
	for len(s) > MaxTitle {
		_, n := utf8.DecodeLastRuneInString(s)
		s = strings.TrimRight(s[:len(s)-n], " ")
	}
	if s == "" {
		return "a chat with no name"
	}
	return s
}

// Valid reports whether b can be used.
func (b Bot) Valid() bool {
	return ValidToken(b.Token) && ValidBotName(b.Name) && b.Chat != 0 && b.Title == Title(b.Title)
}

// ValidMail reports whether s is a bare mail address: a mailbox, an @ and a
// domain in small letters. There is no name, comment, quote or line end in
// it, so it can go into a header as it is.
func ValidMail(s string) bool {
	box, domain, ok := strings.Cut(s, "@")
	return ok && len(s) <= MaxAddress && len(box) <= 64 && mailbox.MatchString(box) && hostname.Valid(domain)
}

// Valid reports whether a can be used: a server by its name, so that its
// certificate can be checked, on a port that means TLS.
func (a Account) Valid() bool {
	return hostname.Valid(a.Host) && (a.Port == 465 || a.Port == 587) && ValidSecret(a.User) && ValidSecret(a.Password) &&
		ValidMail(a.From) && ValidRecipients(a.To)
}

// ValidRecipients reports whether to can get the notices: one to
// MaxRecipients bare addresses, each named once.
func ValidRecipients(to []string) bool {
	for i, a := range to {
		if !ValidMail(a) || slices.Contains(to[:i], a) {
			return false
		}
	}
	return len(to) > 0 && len(to) <= MaxRecipients
}

// ValidSecret reports whether s can be sent when signing in, as the user name
// or the password: one line of text.
func ValidSecret(s string) bool {
	return s != "" && len(s) <= MaxSecret && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// The kept settings begin with the channel they are for and the version of
// their form.
const settingsVersion = 1

// Keep is b in the one form it is kept in.
func (b Bot) Keep() ([]byte, error) {
	if !b.Valid() {
		return nil, ErrSettings
	}
	out := []byte{byte(Telegram), settingsVersion}
	out = binary.BigEndian.AppendUint64(out, uint64(b.Chat)) // #nosec G115 -- the same 64 bits, read back as they are.
	for _, s := range []string{b.Token, b.Name, b.Title} {
		out = put(out, s)
	}
	return out, nil
}

// Keep is a in the one form it is kept in.
func (a Account) Keep() ([]byte, error) {
	if !a.Valid() {
		return nil, ErrSettings
	}
	out := []byte{byte(Mail), settingsVersion}
	out = binary.BigEndian.AppendUint16(out, a.Port)
	for _, s := range append([]string{a.Host, a.User, a.Password, a.From}, a.To...) {
		out = put(out, s)
	}
	return out, nil
}

// KeptBot reads what Keep wrote, and nothing else.
func KeptBot(b []byte) (Bot, error) {
	in := kept{b: b}
	in.head(Telegram)
	v := Bot{Chat: int64(in.number(8)), Token: in.text(), Name: in.text(), Title: in.text()} // #nosec G115 -- the same 64 bits Keep wrote.
	if in.bad || len(in.b) != 0 || !v.Valid() {
		return Bot{}, ErrSettings
	}
	return v, nil
}

// KeptAccount reads what Keep wrote, and nothing else.
func KeptAccount(b []byte) (Account, error) {
	in := kept{b: b}
	in.head(Mail)
	v := Account{Port: uint16(in.number(2)), Host: in.text(), User: in.text(), Password: in.text(), From: in.text()} // #nosec G115 -- two bytes.
	for !in.bad && len(in.b) > 0 && len(v.To) <= MaxRecipients {
		v.To = append(v.To, in.text())
	}
	if in.bad || len(in.b) != 0 || !v.Valid() {
		return Account{}, ErrSettings
	}
	return v, nil
}

func put(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s))) // #nosec G115 -- Valid bounds every field below MaxSecret.
	return append(b, s...)
}

// kept takes fields from the front of kept settings; a short one marks them
// bad.
type kept struct {
	b   []byte
	bad bool
}

func (in *kept) take(n int) []byte {
	if in.bad || len(in.b) < n {
		in.bad = true
		return nil
	}
	out := in.b[:n:n]
	in.b = in.b[n:]
	return out
}

func (in *kept) head(c Channel) {
	h := in.take(2)
	in.bad = in.bad || h[0] != byte(c) || h[1] != settingsVersion
}

func (in *kept) number(bytes int) uint64 {
	var n uint64
	for _, b := range in.take(bytes) {
		n = n<<8 | uint64(b)
	}
	return n
}

func (in *kept) text() string { return string(in.take(int(in.number(2)))) } // #nosec G115 -- two bytes.

// Called is what the pages call the chat.
func (b Bot) Called() string { return b.Title }

// Called is what the pages call the account: who gets the mail.
func (a Account) Called() string {
	s := a.To[0]
	if more := len(a.To) - 1; more > 0 {
		s += " and " + strconv.Itoa(more) + " more"
	}
	return Title(s)
}
