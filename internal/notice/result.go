package notice

// Channel is one of the two ways a notice goes.
type Channel uint8

const (
	Telegram Channel = 1
	Mail     Channel = 2
)

// Valid reports whether c is a channel.
func (c Channel) Valid() bool { return c == Telegram || c == Mail }

func (c Channel) String() string {
	switch c {
	case Telegram:
		return "Telegram"
	case Mail:
		return "mail"
	}
	return "no channel"
}

// Result is how a try to reach a channel ended. It is all that is kept of
// what a mail server or Telegram said.
type Result uint8

const (
	Sent             Result = 1  // it was taken
	SentToSome       Result = 2  // the mail server refused some of the addresses
	NoName           Result = 3  // the server's name leads nowhere
	Inside           Result = 4  // it leads to an address that is not on the internet
	Unreachable      Result = 5  // no answer, or one that is not the service's
	Untrusted        Result = 6  // its certificate does not hold for its name
	NoTLS            Result = 7  // the mail server offers no encryption
	NoPassword       Result = 8  // the mail server takes no user name and password
	SignInRefused    Result = 9  // the token, or the user name and password, were refused
	SenderRefused    Result = 10 // the mail server refused the sender's address
	RecipientRefused Result = 11 // the chat, or every address, was refused
	Refused          Result = 12 // the message itself was refused
	Busy             Result = 13 // the service asks to wait
	InUse            Result = 14 // another program reads the bot's messages
	Off              Result = 15 // the channel is not on
	TooMany          Result = 16 // borte-notice sends no more this hour

	lastResult = TooMany
)

// Valid reports whether r is a result.
func (r Result) Valid() bool { return r >= Sent && r <= lastResult }

// Arrived reports whether somebody got the message.
func (r Result) Arrived() bool { return r == Sent || r == SentToSome }

// Say is r in words: a whole sentence for root's terminal and the gate's page.
func (r Result) Say(c Channel) string {
	telegram := c == Telegram
	pick := func(t, m string) string {
		if telegram {
			return t
		}
		return m
	}
	switch r {
	case Sent:
		return "It arrived."
	case SentToSome:
		return "The mail server took it for some of the addresses and refused the others."
	case NoName:
		return pick("Telegram's name was not found, so this server may look up no names at all.", "The mail server's name was not found.")
	case Inside:
		return pick("Telegram's name leads to an address inside a private network.", "The mail server's name leads to an address inside a private network. Borte reaches only one on the internet.")
	case Unreachable:
		return pick("Telegram does not answer.", "The mail server does not answer.")
	case Untrusted:
		return pick("The certificate shown is not Telegram's.", "The mail server's certificate does not hold for its name.")
	case NoTLS:
		return "The mail server offers no encryption, so nothing was sent."
	case NoPassword:
		return "The mail server does not take a user name and a password."
	case SignInRefused:
		return pick("Telegram refuses the bot's token.", "The mail server refuses the user name or the password.")
	case SenderRefused:
		return "The mail server refuses the sender's address."
	case RecipientRefused:
		return pick("Telegram refuses the chat: the bot was blocked, or taken out of the group.", "The mail server refuses every address.")
	case Refused:
		return pick("Telegram refuses the message.", "The mail server refuses the message.")
	case Busy:
		return pick("Telegram asks to wait.", "The mail server asks to wait.")
	case InUse:
		return "Another program reads this bot's messages. Give Borte a bot of its own."
	case Off:
		return pick("Notices by Telegram are off.", "Notices by mail are off.")
	case TooMany:
		return "Borte sends no more this hour."
	}
	return ""
}
