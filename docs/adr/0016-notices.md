# 0016 — Notices by Telegram or mail

Date: 27 December 2026.
Status: accepted. The steps at the end say what is built.

## Context

The audit log and the gate's page say what happened and what is wrong, but only
to an admin who opens them, with the tunnel on. Nobody opens them at night. So
today:

- somebody adds an admin device with a stolen session, and the other admins
  learn of it when they next read the log;
- wrong codes close a person's unlocking again and again, and nobody asks why;
- a certificate that cannot be renewed takes the pages and every web place down
  on its last day;
- the daily backup has failed for a week.

The plan asks for notices by the organisation's own mail server or by Telegram,
off until somebody turns them on. A notice leaves the gate for a computer that
is not the organisation's, and whoever sends it needs a password or a bot's
token. So the questions are who may turn them on, who holds that secret, and
what a notice gives away.

## Decision

### Root turns them on, in the terminal

- `sudo borte notices --telegram`, `--mail` and `--off`, as a certificate and a
  backup are root's too. The pages show how notices stand and change nothing.
  `--off` ends both, and with `--telegram` or `--mail` that one. `sudo borte
  notices` alone says where they go.
- **A stolen admin session can neither turn them off nor send them elsewhere.**
  Those are the first two things it would do.
- The audit log says when root turned a channel on or off.

### A process of its own holds the secret and writes the words

- **`borte-notice`** runs as its own user with no capability, and starts only
  once it is asked something, so a gate without notices has no such process. It
  is fenced as `borte-certd` is
  ([ADR 0009](0009-borte-certd.md#what-borte-certd-may-reach)): nothing inside,
  nothing of the gate itself, and out only DNS to the host's resolvers and three
  ports of the internet, 443 for Telegram and 465 and 587 for mail. (Changed 28
  December 2026. The firewall was to open a port with its channel, but a change
  there restarts `borte-netd`, and a port that leads nowhere gives nothing.)
- **Its two sockets are off until root turns a channel on.** One is `borted`'s,
  for what is to be told. The other opens for root alone, for what only root may
  ask. Which channels are on, both may ask. So on a gate without notices nobody
  can ask `borte-notice` anything, and nothing starts it. While root turns a
  channel on, the sockets are there for that alone: they come at every boot only
  once the channel is kept, and a try that ends early takes them away again.
- **The bot's token and the mail password are its alone,** kept as systemd
  encrypted credentials that no other unit can load. `borted` never sees them,
  and no page, log, error or backup holds them. After a restore root gives them
  again, as with the DNS token.
- **`borted` hands it no text.** It sends which notice it is, how often it
  happened, and when. `borte-notice` has the sentences. So a `borted` that was
  taken over can send a false alarm or none, and cannot use the channel to
  carry the gate's data out in words of its own.

### What is told

A fixed list, with nothing to choose. Each one asks somebody to do something.

| Was it you? | The gate needs you |
|---|---|
| A new admin, a new admin device, or new recovery codes for an admin | A certificate ends within 14 days and is not renewed; again at 7, 3 and 1, and when it has ended |
| An admin signed in with a recovery code | No daily backup for three days |
| Wrong codes closed an admin's sign-in or a person's unlocking | A web place was stopped, because its app shows another certificate |
| A new device | The audit log does not hold together |
| A place outside the ceiling was asked for | The audit log's copy has not arrived for a day ([ADR 0018](0018-a-copy-of-the-audit-log.md)) |
| Everyone out | A newer Borte is out ([ADR 0019](0019-a-newer-release.md)) |
| The ceiling was changed on the server ([ADR 0020](0020-the-first-ten-minutes.md)) | The DNS record for the next certificate is due, when somebody writes it by hand ([ADR 0022](0022-the-dns-you-have.md)) |

Ordinary sign-ins, unlocks and changes are not told. The audit log has them, and
a channel that speaks all day is muted.

A notice goes by a record's action and how it ended, never by its sentence,
which holds names that could say anything. So what is told has actions of its
own: a wrong try that closed somebody's sign-in or unlocking is another one than
a wrong try.

What stays wrong is told again, or one missed message would be the only one: a
certificate at each of those days, a daily backup every seven days from the third
day on, and the audit log's copy and a newer Borte every seven days from the
first. A channel that was just turned on hears at once what is wrong then, and
nothing of what happened before.

### What a notice says

- **Never a name, an address or a place.** It passes through a mail server, and
  through Telegram's computers. It says what happened, how often, and which gate
  it was:

  > **borte** · gate.example.org
  >
  > Wrong codes closed someone's unlocking, twice.
  >
  > Was it one of you? The audit log says who, and from which device.

- **Borte writes no link and asks for no code,** and the setup says so. A
  message with a link, or one that wants a code, is not from Borte. The pages
  open only inside the tunnel anyway.
- The gate's name is not a secret: its certificate is in the public
  Certificate Transparency logs.

### When

- What the audit log records is told from the audit log, after a mark `borted`
  keeps. So there is no notice about something the log does not hold, and a
  restart loses none. What the log does not record, such as a certificate's last
  days, `borted` looks at once an hour.
- What comes within a minute goes in one message. At most twelve go out in an
  hour; the last says that there is more in the audit log. `borte-notice` counts
  them itself, so a `borted` that was taken over cannot send a flood.
- One that did not arrive is tried again after 1, 5, 15 and 60 minutes, then
  every hour, and given up after a day. With two channels each is tried by
  itself. What happens meanwhile joins what waits, so a channel that works
  again gets one message, not all it missed.
- After the twelfth in an hour a channel rests for ten minutes at a time, and
  what waits then goes in one message. That is no failure.
- When `borted`'s disk takes no more, `borted` cannot keep that a notice went
  out, and would send it again every second. It sends none for an hour then.
- The gate's page shows the last notice and whether it arrived. While a channel
  fails, the menu marks the page, as for a certificate. It does too while a mail
  server takes a notice for some of the addresses and refuses the others.

### Telegram

- Root makes a bot with @BotFather and gives its token in the terminal, with no
  echo.
- **Then the terminal shows a QR code.** Root scans it with the phone, Telegram
  opens the bot, and one tap on Start connects the chat. Nobody looks for the
  number of a chat. The code holds 128 random bits, is good once and for ten
  minutes, and only the chat that sends it back is taken. The terminal names
  that chat and asks before it is kept; what was typed before the name was there
  is no answer. The same link is there as text, for Telegram on a computer, and
  a second one adds the bot to a group.
- After that Borte never reads from Telegram again, so nobody can tell the gate
  anything there.
- Borte reaches `api.telegram.org` on 443 alone, over TLS checked against the
  system's authorities, and follows no redirect. The token is part of the
  address there, so no error or log ever holds the address or Telegram's own
  words.
- **Telegram can read every notice,** and root is told so before the token is
  asked for.

### Mail

- The organisation's mail server by its name, on 465 (TLS from the first byte)
  or 587 (STARTTLS). Nothing is sent before TLS, and a server that does not
  offer it is refused. Its certificate has to be good for that name.
- A user name, a password, a sender and up to ten addresses. Only bare addresses
  are taken, so none can add a header.
- What the mail server says is never shown or kept, and at most 256 KiB of it is
  read. How a try ended is one of a few sentences of Borte's own.
- **Only a mail server on the internet, for now.** One inside would need a hole
  in the fence between `borte-notice` and the organisation's networks.

### The first message proves it

A channel is kept only once its first message was taken: "Notices from this gate
come here." With mail every address has to be taken, or root looks over the
answers: whoever is left out would never learn of it. `sudo borte notices
--test` sends another.

## Consequences

- With notices on, the gate speaks to one more place on the internet, and the
  gate's page names it. With them off nothing leaves, as before.
- Root on the server can read both secrets, as root can read the server's key.
- A bot's token that leaks lets a stranger write under the bot's name. That is
  why a real notice never asks for anything but a look at the gate's own pages.
- One more process, user and unit to install, upgrade, remove and test.

## Limits

- **A gate that is down says nothing.** Only a monitor somewhere else can tell
  that.
- A `borted` that was taken over can keep silent. A copy of the audit log on
  another machine, the syslog step of Phase 5, is the answer to that.
- Every admin hears everything, in one chat or at one list of addresses.

## Rejected

- **Settings on a page.** Easier to reach, also for whoever stole a session, and
  the web process would hold the secrets.
- **Letting `borte-certd` send.** It holds the DNS token. One process would then
  hold both secrets and reach both places.
- **Names in a notice.** Handy, and it would tell Telegram and every mail server
  on the way who works there and from where.
- **A choice of what is told.** Every switch is one more way to miss something.
  The list stays short instead.
- **Webhooks, for Slack or Teams.** Each is another service with rules of its
  own. Mail reaches both.

## Steps

1. *Done 28 December 2026.* The messages between `borted` and `borte-notice`,
   the sentences, and the Telegram and mail senders, tried against servers of
   the tests' own.
2. *Done 28 December 2026.* `borte-notice` on a server: its user, sockets, unit
   and firewall rules, for `install`, `upgrade`, `restore` and `remove`, with the
   lab.
3. *Done 28 December 2026.* `sudo borte notices`: Telegram with the QR code,
   mail, the test and off, with the lab.
4. *Done 28 December 2026.* What is told and when: the audit log, the hourly
   look, the limits and the tries, with the lab.
5. *Done 28 December 2026.* The card on the gate's page, the menu's mark, and
   the guide ([INSTALL.md](../INSTALL.md#9-notices)).
