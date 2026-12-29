# 0018 — A copy of the audit log on another machine

Date: 29 December 2026.
Status: accepted. The steps at the end say what is built.

## Context

Each record of the audit log holds the hash of the one before, so a record that
was changed, moved or cut off shows. But whoever takes the server over, or
`borted` alone, can write a new log from the first record on, and its chain is
whole. The [threat model](../THREAT-MODEL.md) says so, and that the answer is a
copy where `borted` cannot reach.

There are two such copies today. The daily backup holds the log, a day late and
closed. "Download" gives it when an admin thinks of it. An organisation with a
log server wants each record there within seconds, beside those of its other
machines.

The log holds names, and when people signed in and unlocked. So the questions are
where it may go, who decides that, who sends it, and how anybody learns that it
does not arrive.

## Decision

### Root says where, in the terminal

- **`sudo borte audit --to HOST[:PORT]`,** port 6514 unless root names another.
  `--off` ends it, and `sudo borte audit` alone says where the copy goes and how
  far it is. The pages show it and change nothing: a stolen admin session would
  end it first.
- It says what the log holds before it asks anything.
- **It holds the log server to its certificate,** as a web place's app is held to
  one ([ADR 0006](0006-web-places.md)): by its name when a public authority made
  it, and by its SHA-256 otherwise. Root sees the certificate and types yes. A
  server that shows another one later gets nothing.
- A name is looked up then, and the address kept, so nobody who answers for names
  later can move the copy. When the server moves, root runs the command again.
- Root's process reads nothing the log server says. A child of it that runs as
  `nobody` looks the name up and sees the certificate.
- It refuses this server and a device: a copy there is none.
- It is on once the whole log arrived there. The audit log says when root turned
  it on, where it goes, and when root turned it off. When something stops that,
  the copy goes where it went before.
- **Off until then.** Borte has no address of its own to send to, and nothing
  reaches denyfirst.

### What is sent

- **Every record, from the first one on,** each within seconds of being written.
  So the copy can be checked by itself.
- Syslog as [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) writes it, over
  TLS as [RFC 5425](https://www.rfc-editor.org/rfc/rfc5425) has it. rsyslog,
  syslog-ng and most log servers take that. The text of each message is the
  record as "Download" writes it, one line of JSON, with its number, its own
  hash and the one before.
- **Once an hour, when nothing else went,** a line that says how far the log is.
  Silence there means that something is wrong, and the log server can say so.
- Borte reads nothing the server says.

### A process of its own sends it

- **`borte-log`** is built as `borte-lookup` is: a user systemd makes for it
  alone, no capability, no file, no secret. systemd lets it reach the log
  server's address and nothing else, and until root names one it has no network
  at all. It starts when `borted` has something to send, so a gate without a copy
  has no such process.
- **`borted` still reaches no network.** It hands over records, not text, and
  `borte-log` takes only what the audit log takes: one printable line with no
  secret in it. Where they go stands in a file of root's that `borted` cannot
  write, so a `borted` that was taken over cannot send the log elsewhere.

### Nothing is lost

- **The log is the queue.** `borted` keeps the number of the last record that
  arrived. While the server is away the others wait where they are, however many.
- **"Arrived" means that the server read it.** Syslog has no answer to a message.
  So `borte-log` sends what there is, ends its side of TLS, and waits until the
  server ends the other, which it has to do once it has read everything
  ([RFC 5425](https://www.rfc-editor.org/rfc/rfc5425#section-4.4), 4.4). Nobody
  on the way can make that end up.
- **rsyslog reads everything too, but closes without ending TLS.** Borte takes
  that for "arrived" only when Linux says that the other side took every byte and
  sent no reset. No record is lost by it. But somebody who holds the network in
  between could keep the records and close in the server's place. So a server that
  ended TLS once has to do it every time, and for one that never did
  `sudo borte audit` says what is not known.
- Measured on 29 December 2026 over TLS, with rsyslog 8.2312 (its GnuTLS module)
  and syslog-ng 4.3.1: 2,000 records arrived in 13 and 30 ms, whole on both.
  Each server was then stopped 25 times while records were on their way, 20 ms
  away. Not once were they said to have arrived when they had not.
- When a try fails, the same records go again after 10 seconds, 1, 5 and 15
  minutes, then every 15 minutes. One may arrive twice; its number says so.
- An upgrade sends nothing until the new release has proved itself, or records
  that are taken back with it would stand in the copy.
- When the record that arrived last is another one in the log now, somebody put
  an older log back or wrote a new one. Then all of it goes again, and the copy
  shows two logs.

### Somebody hears when it stops

- The audit log's page says where the copy goes and when the last record arrived,
  or since when none does and why. The menu marks the page meanwhile.
- The page names the log server and gives nothing more of it, neither its address
  nor its certificate. It says that a server has the records only when that server
  ended TLS. Of one that closes instead it says that they went there.
- After a day the gate tells it as a notice, for those who turned those on
  ([ADR 0016](0016-notices.md)), and every seven days from then on.

### Checking the copy

- **`borte audit --check FILE...`** reads the log server's files, or a downloaded
  copy, on any Linux machine: in any order, among other machines' lines, and
  packed with gzip, as log servers leave them. It says up to where the records
  are there and whole, or which one is missing or was changed. Unless the copy is
  one whole log it ends with 1, for a timer.
- **A log that was written anew shows there:** the next record to arrive does not
  continue the last one, or two different records have one number.
- **A gate brought back from a backup** leaves two logs from there on, and its
  first new record says so. The command says it and ends with 1 all the same:
  whoever took the gate over could write that record too. Root puts the old file
  away and has the log server begin a new one.
- What came before the first record in the files is said to be missing from them
  and no more: log servers throw old files away.
- It ends with the last record's hash. The audit log's page shows the same beside
  that record, or one of the two was changed.

## Consequences

- With it on, the gate speaks to one more machine, which the audit log's page
  names.
- Whoever reads the log server reads who works there and when. Root is told.
- An eighth program, with two units, to install, upgrade, remove and test. It has
  no user or folder of its own to look after, and `borte-netd` and its firewall
  do not change.
- After a restore root turns it on again, as with notices. Borte says where the
  old gate sent it.

## Limits

- A `borted` that was taken over can keep silent, or send records that are not
  true from then on. What had arrived before stays as it was.
- The gate proves itself to the log server with nothing. Let that server take
  this port from the gate's address alone. A line somebody else sends does not
  fit the chain, and `--check` says so.
- With a certificate known by its SHA-256, a new one stops the copy until root
  says yes to it.
- What the log server read it can still lose, as when its disk is full. Then a
  record is missing, and `--check` says which.
- With rsyslog, somebody who holds the network between the two can keep records
  from arriving without the gate's page saying so. `--check` on the log server
  shows it: records are missing, or its last one is older than the page's.

## Rejected

- **Writing the records to the server's own journal,** for the organisation's own
  agent to send. It is the smaller work. But names would stand where other
  accounts of the server can read them, no page could say whether the copy
  arrives, and somebody would have to set up TLS and a queue by hand. It can be
  added when somebody asks for it.
- **Letting `borted` send.** The process that answers web pages would get a way
  into the network.
- **Letting `borte-notice` send.** It holds a bot's token and may reach the
  internet and nothing inside, and a log server stands inside.
- **UDP, or TCP without TLS.** Anybody on the way could read and change it.
- **Having the other machine fetch the log.** It would come minutes late, which
  is when it is needed.
- **A choice of what is sent.** A copy with holes cannot be checked.
- **A certificate of the gate's own, to prove itself.** One more secret to make,
  keep and renew. The chain shows a false line already.
- **Taking only servers that end TLS.** rsyslog is what most Linux machines have,
  and Borte could then not send to it at all.

## Steps

1. *Built 29 December 2026.* The line, the sender and `borte audit --check`,
   tried with rsyslog and syslog-ng.
2. *Built 29 December 2026.* `borte-log` on a server: its units, for `install`,
   `upgrade`, `restore` and `remove`, with the lab.
3. *Built 29 December 2026.* `sudo borte audit --to`, `--off` and how it stands,
   and `borted` sending: when, how far, and the tries, with the lab.
4. *Built 29 December 2026.* The audit log's page, the menu's mark, the notice,
   and the guide with a log server's side of it
   ([INSTALL.md](../INSTALL.md#10-a-copy-of-the-audit-log)).
