# 0022 — The DNS you have

Date: 1 January 2027.
Status: accepted. The steps at the end say what is built. It changes "One provider, and
a CNAME for the rest" in [ADR 0009](0009-borte-certd.md), and the first and third steps
of [ADR 0021](0021-the-certificate-step.md).

## Context

Let's Encrypt gives a certificate for a name whose DNS holds a value it names. Until now
Borte could write that value at deSEC alone. Whoever keeps their DNS anywhere else added
one CNAME record, once, and made an account at deSEC.

The first person who tried it asked whether everybody has to have that account. Somebody
who sets up a gate may have all their domains at Cloudflare, at a registrar such as
Namecheap, or on a DNS server of their own. An account at one more company is a reason to
turn back, and some may not open one.

What the record itself can do is little: it is public, and nobody changes a domain with
it. What counts is the key that writes it, because the gate has to keep that key. Whoever
breaks into the gate then has what the key can do.

## Decision

### Root chooses, and hears what each way costs

When the domain's DNS is not at deSEC, `sudo borte certificate --lets-encrypt` asks how
the record should get there.

| Way | What the gate keeps | Whoever breaks into the gate can change |
|---|---|---|
| Through deSEC, by one CNAME | a token for one record | that one record |
| By hand | nothing | nothing |
| A DNS server of one's own | a key for one record | that one record |
| A token from Cloudflare | a token for the whole domain | all of the domain's DNS |

- **deSEC stays the first answer, and the recommended one.** It is the only way that
  works for every domain, renews by itself and keeps a key for one record alone.
- **By hand is there for every domain.** It needs no account and no key, and costs a few
  minutes about every seven weeks.
- **The last two are offered only to whom they fit.** Cloudflare's stands there when the
  domain's name servers are Cloudflare's. What its token can do is said first, and root
  has to type `yes` to it.
- A domain at deSEC is asked nothing. That way is as narrow as it gets already.
- **Borte keeps no list of DNS hosts.** There are hundreds. It names the servers the
  domain is kept at, and people know their own by that.

### By hand

- **The order is placed first, and waits for a person.** Let's Encrypt names the value
  when the order is placed, and takes it for a week. `borte-certd` keeps the order and
  the value in a file of its own, so a restart loses neither.
- **Borte looks before Let's Encrypt does.** A value that Let's Encrypt looked for and
  did not find is spent, and a new one has to be written. So Borte asks every name server
  of the domain first, and tells Let's Encrypt nothing until each that answers has the
  value. Then it waits the same five minutes as at deSEC, for copies it cannot see.
- **A name server that does not answer is left out,** as long as another one does. A
  domain may name one that is gone, or that this server has no way to, and nobody would
  get a certificate there.
- **The certificate is the CA's longest.** At deSEC Borte asks for the one of 45 days. By
  hand it takes the one the CA gives unasked: 64 days from February 2027, and 45 from
  February 2028.
- **The next record is due two weeks before the end,** or after two thirds of the life
  when that is shorter. Nothing is ordered before somebody asks for the record.
- **The pages and the web places are renewed in one go.** They are two certificates, with
  two keys in two processes, so there are two values under one name. Writing them on the
  same day makes it one errand.
- **No key is left.** When root changes from deSEC to this way, the token that the gate
  kept is taken away, and Borte says to delete it at deSEC too.
- **Once shown, a record is looked for.** Whoever asked for it has the first fifty
  minutes for themselves, at the terminal. After that Borte looks every ten minutes, and
  orders once the record is there. A closed terminal loses nothing.
- **It is asked for in time.** The gate's page asks from that day on, and a notice two
  weeks before the end, one week before, and then every day. When Let's Encrypt asks for
  a renewal long before its time, as it does before it takes certificates back, a notice
  says so that day and every day after.
- **The gate's page shows the record, and orders nothing.** Any signed-in admin may press
  "Show the record" once one is due, for both certificates at once. Borte keeps in the
  audit log who asked for a new one. Its own loop orders when the record is there, so
  nobody has to keep the page open. The button asks for no fresh code: the record is as
  public as the DNS it goes into, and it can only renew what root said yes to.
- **The pages' order goes first.** `borte-certd` stops an order of the web places for one
  of the pages, and a stopped order waits an hour. So the web places' one waits while the
  pages' record is there or being written.
- **A page whose certificate ended cannot help.** Then the command on the server shows
  the record, and the page and the notices say so.
- If nobody writes the record, the certificate ends and browsers refuse the pages. The
  tunnel and every direct place go on. The command on the server gives the next one.

### What does not change

- The internet sees one UDP port. No way here opens another one.
- The keys of the certificates stay where they are: `borted` and `borte-proxy` make them,
  and never send them to anybody.
- `borte-certd` alone talks to Let's Encrypt and to DNS hosts.
- A certificate of root's own needs none of this.

## Considered and not taken

- **An API for every host.** Each is one more that changes, and most keys open the whole
  account. At Namecheap, writing one record replaces the whole list of them: a fault of
  Borte's could take somebody's mail away.
- **Proof over HTTP or TLS, or a DNS server on the gate.** Each needs a port open to the
  internet.
- **Another CA.** Google's takes a record that is written once and holds
  (`dns-persist-01`), but wants an account at Google Cloud and a key from it first.
- **Waiting for that record at Let's Encrypt.** It would be the best way for everybody: a
  record once, no key and no account. Let's Encrypt said in December 2026 that its work
  on it is paused, and named no date. When it comes, it takes the first place.

## Steps

1. By hand: the choice and the record in root's terminal, what the gate's page says, and
   the notices that a record is due. *Done 1 January 2027.*
2. The record on the gate's page, for both certificates in one card. And a notice when
   Let's Encrypt asks for a renewal long before its time, as before it revokes a
   certificate. *Done 1 January 2027.*
3. A token from Cloudflare.
4. A DNS server of one's own.
