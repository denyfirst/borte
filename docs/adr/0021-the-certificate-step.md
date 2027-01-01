# 0021 — The certificate step

Date: 1 January 2027.
Status: accepted. The steps at the end say what is built. It changes root's steps in
[ADR 0009](0009-borte-certd.md). [ADR 0022](0022-the-dns-you-have.md) adds ways for a DNS
kept elsewhere.

## Context

The first person who tried Borte on a server of their own got the tunnel in five
minutes and never got the certificate. They stopped at the token:

- The guide had them make a helper token that may do anything in their deSEC
  account, run two commands with it, read an ID and a secret out of an answer, and
  delete the helper again. They pasted an example's ID, and then the helper.
- Borte kept what was pasted, sealed, before anybody had asked deSEC about it. That
  the token was the helper would have shown only when an order failed.
- A CAA record of an earlier gate let in that gate's account alone. Nothing said so
  before the order, and nothing said what to write in its place.

deSEC's own pages could not narrow a token when ADR 0009 was written. They can since
December 2026: a shield beside each token opens the page of its policies. The helper,
the commands and the question for an ID are needed no more.

## Decision

### Borte looks before it asks

`sudo borte certificate --lets-encrypt` begins with the DNS. It finds the zone the
pages' name lies in, where the challenge record would go at the end of any CNAME, and
the CAA records a CA goes by. Root hears one of three things:

- the zone is at deSEC, and there is nothing to write;
- it is somewhere else: which CNAME to add there, written out;
- a CAA record keeps Let's Encrypt out: which record it is, its value now and its new
  one.

Enter looks again. No agreement is asked for and no token before this is right, and
what root's command changed to ask the CA goes back as it was if root leaves.

- **The zone's own name servers are asked, not the host's resolvers.** Those say only
  who has the domain. A resolver that is asked for `_acme-challenge.…` before root
  added it keeps "no such name" for as long as the zone says, and the order asks that
  same resolver a minute later
  (`TestALookLeavesNoNameUnknownAtTheResolvers`). What root has just changed also
  shows at the zone's own servers first.
- **No answer is never taken for "no record".** The look fails and says so
  (`TestNoAnswerIsNeverTakenForNoRecord`).
- **CAA is read as Let's Encrypt reads it,** from its own source: the closest name
  that has any record counts alone, an unreadable value lets nobody in, and a critical
  property nobody knows stops everyone
  (`TestALetsEncryptOrderIsLetThroughAsTheCAWould`). A record that names an account is
  another's while this gate has none.
- **The new value takes nothing from anybody else.** Records for other CAs and for
  reports stay (`TestMendKeepsWhatIsAboutSomethingElse`).
- Borte can be wrong here where a CA is not, such as with a zone that answers
  differently inside. So from the second look on, root may go on all the same.

### The token is made in the browser, and checked before it is kept

Root makes it on deSEC's page and pastes its secret. Then they give it its two
policies, and paste the address of the page they are on. Borte takes the ID out of
that address, so nobody has to know that a token has one.

- **Every value stands there to be copied:** the name, the address the token may be
  used from, the zone, the name inside it. None is an example.
- **deSEC is asked twice before anything is kept.** First whether it knows the token,
  and whether that could give itself power. Then, with the ID, whether it may write
  the one record and nothing else. `borte-certd` goes on asking the same at every
  order.
- **What is wrong is named:** which policy is missing, or which of its fields says
  what, and what it has to say (`TestAFaultSaysWhichPolicyIsWrong`). Enter asks deSEC
  again. Neither the secret nor the address is typed twice.
- A secret pasted where the address goes, or the reverse, is recognised. Neither
  shows as it is pasted.
- **A token kept before is used again without a question** if deSEC still says that it
  is as narrow as it has to be.
- deSEC gives one answer for a secret it does not know and for one used from an
  address it does not allow. Borte says both, with this server's address.
- **What Borte cannot see:** a token may also be allowed to make or delete domains.
  deSEC shows that only to a token that manages tokens. Both are off unless somebody
  turns them on, and deleting a domain needs the right to write all of it as well.

### The questions are asked without root's power

What DNS and deSEC answer is read in a process of its own: `borte` runs itself again as
the user `borte-certd`, with no capability and no way to gain one.

- That user reads the same answers at every order already, and the token is its own.
  Any other user would be one more that could reach it. As `nobody` it would share its
  user with programs that are not Borte's.
- The token goes to it over a pipe, and only once no other process can look into its
  memory. It is never an argument or in the environment
  (`TestKernelTheTokenGoesOnlyToAReadyChildWithNoPrivilege`).
- It asks the resolvers and the deSEC that `borte-certd`'s unit names, so what it finds
  holds for the order too (`TestRootsCommandAsksWhomBorteCertdAsks`).
- It answers in a fixed form, which root's side reads strictly
  (`TestAnAnswerFromOutsideIsReadStrictly`).
- Asking through `borted` would have shown the token to a process that never sees it
  today.

### One sitting

- Install goes on to the certificate when the first admin's device is connected.
  Enter begins it, Ctrl+C leaves it for later.
- The steps are numbered, and each stage of the order says what it waits for. Seven
  minutes without a word look like a fault.
- It ends with what to open, and on which device.

### What is left at deSEC when a gate is removed

`borte remove` names the token, and says what to do about a CAA record that names this
gate's account, with the value another gate needs there. It does not look whether there
is one (`TestWhatIsLeftAtDeSECIsSaid`): a gate must come off a server that has no way
out.

## Considered and not taken

- **Borte makes the token itself, with the account's password or a token that manages
  tokens.** That secret opens the whole account, and typing it into a server is what
  this step is to do away with.
- **A script for root's own computer.** One more program to trust, for a page that now
  exists.
- **Asking for the ID.** It stands in small letters on a page full of others, and
  people do not know what it is.
- **Another DNS host's API.** Their tokens reach the whole zone, as ADR 0009 says. The
  CNAME stays the way for zones elsewhere.

## Steps

1. Reading CAA records, the look at the DNS, and what is wrong with a token. *Built 1
   January 2027.*
2. The four steps in root's terminal, install's way into them, and what `borte remove`
   says. *Built 1 January 2027.*
