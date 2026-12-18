# 0011 — Passkeys for people and admins

Date: 15 December 2026; amended 16 December 2026 (the pages: two ways in,
side by side, after the owner tried them on a phone; then a passkey set up
from its tile, with the code first), 17 December 2026 (a use may come with
no user handle; the challenge asked for before the tap, after the owner's
iPhone opened the code under the Passkey tile) and 18 December 2026 (a
prompt put away on a device that holds a passkey says so in a line).
Status: proposed for Phase 3, step 8. The owner asked on 14 December 2026
to build passkeys next, and asked on 7 December for the safest choice in
each case. The choices below follow that rule.

## Context

[ADR 0004](0004-lock-and-unlock.md) decided that a device unlocks with a TOTP
code or a passkey. [ADR 0007](0007-admin-pages-and-sign-in.md) left passkeys
for Phase 3, once the certificate is real. [ADR 0010](0010-unlocking.md)
built the code: each person has a code key, the unlock page takes the code,
and step 8 adds passkeys "with the same window".

A passkey belongs to a name, never to an address. Every Borte has one: the
gate's name, with its certificate from `borte-certd` or root's own
([ADR 0005](0005-certificates.md), [ADR 0009](0009-borte-certd.md)). The
unlock page and the admin pages answer at that name, at two addresses inside
the tunnel.

What a passkey adds here is not what it adds elsewhere. Borte already binds
every code to the device that types it: the unlock page unlocks only the
tunnel address it is asked from, after `borte-netd` confirms that address's
key, and an admin signs in only from their own admin device. A code phished
on a fake page therefore opens nothing without that device.

A passkey still adds three things:

- **No app and no digits:** one touch with the phone's or computer's own
  PIN, fingerprint or face.
- **Nothing to read or reuse:** no code can be read over a shoulder or typed
  twice.
- **A second check on a stolen device:** the passkey asks for the device's
  own PIN, fingerprint or face each time. An authenticator app usually opens
  without one.

Keybash built passkeys with the Go standard library alone (its ADR 0022).
Borte follows the same method, adapted to people who have no password and
whose device is their name.

## Decision

### Only under the gate's name

- **The relying party is the gate's name** exactly, the name its certificate
  holds, such as `gate.example.org`. Never a parent domain: a passkey made
  for the gate is useless to any other host under `example.org`.
- **The origin is exact:** `https://` and that name, port 443, not
  cross-origin, with no top origin.
- **One name, two lists:** the unlock page and the admin pages share the
  name. A person's passkeys unlock only that person's devices, and an
  admin's sign in only that admin. Neither list is ever asked for on the
  other's page.
- **A later change of name** makes every passkey useless. Codes still work,
  and people add new passkeys. `INSTALL.md` says so where it gives the name.

### Codes stay

- **A person's code and an admin's code and recovery codes stay.** A
  passkey is one more way in, never the only one.
- **A code comes first:** a passkey is added only by someone whose code is
  set up, so losing every passkey never leaves anyone without a way in.
- **No "passkeys only"** in this step. A phished code is already bound to a
  device here, so the gain is smaller than in Keybash. A later ADR may add
  it.

### What a passkey does

- **Verified every time:** Borte asks the browser to check the device's own
  PIN, fingerprint or face, and refuses a passkey that did not
  (`userVerification` required). The person must also be present.
- **A person:** on the unlock page, a passkey unlocks that device for its
  window, exactly as the right code does, bound to the device's tunnel
  address and key. The code stays beside it.
- **An admin:**
  - On the sign-in page, a passkey gives a session with a fresh factor, as
    the code does, and unlocks the admin's device for its person's window,
    as the code does.
  - Wherever the pages ask for a fresh code, a passkey does the same, and
    counts as a fresh factor from that moment.
  - "Everyone out" takes a passkey used in its own dialog, as it takes a
    code typed there, every time.
  - "Unlock again" at the foot of the menu takes a passkey as it takes a
    code.
  - A recovery code still signs in without renewing anything.
- **Synced or on one device:** both are accepted, and the lists say which.
  - **Synced**, from the passkey's backup flags: kept by a password manager,
    such as iCloud Keychain or Google Password Manager, across the person's
    devices. Its safety also rests on that account.
  - **This device only:** a security key, or a passkey that never leaves its
    device.

### Adding and removing

- **Only the passkey's owner adds it**, on their own device. An admin never
  adds one for anyone.
- **A person adds one on the unlock page**, on the device the passkey will
  live on or one beside it:
  - only while that device was unlocked within the last ten minutes, with
    the code or a passkey, on that device;
  - with a name of 1 to 40 characters that Borte gives it, with nothing to
    type: the device's own name, or the person's name and the device's
    word when that is too long;
  - up to ten per person, and the same authenticator never twice
    (`excludeCredentials`).
- **A person removes their own** on the unlock page, under the same ten
  minutes.
- **An admin adds their own** on the gate page, from their row under Admins,
  behind a fresh factor, with the same name and limit rules. They remove
  their own the same way. Other admins see how many they have, and nothing
  else.
- **An admin removes a person's passkey** from the person's code dialog on
  People: the way to shut out a lost phone's passkey. It asks first in its
  row and needs no fresh factor, since it only narrows, like "Lock now".
- **Removing ends nothing else:** a window already open stays open until it
  ends or an admin locks it. The dialog says so, next to "Lock their
  devices".
- **Resetting a person's code removes their passkeys too,** since a reset is
  for a lost factor. The dialog says so before it happens.
- **Removing a person or an admin** removes their passkeys in the same
  transaction.

### How Borte checks a passkey

- **No new dependency:** SHA-256, P-256 ECDSA (`-7`), Ed25519 (`-8`), and RSA
  of 2048 to 4096 bits (`-257`, which Windows Hello may make), all from the
  Go standard library. Any other algorithm is refused, and so is a larger RSA
  key, which only slows each check.
- **The public key in the standard form:** the page sends the new passkey's
  public key as the browser gives it (SPKI, from `getPublicKey()`), so
  `borted` never reads the authenticator's CBOR. Borte reads only the
  authenticator data's fixed fields: the name's hash, the flags, the counter
  and the credential ID.
- **No attestation:** Borte asks for `none` and trusts no claim about the
  device's maker or model. A new passkey proves only that it was added on
  that device, by its person, within the ten minutes.
- **A handle per owner:** each person and each admin gets 32 random bytes
  the first time they add a passkey. The passkey carries that handle, never
  an ID from the store. Borte asks for a true passkey, one the
  authenticator keeps with that handle (`residentKey` required), so a use
  can name its owner.
- **Adding, checked by `borted`:**
  - the type is `webauthn.create`, and the challenge is Borte's own: 32
    random bytes, given to that device's address (a person) or that session
    (an admin), used once, for five minutes;
  - the origin is exact, the relying party hash matches the name, and the
    person was present and verified;
  - the credential ID inside the authenticator data equals the one sent, is
    at most 1023 bytes, and belongs to nobody else;
  - the key parses, and its algorithm is one of the three.
- **Using one, checked by `borted`:**
  - the type is `webauthn.get`, and the challenge was given to that device's
    address (unlocking) or that admin device (signing in or confirming) less
    than two minutes ago, and is used once;
  - the origin is exact, the relying party hash matches, and the person was
    present and verified;
  - the passkey belongs to the person of the asking device, or to the admin
    of the asking admin device, and nobody else;
  - a user handle, when the browser sends one, is that owner's. A browser
    may send none, because the page lists the passkeys it takes: a passkey
    used from another device, as an iPhone's from a Windows computer, may
    come back without one. The handle is not signed, so it proves nothing
    the passkey's ID and signature do not, and a use without one is checked
    like any other
    (amended 17 December 2026; `TestAUseWithNoUserHandleChecks`,
    `TestAPasskeyWithNoUserHandleUnlocks`,
    `TestAnAdminsPasskeyWithNoUserHandleSignsIn`). An empty handle is read
    as none; a missing one, or one of another size, is malformed;
  - the signature over the authenticator data and the hash of the client
    data verifies with the stored key;
  - a passkey is synced only if it was eligible to be when it was made;
  - **the counter:** when the passkey or the record has a non-zero counter,
    the new one must be larger. Otherwise the use is refused, and the audit
    log records that the counter went back, which suggests a copy. Synced
    passkeys keep 0 and are not judged by it.
- **Challenges** live in `borted`'s memory only: a restart drops them, and
  the page asks again. At most eight wait for one address or session, and
  1024 in all; past either bound the answer is to wait. Eight leave room
  for the challenges a page asks for before the tap and does not use.
- **A refused passkey counts as a wrong code** for its person or admin, under
  ADR 0010's and ADR 0007's rule, and is in the audit log. A prompt the
  person cancels sends nothing and counts nothing. Malformed input is
  refused unread and uncounted.
- **Requests:** each is one JSON object with each key exact and once, taken
  only from the pages' own origin, like the code's. The unlock page's take
  no cookie: the device is its tunnel address, and `borted` checks that
  address's key with `borte-netd` before it unlocks.
- **The headers** allow `publickey-credentials-get` and
  `publickey-credentials-create` for the pages' own origin and nothing else.

### Storage

- **A new store version, 4.** Its conversion only adds two buckets, so it
  cannot cut anyone off, and like every conversion it is one way.
- **`passkeys`,** keyed by its owner and credential ID, holds for each
  passkey:
  - whose it is: a person or an admin, and their ID, in the key, so one
    owner's passkeys are read together and never as another's;
  - its name, its algorithm and its public key;
  - Synced or This device only, and its counter;
  - when it was added and last used.
- **`passkey_handles`,** keyed by owner, holds each owner's handle. The
  handle stays after their passkeys go, so a passkey added again replaces
  the old one in a password manager.
- **Public keys only:** a public key opens nothing by itself, so nothing
  here is sealed. Borte never holds a passkey's private key.
- **Each record is checked** as it is read, like every other: an unknown
  field, a size past its bound, an owner who does not exist, or an algorithm
  that does not match its key is a damaged record.

### The pages

Drawn before any is built, for the owner's approval:

- **Two ways in, side by side,** wherever a code is asked for and the
  person or admin has a passkey: the unlock page, sign-in, the fresh-code
  dialog, "Unlock again" and "Everyone out". A **Passkey** tile waits first;
  an **App code** tile opens the code boxes and their button under the
  tiles. The first drawing put the passkey's button above the code boxes;
  on a phone that was too much at once, and the owner approved the tiles
  on 16 December 2026. An admin with none sees the code boxes alone.
- **Setting one up from its tile, on the unlock page:** the owner's phone
  showed the offer to add a passkey as one more section after the code,
  and the owner approved its place in the tile on 16 December 2026
  (`TestAPersonAddsAPasskeyAndUnlocksWithIt`,
  `TestBrowserAPersonAddsAPasskeyAndUnlocksWithIt`):
  - a person with none sees the tiles too, the passkey's saying "Set up
    with your code". It opens the code boxes under itself, after a line
    that says the fingerprint or face saves a passkey once the code has
    unlocked. **The code still comes first:** a passkey made without it
    would let whoever holds the device skip the code for good;
  - a person with passkeys whose device offers none of them, and one who
    puts the prompt away, get the same answer from the browser, on
    purpose, so that no page learns which passkeys a device holds; the
    page sends Borte nothing either way. At the owner's word on 18
    December 2026 the page tells them apart as far as the browser
    remembers, and under the Passkey tile the code opens only to set one
    up (`TestBrowserAPromptPutAwaySaysWhatThisDeviceHolds`):
    - when the device's own authenticator saved or used one of the
      person's passkeys there, and Borte still lists it, one line under
      the tiles says "Passkey not used. Try it again, or choose App
      code.", in the page's quiet colour, not as an error. The code stays
      shut, so a phone's keyboard stays down; the Passkey tile keeps the
      focus, and App code puts the line away;
    - otherwise the same panel opens under the tile, after "No passkey on
      this phone yet?": a synced passkey this browser has not used yet is
      not known, nor is one used through a security key or another
      phone's QR code, which is not the device's own;
    - the browser keeps those passkeys' IDs alone, in `localStorage` on
      the pages' own origin, at most ten, and drops one Borte no longer
      lists. An ID opens nothing: Borte gives the page the same list with
      each challenge, and the page never sends what it keeps. A memory
      that does not read as a list of IDs counts as none, and the script
      keeps nothing else in the browser's storage
      (`TestThePagesNeedNoInlineStyleOrScriptAndNoHTMLSink`);
  - once the code unlocks the device, one card under the tunnel offers
    **Save a passkey** for the ten minutes, under the name Borte gives it.
    One tap saves it: a phone asks for that tap before its own prompt.
    **Not now** puts the card away until the page is drawn again;
  - the card stays away after a passkey unlocked the device, once one
    was saved there since the unlock, while the browser remembers one of
    the person's passkeys there, and when the person keeps ten, when the
    page says to remove one first
    (`TestAFullPersonIsToldWhyNoPasskeyIsOffered`).
- **The unlock page, open:** the person's passkeys, with **Remove** for
  the ten minutes after the device was last unlocked there, with the code
  or a passkey.
- **People:** the Code column says how many passkeys a person has; the code
  dialog lists them, with **Remove**.
- **The gate page:** the Admins list says how many each admin has; one's own
  row opens one's own passkeys.
- **A browser without passkeys** is offered no button, and a page that
  cannot use them says nothing about them.
- **The challenge is asked for before the tap.** Safari opens a
  passkey's prompt only for a call made while the tap is still being
  handled; a request to Borte in between ends that, so on the owner's
  iPhone the first tap failed and the code opened under the Passkey tile,
  and the next worked. A page that shows a passkey's button therefore asks
  Borte for its challenge first, and the tap goes straight to the prompt.
  Asking only reads, and counts and records nothing:
  - the unlock page and the sign-in page ask when they are drawn, and,
    while in view, again as a challenge nears its end; the unlock page's
    "Save a passkey" card the same way. A dialog asks when it opens and an
    admin's new passkey once its name is being typed, since an admin's
    request counts as their click; any page asks again after a passkey
    that did not lead on;
  - a challenge that ends before the passkey comes back counts as a wrong
    try, so one held longer than its life less 35 seconds is not used,
    and the prompt is given what is left of it, less five seconds;
  - a page drawn before `borted` started again, whose challenges went
    with it, loads anew at its next check, within 15 seconds in view and
    at once on coming back to it: each start draws its own part of every
    page's state (`TestAPagesStateChangesWhenBorteStartsAgain`);
  - a tap that finds none in hand waits for the one on its way, or asks,
    as before. If the browser then will not open its prompt, which it says
    at once, the page says "The passkey prompt did not open. Try again.";
    the next tap has one in hand. A second such answer in a row is taken
    as a prompt put away, as before
    (`TestBrowserAPasskeyIsAskedForInsideTheTap`; the person's and the
    admin's browser tests also run as Safari asks).

### The audit log

- **It records:**
  - a passkey added: whose, its name, Synced or This device only;
  - a passkey removed, and by whom;
  - an unlock, a sign-in or a confirmation with a passkey, and which one;
  - a passkey refused, and why, in words;
  - a counter that went back.
- **It never holds** a credential ID, a public key, a handle, a challenge, a
  signature or the browser's client data.

### Tests

Each part comes with success, refusal, malformed-input and abuse tests, and
deliberate breaks in both directions:

- **The check:** a software authenticator in the tests makes real passkeys
  of all three algorithms, synced and on one device. Each check refuses on
  its own, with everything else right: type, challenge reused, expired or
  given to another address, origin, relying party hash, not present, not
  verified, wrong signature, unknown algorithm, short or long RSA key,
  credential ID taken or too long, counter gone back, a user handle of
  another owner or another size.
- **The store:** ten per owner, the conversion to version 4, and every path
  that removes passkeys.
- **The requests:**
  - a person's passkey unlocks only their own device, and only from its
    address;
  - a person's passkey never signs an admin in, and an admin's never unlocks
    a person;
  - adding needs the ten minutes on that device, or a fresh factor;
  - a refused passkey counts as a wrong code, and a closed wait refuses it;
  - a request from a web place's origin is refused.
- **The browser:** Chromium's virtual authenticator, through its DevTools
  protocol, drives the pages: add, unlock, sign in, confirm, remove,
  and again as Safari asks for a passkey, only inside the tap.
- **Over-tightening:** a synced passkey's zero counter accepted, a valid
  Ed25519 passkey accepted.
- **Real devices,** with the owner on the live gate: an iPhone with iCloud
  Keychain, an Android phone with Google Password Manager, and a Windows
  computer with Windows Hello.

## Order of work

Each one pull request or more:

1. This decision.
2. The pages drawn, approved by the owner.
3. The check and the store: Go only.
4. People: the unlock page, People and the audit log.
5. Admins: sign-in, the fresh-code dialog, the gate page.
6. The browser test, and the check on the test VM.
7. Real devices with the owner.

## Consequences

- **Faster unlocking:** one touch and the device's own lock, with no app to
  open.
- **The store gets a new version,** which an earlier `borted` cannot open.
- **Phase 5's restore** must decide what becomes of passkeys. An older
  backup would bring back a passkey removed for a lost phone, so the safe
  default is to restore none.

## Limits

- **A passkey is as safe as its keeper:** the device, or the password
  manager account that syncs it.
- **A phone with the tunnel and a passkey** holds both factors, as with the
  code. The passkey's own PIN, fingerprint or face is what stands between
  a thief and the places, besides the phone's screen lock.
- **No particular authenticators:** with no attestation, Borte cannot
  require a particular make of security key. That would be its own
  decision.
- **Per window, not per connection,** as for the code
  ([ADR 0004](0004-lock-and-unlock.md)).
