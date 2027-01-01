# The admin pages' mockups

Phase 2 drew its pages before building any
([STATUS.md](../docs/STATUS.md), step 1), and the owner approved them on
2 December 2026 in two rounds: first the seven main screens, then the gate's
page and the dialogs that add, assign and confirm. The real pages are built
from the same style sheet
([web/borte.css](../web/borte.css)), icons ([web/icons.svg](../web/icons.svg))
and font.

These files are the record of what was approved. The real pages have moved
on since 10 December 2026: a state is a mark rather than a sentence, and
places and groups are chips with their icons.
[docs/brand.md](../docs/brand.md) says how, and names the tests that hold it.
Since 11 December the menu's foot is one column, the maker's line is at the
foot of each page, and the menu folds to its icons; the mockups keep the old
foot, which the style sheet no longer draws.

## Looking at them

From the repository's root:

```sh
go run design/serve.go
```

Then open <http://localhost:4190/design/reach.html> and follow the menu. The
server listens on this computer only and sends the Content Security Policy
the pages will have ([ADR 0007](../docs/adr/0007-admin-pages-and-sign-in.md)),
so a mockup that needed an inline style or script would break here first.

- `?theme=light` or `?theme=dark` chooses a scheme; without it the page
  follows the system, and the switch at the bottom of the menu changes it.
- `?still` stops the animations, for screenshots.
- `frame.html?p=people&h=2150` shows a page at a phone's 390 pixels, light
  and dark side by side.
- [check.html](check.html) opens every mockup at ten widths from 360 to 1360
  pixels and lists anything cut off or wider than the screen. Text meant to
  end in "…", such as an email under a name, is left out.

## Sizes

- **Wider than 1100 pixels:** the whole menu on the left.
- **961 to 1100:** the whole menu, with tighter lists and a narrower door.
- **761 to 960:** the menu keeps only its icons, each named on hover and to
  screen readers, so the lists keep their room.
- **760 and narrower:** a phone. The menu opens from the top bar, lists
  become cards, and dialogs rise from the bottom with their buttons always
  in reach.

Each page was looked at by eye at 375, 800 and 1360 pixels in light and dark,
and `check.html` passed at every width it tries. Under today's style
sheet the Phase 2 mockups no longer fit in three places: their old menu
between 761 and 960 pixels, the gate's "Everyone out" heading at every
width, and the longest names in `new-group.html`. The Phase 3 mockups,
passkeys included, and the Phase 4 mockups pass at every width.

## The screens

| File | What it shows |
|---|---|
| [sign-in.html](sign-in.html) | An admin signs in from an admin device: the device is named, then six code boxes, with a recovery code as the way round |
| [reach.html](reach.html) | "Who can reach what": people on the left, places on the right, and lines from the chosen person through the door's lock to each place they reach, said again in one sentence |
| [people.html](people.html) | People, their groups, devices and end dates; the groups; a banner for devices root enrolled before the pages existed |
| [add-person.html](add-person.html) | A new person: name, groups as tags, and when access ends, said back in one sentence |
| [new-group.html](new-group.html) | A new group: the places it opens and the people in it, ticked; widening reach asks for a fresh code |
| [assign.html](assign.html) | The devices root enrolled in the terminal, each given a person and a name |
| [devices.html](devices.html) | Each device's state in a sentence; a lost device's four steps ticked off as they happen |
| [add-device.html](add-device.html) | The QR code, shown once, with its two-minute clock; or the device's public key instead |
| [places.html](places.html) | The ceiling root set on the server; each place and how it is reached; an address outside the ceiling refused where it is typed |
| [audit.html](audit.html) | The audit log, with the chain's state on top and a refused request in red |
| [gate.html](gate.html) | The gate itself: what the internet sees, the admins and their admin devices, the certificate, and "Everyone out" |
| [confirm.html](confirm.html) | A fresh code before a change that needs one, here removing an admin device |
| [everyone-out.html](everyone-out.html) | What "Everyone out" does, the admin's own device included, and the way back through root's terminal |
| [add-admin.html](add-admin.html) | A new admin's sign-in code and ten recovery codes, each shown once; the scan is proved before "Done" |

"Borte opens it" on the Places page is a web place, which arrives in
Phase 4 ([ADR 0006](../docs/adr/0006-web-places.md)); until then every place
is reached directly.

## Phase 3: unlocking

Phase 3 draws its pages before building any too
([STATUS.md](../docs/STATUS.md), Phase 3, step 2), from the decisions in
[ADR 0010](../docs/adr/0010-unlocking.md), and the owner approved them
on 13 December 2026. The admin pages here start from
the real pages as they are today, rendered with test data, so they keep the
folding menu and the maker's line; only what Phase 3 adds is new. The
person's pages are drawn for a phone first.

What a person sees at the pages' name, on a device that is no admin's:

| File | What it shows |
|---|---|
| [unlock.html](unlock.html) | Locked: the tunnel runs from the phone to the gate's lock and waits there; the places behind the code, those always open, six code boxes, and "Unlock for 10 hours" |
| [unlocked.html](unlocked.html) | Open: the tunnel runs on through the open lock, the time left as a bar that empties, and "Unlock again"; it locks by itself even with the phone off |
| [unlock-setup.html](unlock-setup.html) | After a setup code from afar: the key, shown once, as a button that opens the authenticator on the same phone, or as text; under "Another device", a QR code instead; then a code from it to finish |
| [unlock-states.html](unlock-states.html) | The page's other states side by side: a setup code waits; no code and no setup code; closed after five wrong codes; nothing needs a code |

A device with no person still sees the page it sees today.

What the admin pages add:

| File | What it shows |
|---|---|
| [people-locks.html](people-locks.html) | People gain a Code column: set, not set, waiting for setup, closed after wrong codes, or not needed; each opens the person's code. Each group says how long an unlock lasts, and an open lock follows a place it keeps always open |
| [person-code.html](person-code.html) | Setting up a code in person: the key's QR code once, for two minutes, and the first code from the person's app typed into the same dialog |
| [setup-code.html](setup-code.html) | Setting up a code from afar: a setup code shown once, good once, for a day, from the person's own devices only |
| [code-set.html](code-set.html) | A person's code: when it was set up and last used, a wait after wrong codes that the admin can end, "Lock both devices", and "Reset code" |
| [group-window.html](group-window.html) | A group's dialog: how long each unlock lasts (1, 4, 10 or 24 hours), and which of its places stay always open, said back in one sentence |
| [devices-locks.html](devices-locks.html) | Each device's lock beside its state: locked, or open until a time; "Lock now" asks first and says which connections end |
| [reach-locks.html](reach-locks.html) | "Who can reach what" marks each place that needs a code with a lock, and the sentence says which places need a code, for how long, and which are always open |

At the foot of the menu, an admin device whose person has places behind a
code shows how long they stay open; a tap unlocks them again with a fresh
code.

## Phase 3: passkeys

Step 8 draws its pages before building any
([STATUS.md](../docs/STATUS.md), Phase 3, step 8), from the decisions in
[ADR 0011](../docs/adr/0011-passkeys.md), and the owner approved them on
15 December 2026. As before, the admin pages start from the real pages
rendered with test data, and the person's pages are drawn for a phone first.
Wherever a passkey is offered, it comes first, and the code stays under it
after "or type your code". A browser that cannot use passkeys is offered
none, and sees the pages as they are today.

| File | What it shows |
|---|---|
| [passkey-unlock.html](passkey-unlock.html) | Locked, for a person with a passkey: "Unlock with a passkey" under the places, and the code boxes under it |
| [passkey-add.html](passkey-add.html) | Open, within ten minutes of unlocking: "Skip the code next time", a name for the new passkey, "Add a passkey", and the person's passkeys with Remove |
| [passkey-states.html](passkey-states.html) | A passkey that is not theirs; open after the ten minutes, when the list has no Remove; removing one's own, asked first; the fresh-code dialog and an admin's "Unlock again", each with "Use a passkey" first |
| [passkey-sign-in.html](passkey-sign-in.html) | An admin signs in with a passkey, the code and a recovery code still under it |
| [passkey-person.html](passkey-person.html) | People: a key and a count of passkeys in the Code column; the person's code dialog lists their passkeys, and removing one asks first in its row |
| [passkey-admins.html](passkey-admins.html) | The gate: each admin's passkeys in their name's line, one's own as a button; one's own passkeys in a dialog, to add and remove behind a fresh code |

The passkey's icon is a person with a key.

### Two ways in, side by side

On a phone the first pages read as too busy: a passkey button, a sentence
on fingerprints, "or type your code" and six boxes, all at once. The owner
asked for a choice instead, with the code opening only once chosen, and
approved these on 16 December 2026. They replace the passkey-first layout
above wherever a code is asked for: the unlock page, an admin's sign-in,
and the fresh check, "Unlock again" and "Send everyone out" dialogs. Two
tiles, "Passkey" (fingerprint or face) and "App code" (from your
authenticator), stand side by side; the passkey waits at the first, and
"App code" opens the six boxes in a panel under the tiles, with the button
that sends them. No sentence explains the tiles. A browser that cannot use
passkeys sees no tiles, only the boxes and their button. After a passkey
unlocks the page, the device already holds one, so the page lists the
person's passkeys, with Remove for the ten minutes, and offers none to add.

| File | What it shows |
|---|---|
| [passkey-choose.html](passkey-choose.html) | Locked, for a person with a passkey: the two tiles, the passkey's first |
| [passkey-choose-code.html](passkey-choose-code.html) | "App code" chosen: the passkey tile steps back, and the six boxes open under the tiles with "Unlock for 10 hours" |
| [passkey-unlocked.html](passkey-unlocked.html) | Open after a passkey unlocked it: the person's passkeys with Remove, until ten minutes after the unlock, and no offer to add one |
| [passkey-sign-in-choose.html](passkey-sign-in-choose.html) | An admin's sign-in with the two tiles, and a recovery code under them |
| [passkey-fresh-choose.html](passkey-fresh-choose.html) | The fresh check as it opens, and with "App code" chosen, its "Confirm" in the panel and only Cancel at the foot |

The code's icon is a card of three dots.

### Setting up a passkey from its tile

On the owner's phone, "Add a passkey" waited in a section of its own under
the open window, after the code, and read as one more thing to do. These
pages fold the setup into the Passkey tile, and the owner approved them
on 16 December 2026.
The code still comes first, once, because a passkey made without it would
let whoever holds the phone skip the code for good. The page cannot know
whether this phone already holds a passkey, so the tile says only what it
knows.
A person with no passkey sees "Set up with your code" under the tile;
choosing it opens the six boxes in a panel under the passkey's own tile,
with a line saying what follows. Once the code opens the page, one card
under the tunnel offers "Save a passkey", named after the device, and
"Not now" puts it away; a phone asks for that tap before it shows its own
prompt. A person whose passkeys are all on other devices, or who cancels the
phone's prompt, sees the same panel with "No passkey on this phone yet?".
The phone answers both alike, so on 18 December 2026 the owner asked for
words that fit a cancel, and then for the code under the Passkey tile only
to set one up: when the phone remembers saving or using one of the
person's passkeys, no panel opens and no keyboard comes up. One quiet line
under the tiles says "Passkey not used. Try it again, or choose App code.",
App code puts it away, and the code then offers no second passkey.
The page asks Borte for the passkey's challenge before the tap, so a phone
that opens its prompt only inside the tap, as an iPhone does, opens it at
once. A tap that comes before the challenge, which the phone turns down,
leaves the panel shut; the page's own line says "The passkey prompt did
not open. Try again.", in the place every other answer takes.

| File | What it shows |
|---|---|
| [passkey-setup-choose.html](passkey-setup-choose.html) | Locked, for a person with no passkey: the Passkey tile says "Set up with your code" |
| [passkey-setup-code.html](passkey-setup-code.html) | That tile chosen: the six boxes open under it, after a line saying the fingerprint or face saves a passkey next |
| [passkey-setup-none.html](passkey-setup-none.html) | A person with a passkey on another device, or who cancelled: the same panel, "No passkey on this phone yet?" |
| [passkey-setup-unused.html](passkey-setup-unused.html) | A person who cancelled the prompt of a passkey this phone saved or used: no panel, one quiet line under the tiles, "Passkey not used" |
| [passkey-setup-save.html](passkey-setup-save.html) | Open after the code: one card under the tunnel, "Save a passkey" under the device's name, and "Not now" |

### The tunnel's light on Devices

"Connected" read as if the device had signed in to Borte; it means only
that WireGuard on the device spoke to the gate within the last three
minutes. The Devices page now says "Tunnel on" there, and lights the
device's tile in green, with a ring going out from it every few seconds,
beside its lock: "Tunnel on · Locked" is a device whose tunnel works but
whose person has not unlocked. A device whose tunnel is off says "Tunnel
off" and when it was last seen. The ring stands still for anyone who asks
their system for less motion. The owner approved it on 16 December
2026. The ring and the dot's beat went the next day; see below.

| File | What it shows |
|---|---|
| [devices-tunnel.html](devices-tunnel.html) | Devices from the real page: three tunnels on, one locked, one open until a time; the rest off with when they were last seen, and the "Tunnel on" filter |

### Devices, still and in two lists

On the owner's phone the ring going out from a lit tile and the beat of
the dot beside it met, and were hard on the eyes; the admins' devices also
sat in one list with everyone else's. On these pages, drawn on 17 December
2026, nothing on the Devices page moves. A device whose tunnel is on keeps
its green tile, now edged in green like its dot, and the dot holds still.
The devices come in two lists, each under its own heading: "Admin
devices", which open these pages, then "People's devices". The Admin tab
goes, because its list is always first. "Tunnel on" and "No person" still
narrow both lists, and a list they leave empty is not shown.

| File | What it shows |
|---|---|
| [devices-split.html](devices-split.html) | Devices in two lists: two admin devices, this one with its tunnel on; nine people's devices, three with their tunnel on |

### The tunnel's dashes, still and even

On the owner's phone the dashes that ran up to the unlock page's lock
came and went at its edge, and the grey ones after it began with a stub,
so the two sides of the lock did not match. These pages, drawn on 17
December 2026, draw the tunnel as two lines of dashes that hold still, one
each side of the lock. Each starts from the lock with a whole dash, after
the same gap as between dashes, so the two sides mirror each other.
Locked, the dashes up to the lock are Borte blue and those after it grey;
open, both are green; while wrong codes wait, the dashes up to the clock
are amber. The colours say what the running dashes said, without the
motion. The mockups that show the tunnel, such as
[unlock-states.html](unlock-states.html) and [unlocked.html](unlocked.html),
draw it from the same style sheet.

## Phase 4: web places

Phase 4 draws its pages before building any too
([STATUS.md](../docs/STATUS.md), Phase 4, step 2), from
[ADR 0006](../docs/adr/0006-web-places.md) and the details added to it on
18 December 2026. The admin pages start from the real pages rendered with
test data; what a person sees is drawn for a phone first. The owner
approved them the same day.

The owner asked whether the admin chooses the icons. Every place now gets
an icon from a row of ten of Borte's own, under its name. Borte's guess is
chosen already, from the port for a place reached directly and the globe
for a web place, and one tap picks another; never the app's own icon or an
uploaded image. The owner then asked for clearer icons than a book, for a
wiki, and a card of three dots, which is the app code's own: a page for
documents and a bar chart for dashboards took their places. The book
leaves Borte's places, so a place over LDAP, the only one Borte marked
with it, will get the plain icon.

A web place is added like any place, and "How people reach it" chooses the
way: "Borte opens it", for a web app at a name with HTTPS, or "Direct", the
way every place is reached today. A web place has the name people see and
its name in the browser, offered from the first, with the gate's name after
it in the same field. Its app's address is an IP address inside the
ceiling. One sentence says what will happen: people open the name, and
Borte reaches the app for them; their devices never do. A web place's card
links its name and shows its app's address under it, more quietly.

An HTTPS app's certificate is looked at before the place is added. One that
a public authority made needs nothing more. Any other is shown with what it
was made for, by whom, until when and its fingerprint, and the admin ticks
"Trust this certificate". If the app shows another one later, Borte stops
opening it: the card says so in red, and "Look at it" opens both
certificates side by side, with "Keep it stopped" and, behind a fresh code,
"Trust the new one".

A person reaches a web place only inside an open unlock window: web places
always need a code. Once unlocked, the unlock page's chips for web places
open them, with an arrow. Instead of a place, `borte-proxy` shows one of
four pages, in the same style as the unlock page. A locked device sees
"Locked" at every name, with the address it asked for and "Unlock"; an
unlocked device sees "No place here" for a name it may not open, whether or
not a place has it. A place whose app did not answer is "not answering",
with "Try again"; one whose certificate changed is "stopped" until an admin
looks.

| File | What it shows |
|---|---|
| [web-places.html](web-places.html) | Places with three web places beside the direct ones, one stopped because its certificate changed; adding a web place with the globe chosen for it, its name in the browser, its app's address, and the sentence that says what happens |
| [web-places-wait.html](web-places-wait.html) | A web place whose certificate is not there yet, side by side: on the Places page and on an unlocked person's page, while it is on its way and when it did not come |
| [web-place-https.html](web-place-https.html) | Adding an HTTPS app with the dashboard picked as its icon, whose certificate no public authority made: what it was made for, by whom, until when, its fingerprint, and "Trust this certificate" |
| [web-place-changed.html](web-place-changed.html) | "Look at it" on a stopped place: the certificate trusted and the one shown now, "Keep it stopped", and "Trust the new one" behind a fresh code. When the app shows the trusted certificate again, the same dialog shows that one alone and offers "Open it again" |
| [web-gate.html](web-gate.html) | The gate's page with two certificates: these pages', and the web places' wildcard, whose key `borte-proxy` made |
| [web-gate-states.html](web-gate-states.html) | The web places' card in its other states: the first certificate on its way; waiting for these pages' certificate, which brings the account; a first try a CAA record refused, with what to remove; `borte-proxy` not answering |
| [web-gate-own.html](web-gate-own.html) | The web places' card with a wildcard of root's own, fine and twenty days before its end, and what root's terminal says when it puts one in place |
| [web-unlocked.html](web-unlocked.html) | The unlock page, open: the chips of web places open them |
| [web-locked.html](web-locked.html) | A web place's address on a locked device: "Locked", the address asked for, and "Unlock" |
| [web-pages.html](web-pages.html) | The proxy's other pages side by side: no place at this name for this device; an app that did not answer; a place stopped because its certificate changed |

## Backups

Drawn before they were built ([ADR 0014](../docs/adr/0014-backup-and-restore.md)).
The card tells and never does: a backup is made, and fetched, by root alone.

| File | What it shows |
|---|---|
| [backup.html](backup.html) | The gate's page with the Backups card: when the last one was made, a mark for each of the last 14 days, where they are kept, and what opens them |
| [backup-states.html](backup-states.html) | The card in its other states: none yet, the last one failed, nothing heard for days, made by hand only; and what root's terminal says as `--setup` offers one every day |

## Notices

Drawn before they were built ([ADR 0016](../docs/adr/0016-notices.md)). This
card tells and never does either: root turns notices on, off and elsewhere.

| File | What it shows |
|---|---|
| [notices.html](notices.html) | The gate's page with the Notices card: the last notice as it was sent, where notices go, what is told, and what one never holds |
| [notices-states.html](notices-states.html) | The card in its other states: off, nothing told yet, one of two channels failing, none arriving; a notice on the phone and by mail; and root's terminal, which connects Telegram with a QR code |

## Why can't it connect?

Drawn before it was built ([ADR 0017](../docs/adr/0017-why-it-does-not-connect.md)).
The page and root's terminal tell, and change nothing.

| File | What it shows |
|---|---|
| [why.html](why.html) | A phone the gate never heard: the five stops, the one it does not reach, what to try, and that the page watches |
| [why-states.html](why-states.html) | "Why?" on the Devices page; the other stops: silent now, answers that get nowhere, names asked elsewhere, a code that is missing, an end that has passed; which place does not open; and root's terminal, `sudo borte check` and what `borte admin add` says while it waits |

## The audit log's copy

Drawn before it was built ([ADR 0018](../docs/adr/0018-a-copy-of-the-audit-log.md)).
The page tells where the copy is and changes nothing: root turns it on and off.

| File | What it shows |
|---|---|
| [audit-copy.html](audit-copy.html) | The audit log's page with the log's two ends on top: this gate, whose chain is whole, and the log server that has every record |
| [audit-copy-states.html](audit-copy-states.html) | The other states: no copy, one that does not arrive, a log server with another certificate, a log changed on the gate; and root's terminal, `sudo borte audit` and `borte audit --check` |

## Updates

Drawn before it was built ([ADR 0019](../docs/adr/0019-a-newer-release.md)). An
admin looks and has the gate look every day; root upgrades. Four states were
added as it was built: a look that goes on, one that had no answer, one that is
long ago, and no release at all.

| File | What it shows |
|---|---|
| [updates.html](updates.html) | The gate's page while a newer release is out: "Runs" at the top, the menu's mark, and the Updates card with "Check now" and the switch for every day |
| [updates-states.html](updates-states.html) | The card in its other states: nobody looked yet, it looks now, there is no release yet, the newest runs here, one look had no answer, the last look is long ago, no answer for days, a list denyfirst did not sign, an older release than before, a Borte built from source; the notice; and root's terminal, `sudo borte updates` |

## Installing

Drawn before it was built ([ADR 0020](../docs/adr/0020-the-first-ten-minutes.md)).
Root's terminal alone: `sudo borte install` asks what its flags said before, looks at
the gate it set up, and goes on to the first admin.

| File | What it shows |
|---|---|
| [install.html](install.html) | The three questions and what follows from them; what the gate says of itself; the first admin and the first phone; a server behind a router, on two networks, with its port taken; answers it does not take; Docker on the server |
| [ceiling.html](ceiling.html) | `sudo borte ceiling`: what it is now; a network added; the line the Places page gives; a network taken out with places in it; what it does not take; and what the pages, the audit log and "Why?" say |
| [certificate.html](certificate.html) | `sudo borte certificate --lets-encrypt` in four steps ([ADR 0021](../docs/adr/0021-the-certificate-step.md)): the DNS, the agreement, the token made in the browser, the certificate; a CAA record of another gate; a domain that is not at deSEC; what was missed at deSEC; and what is left there when a gate is removed |
| [dns-choices.html](dns-choices.html) | A domain whose DNS is somewhere else ([ADR 0022](../docs/adr/0022-the-dns-you-have.md)): the ways Borte offers; the record by hand in the terminal and on the gate's page, due, not there yet and there; the notice; a token from Cloudflare; a DNS server of one's own |

## Rules the mockups keep

- One colour for Borte (blue), and green, amber and red only for how
  something stands; red for an action only where it cannot be taken back
  ([docs/brand.md](../docs/brand.md)).
- Every text colour reads on every surface it stands on, in both schemes
  (`TestEveryTextColourReadsOnEverySurface`), and every colour comes from the
  palette (`TestEveryColourComesFromThePalette`).
- No inline style, inline script or event handler, and nothing from another
  origin (`TestTheMockupsNeedNoInlineStyleOrScript`). The scripts write text
  with `textContent` and styles through the CSSOM, which the policy allows.
- A name is broken only where it can be read whole: a domain at its dots,
  never at a hyphen.
- The words are plain: a person reads what happens, not how.
