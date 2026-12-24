# 0010 — Unlocking: a person's code, the window, and what stays open

Date: 13 December 2026; amended 16 December 2026 (the unlock page keeps up
with the gate). Status: proposed for Phase 3, step 1. The window and
what needs a code are the owner's decisions of 13 December 2026.

## Context

[ADR 0004](0004-lock-and-unlock.md) decided where Borte's MFA lives: inside
the tunnel, with the official WireGuard apps and no client of our own. A
device reaches the places that need a code only after its person unlocks it,
and only for a window.

Phase 1 built the kernel's side. `borte-netd` takes grants that need an
unlock, `Unlock` and `Lock` verbs, and keeps the kernel's `unlocked` and
`grants_locked` sets. A window is never longer than 24 hours or the device's
enrolment (`TestEngineRefusesPastAndOverlongTimes`). It ends by the kernel's
own timeout, with nothing else running
(`TestKernelExpiresGrantsWithoutBorteNetd`). The forward chain checks every
packet a device sends against those sets; it has no shortcut for a
connection already open.

`borted` uses none of it yet. People have no secret: only admins have a code
key. A group names places and nothing more.

On 13 December 2026 the owner decided:

- the admin chooses the window per group, from 1, 4, 10 and 24 hours, with 10
  by default, and the person cannot change it;
- a place needs a code unless the admin keeps it always open for a group,
  and a new place needs one;
- no window never ends: a group whose people should need no code has its
  places always open;
- unlocking again starts a new window;
- when the window ends, the device's connections to those places end too.

This ADR decides the rest: how a person gets a code, which window holds,
what happens when groups disagree, how admins unlock, the limits, the audit
log, and what the unlock page shows.

## Decision

### What needs a code

- **Per group, per place:** "Always open" or "Needs a code". A place added to
  a group needs a code.
- **The store's conversion keeps today's grants always open.** Until Phase 3
  every place is always open ([ADR 0007](0007-admin-pages-and-sign-in.md)),
  so upgrading cuts no one off. The admin then chooses what needs a code.
- **Groups add up.** A person reaches a place if one of their groups names
  it. If one of those groups keeps it always open, it is always open for that
  person: the admin chose to let that group reach it without a code.
- **Open and locked ports on one network stay apart.** `borte-netd` keeps one
  grant per device, protocol and network today, so it cannot hold
  always-open ports and ports that need a code on the same network. Its key
  gains whether the grant needs an unlock, with the same refusal,
  malformed-input and fuzz tests as every verb. A port that is both open and
  locked for one person is open.

### The window

- **One window per device.** The kernel's `unlocked` set holds a device's
  address with one timeout. A person's window is the shortest among the
  groups that give them a place needing a code. It is never longer than the
  device's or the person's end; `borte-netd` holds that already.
- **Unlocking again** replaces the window with a new one from that moment.
- **A changed window** applies from the next unlock. "Lock now" ends one at
  once.
- **The end is the kernel's.** At the timeout the device's address leaves
  the `unlocked` set, and its next packet to a place that needs a code is
  dropped, connection or not. Nothing in `borted` or `borte-netd` has to run.
- **It ends in both directions, and each side is told** (24 December 2026).
  A place's packets to a device are held to the same grants as the device's
  own. Until then an open connection's replies still reached a locked device.
  A TCP connection whose access has ended is reset, each side as soon as it
  sends anything, so no page or app takes a dead connection for a live one.
  Keybash asked for this after a day behind Borte. What follows:
  - A device's TCP to anything it may not reach is reset at once instead of
    left to time out. The reset is the same whatever the reason, so it tells
    only that the gate refuses. Everything else a device may not send is
    dropped in silence, and so is what another device or the places' network
    sends to a device unasked. The internet still gets no answer.
  - A lapse is final for a connection that was busy: unlocking again does not
    bring it back. An open connection may also end when an admin changes the
    place it goes to or whether it needs a code, since the old grant is taken
    back before the new one is given.
  - A restart of `borte-netd` ends nothing. Its new table drops in silence
    until the saved grants are back, and starts to reset in that same
    transaction.

### A person's code

- **One code key per person**, shared by their devices. It is RFC 6238's
  TOTP with the admins' parameters: six digits, 30 seconds, HMAC-SHA1, a
  20-byte key.
- **Sealed in the store** with its own use, "code key", under the person's
  ID, so an admin's sealed key cannot stand in for it, or one person's for
  another's. The last step taken is kept, so a code works once.
- **Set up in the same room:** the admin's dialog shows the key as a QR code
  once, for two minutes. The person scans it with their authenticator and
  types the code it shows into the same dialog. Nothing is kept until that
  code checks. The dialog is offered as the last step of adding a device in
  person for someone with no code, and from the person's row.
- **Set up from afar:**
  - The admin makes a setup code: ten characters from an alphabet without
    look-alikes, shown once, kept only as a keyed hash, good for one use and
    24 hours, for that person alone.
  - The admin passes it on by a channel they trust, such as a phone call.
  - The person types it on the unlock page from one of their own devices.
    The page then shows the key once: as a QR code for an authenticator on
    another device, as a link that opens the authenticator on the same phone,
    and as text.
  - The person types a code from it to finish. A wrong setup code counts as
    a wrong code.
- **Reset:** the admin removes a person's code key. Their devices lock at
  once, and a setup code still waiting ends.
- **Said plainly in the docs:** a phone that holds both the tunnel and the
  authenticator holds both factors. A stolen phone that is unlocked gives
  both; the phone's own screen lock is what stands between them.

### Wrong codes

- **Counted per person**, across their devices, so more devices do not buy
  more tries.
- **The admins' rule:** the fifth wrong code in a row closes unlocking for
  15 minutes, and each one after doubles the wait, up to 24 hours.
- **The admin can end a wait** from the person's row.
- **Malformed input** is refused unread and uncounted, as at sign-in.

### The unlock page

- **Where:** at the pages' name, for every device outside the admin-device
  set. Today that device sees "This device is inside the tunnel".
- **What it shows:**
  - A device with no person: as today. What it reaches is an admin's to
    decide.
  - A person with no code: the setup code form when one waits; otherwise,
    "Ask your admin to set up your code".
  - Locked: the code boxes, the places that need the code, and those that
    are always open.
  - Unlocked: "You can reach Accounting and Wiki until 19:00", each place
    named, with "Unlock again".
  - Waiting after wrong codes: when the next try may come.
  - Nothing that needs a code: it says so, and asks for nothing.
- **It keeps up with the gate,** as the admin pages do
  ([ADR 0007](0007-admin-pages-and-sign-in.md)): a window an admin ends, or
  a code an admin sets up, shows within 15 seconds without the person
  loading the page. It does not load anew while they type a code or a name
  for a passkey.
- **The request:**
  - One JSON object holding the code, with each key exact and once, taken
    only from the pages' own origin. Web places are same-site, so a
    same-site check would not be enough.
  - No cookie and no session: the device is its tunnel address.
  - Before unlocking, `borted` checks that address's key with `borte-netd`.
    It unlocks that address alone, so a code typed on one device unlocks no
    other.

### Admins

- **An admin device reaches places only through a person,** as today: an
  admin device with no person reaches the admin pages and nothing else.
- **Signing in on an admin device unlocks it** for its person's window:
  - The sign-in proves the admin's code on that device, bound to its
    address and key.
  - A signed-in admin could keep every place always open for every group,
    so a second code would add nothing.
  - A recovery code unlocks too.
- **The admin pages show their own device's window.** "Unlock again" takes
  a code typed then. Signing out ends the session, not the window.

### Locking

- **"Lock now"** ends a window at once, for one device or for every device of
  a person.
- **Resetting a person's code** locks their devices.
- **Revoking a device** ends its window; `borte-netd` does that already
  (`TestEngineEnrolsAndRevokesInFourSteps`).
- **"Everyone out"** ends every window, since it revokes every device
  (`TestRotateServerKeySendsEveryoneOut`).

### The audit log

- **It records:**
  - an unlock: who, which device, until when;
  - each wrong code, and when a wait begins;
  - a setup code made;
  - a code set up, in person or from afar;
  - a code reset;
  - a device locked by an admin;
  - a wait an admin ended.
- **It never holds** a code, a code key or a setup code.

### Passkeys

Step 8 adds passkeys for people and admins, with the same window.
[ADR 0011](0011-passkeys.md) decides them.

### Tests

Each part comes with its success, refusal, malformed-input and abuse tests,
and deliberate breaks:

- **Unlocking:**
  - the right code;
  - a wrong, replayed or malformed code;
  - another person's code;
  - a request from another device's address;
  - a request from a web place's origin.
- **Setup codes:** used twice, expired, or another person's.
- **Waits:** they begin, double and end.
- **The window:**
  - the shortest of a person's groups;
  - "always open" adding up across groups;
  - open and locked ports on one network;
  - a window that ends with `borted` stopped, in the lab.
- **Real phones:** step 7 checks the official iOS and Android apps with the
  owner, with their captive-portal checks. A locked device keeps its DNS,
  and the tunnel carries only the block and the ceiling's networks. So the
  phone's own checks and its internet outside the tunnel should work as
  before.

## Consequences

- **The store gets a new version.** A person gains a sealed code key, its
  last step and wrong codes; a group gains a window and its always-open
  places. The conversion keeps today's grants always open.
- **`borte-netd`'s grant key** gains whether a grant needs an unlock.
- **The unlock page replaces** the page a device outside the admin-device
  set sees today.
- **MFA is per window, not per connection.** The docs say so already
  ([ADR 0004](0004-lock-and-unlock.md)).
- **A person who loses the authenticator** needs their admin: a reset, then
  a new setup.
