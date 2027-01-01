# Where Borte stands

## Phase 6 — begun 30 December 2026

Borte is tried as the people who will use it do: installed in ten minutes, on
every system it says it runs on, and used from real phones. Six parts, one after
the other:

1. **Install asks and looks for itself**
   ([ADR 0020](adr/0020-the-first-ten-minutes.md)). *Step 1 done 30 December
   2026:*
   - `sudo borte install` asks where devices find the server, the pages' name and
     what devices may ever reach, and offers what the server knows. Nothing changes
     before the last yes. With its flags it asks nothing, as before.
   - It then says how the gate stands, and goes on to the first admin and their
     phone. The certificate comes after that, since the tunnel needs none.
   - `borte check` too says now whether the kernel holds Borte's firewall, whether a
     time server sets the clock, what ufw keeps shut, and what else answers on the
     server.
   - The name devices find the gate at is refused when it is the pages' name or one
     under it: with the tunnel on, devices would lose the gate.
   - On the lab's server ufw needed three commands, not one: for the port, for the
     pages, and for what the gate passes on. Borte names each while it is missing.

   *Step 2 done 31 December 2026:*
   - `sudo borte ceiling` shows what devices may ever reach, and changes it on an
     installed gate: the whole change or none of it. Root sees the new ceiling and
     the places it leaves outside before the one yes.
   - The Places page writes out the line for root, for exactly the address and port
     it refused. "Why?" says of a device that it was added before a place's network
     was, so it may not send there.
   - The audit log and a notice say that the ceiling changed.

   *Tried 31 December 2026* by a person with a phone, on a Debian 13 server on the
   internet, with Borte's programs in place: from the command to "is connected"
   took four and a half minutes. What they stumbled over is mended:
   - The code for WireGuard filled the window, and the line that names the app stood
     above it, out of sight. Every code now says under itself which app it is for,
     the codes are smaller, and a window too small for one is said before anything
     is made.
   - What is asked, the line to answer on, and what Enter takes stand out in bold
     and in colour, and the first admin's four steps are numbered.
   - Install offered an address no phone reaches, because that server was itself on
     a network set aside for examples, by which Borte looked for the way out.
   - The pages' certificate came the day after, with step 2's new way to it.
2. **The certificate step anybody gets through**
   ([ADR 0021](adr/0021-the-certificate-step.md)). *Done 1 January 2027.*
   - Install goes on to the certificate once the first admin's device is connected.
     It takes four numbered steps, and every value to copy stands on the screen.
   - Borte looks at the domain's DNS first: whether it is at deSEC, where the record
     would go, and whether a CAA record keeps Let's Encrypt out, with the value it has
     to have.
   - The token is made and narrowed on deSEC's own pages. Borte asks deSEC about it
     before it keeps it, and says what is wrong: which policy is missing, or what one
     lets it write that it should not. A token kept before is used again without a
     question while it is as narrow as it has to be.
   - `borte remove` says what is left at deSEC.
   - Tried in the lab by a program that reads the screen and types as a person
     would, from `borte install` to a page with a certificate. On the way it
     pasted the address for the secret, a wrong secret and another token's page,
     forgot each policy, and began with a CAA record of another account. The
     order took five minutes, and neither secret stood on the screen or in the
     journal. It found one fault: the wait for the admin's device took the next
     Enter for itself (`TestWhatIsTypedAfterAWaitIsForWhoeverAsksNext`).
   - *Tried 1 January 2027* by the same person on the same server, with deSEC's own
     pages and Let's Encrypt itself. They upgraded the gate with `borte upgrade`,
     then got the certificate from the screen alone: seven minutes until the token
     was kept, thirteen and a half in all. The phone opened the pages and signed in.
   - What they asked on the way is on the screen now. Borte says where the domain's
     DNS is kept and names its servers, and that nobody but who sets up the gate needs
     an account at deSEC. At Cloudflare it says which setting would hide the record
     (`TestCloudflaresOwnSettingIsSaid`). Not yet tried: a domain whose DNS is
     somewhere else, with a real CNAME record.
   - Tried on nine names on the internet, two of them at deSEC, two that let in
     other CAs alone, and one that nobody has. A fuzz test found a crash on a CAA
     record whose tag was too long, before it was built into anything.
   **The DNS somebody has** ([ADR 0022](adr/0022-the-dns-you-have.md)). The same person
   asked whether everybody has to have an account at deSEC. *Its first two steps done 1
   January 2027:*
   - When the domain's DNS is not at deSEC, Borte asks how the record should get there.
     deSEC stays the recommended way. The other is by hand, at any DNS host, with no
     account and no key on the gate.
   - The terminal shows the record, looks for it and says how far it has come. Let's
     Encrypt hears nothing before the record is there, so a slow DNS host costs no try.
   - Two weeks before the end, the gate's page and a notice ask for the next record.
   - The gate's page shows that record with a Copy button for each part, for the pages
     and the web places in one card, and says how far it has come. The certificates come
     by themselves once it is there (`TestBrowserTheRecordIsShownCopiedAndLookedFor`).
   - When Let's Encrypt wants a certificate renewed weeks before its time, a notice says
     so at once.
   - Not yet tried: a record written by hand at a real DNS host.
   - Next: a token from Cloudflare; a DNS server of one's own.
3. Ubuntu 26.04, Debian 13 for backups and upgrades, and ARM.
4. Keybash's remote desktops behind the gate.
5. Every page read again: WCAG 2.2 AA, 360 px, and how it looks.
6. What only real phones can show, and the ten minutes by the clock.

Found on the way:

- *Done 30 December 2026.* Whoever clears the server's nftables rules no longer
  opens the tunnel. `nft flush ruleset` takes every table away, and Debian's and
  Ubuntu's `nftables.service` does the same whenever it starts, stops or reloads.
  Borte's table went with them, and nobody put it back before `borte-netd`'s next
  start: until then a device's packets passed unfiltered, locked or not, to the
  office's machines, to other devices and to the server's own programs. Now
  `borte-netd` hears of every change from the kernel, puts a table that opens
  nothing in place, and starts anew, which brings back what devices may reach. On
  the lab's server Borte's rules stood again after 10 to 50 ms, and a phone that
  kept trying meanwhile got to nothing that is open to nobody. With the
  `borte-netd` of before, the same test sees that nobody put them back.

## Phase 5 — begun 27 December 2026

Backup and restore come first, as
[ADR 0014](adr/0014-backup-and-restore.md) decides: root's commands and never
the pages, a backup the server itself cannot open, and a restore that asks which
devices and admins were lost since.

1. *Done 27 December 2026.* The file's form, `internal/backup`: the recovery
   code, what the server keeps of it, the encryption and the mark.
2. *Done 27 December 2026.* Root's commands: `borte backup --setup` makes the
   recovery code and has it typed back, `borte backup FILE` makes a backup while
   the gate runs, and `borte backup --check FILE` opens one with its code on any
   Linux machine and says what it holds. `borted` gives root a copy of its
   records on root's socket, without passkeys and without admins' recovery
   codes, and the audit log says what became of each backup. On the lab's gate,
   157 backups made one after the other held up nothing: a device opened the
   pages through the tunnel 280 times meanwhile, the slowest in 27 ms.
3. *Done 27 December 2026.* `borte restore FILE` brings a gate back on a server
   without Borte, after asking which devices and admins must not come back.
   `borte admin codes NAME` gives an admin new recovery codes, which no backup
   holds. Install and restore now share one setup: when a step fails or root
   stops it, the server is as it was, and what a power cut left is taken away by
   the next run. [INSTALL.md](INSTALL.md#8-backups) says how to make a backup and
   bring a gate back.

   The lab's gate was backed up, taken off its server and restored there. That
   took seven seconds the first time and two to four after that. Two devices
   came back in with the configuration they had, and the gate no longer knew the
   one left out. An admin signed in, and a person opened a web place with their
   own code. It worked with Let's Encrypt's arrangement, with a certificate of
   root's own, and at a new address. Restores that failed, were stopped and were
   killed at different moments left nothing, or left what the next run took away.
   It found two faults, both mended before this was merged: a socket could start
   its service again while Borte was being taken away, and a UDP port in use was
   noticed only when the tunnel started.

   *Not tried:* Debian, and restoring a backup from an earlier release, of which
   there is none. A second server came with step 5.
4. *Done 27 December 2026.* A backup every day, which `borte backup --setup`
   offers and `--daily on` and `--daily off` turn on and off. It runs in a unit
   with no network that may write to `/var/backups/borte` alone, keeps the
   newest 14, and is on only once it made one. The gate's page has a Backups
   card: the last one, a mark for each of the last 14 days, why one failed, and
   that they are to be copied to another machine. It makes none and gives none
   to download.

   On the lab's gate root's command and the timer both made backups, one of them
   was opened with its code, and one brought the gate back, which made its own
   first one before the command ended. With the folder open to others, no
   folder, no recovery code or no `borted`, none was made, no older one was
   taken away, and the page or the journal said why. A key that may only fetch
   the backups, as INSTALL.md sets it up, fetched them and could run nothing
   else.

   *Not tried:* the timer over many nights, and on Debian.
5. *Done 27 December 2026.* The exit: CI brings a gate back on an empty server,
   for every change, on two machines that are both thrown away
   (`TestServerIsBackedUpAndLost`, `TestServerTakesOver`). On the first, Borte is
   installed with a certificate of root's own. An admin adds two places, a person
   and two phones, the person sets up their code and reaches both places, and
   root makes a backup. The second machine is empty and has another address. Root
   types the recovery code there, leaves out the phone that was lost since, and:
   - the other phone, with the configuration it scanned on the first, reaches no
     place until the person types their code, and then both;
   - the lost phone gets no answer to its handshake;
   - the admin signs in, and finds the person and what was done;
   - the gate has made its first own backup, and the same code opens it.

   This is also the first time CI installs Borte: the real programs, under the
   real systemd. On the lab's server, emptied between the two, backup and restore
   were broken on purpose in six ways, and the tests caught each: a new server
   key, no preshared keys, another sealing key, the lost phone let back in,
   windows left open, and no daily backup.

   *Not tried:* a phone in somebody's hand. The phones here are the kernel's
   WireGuard with the configuration read from the QR code.

Then an upgrade in place, and with it a way to take Borte off a server:
[ADR 0015](adr/0015-upgrade-and-remove.md).

1. *Done 27 December 2026.* `borte remove` asks for the gate's name, then takes
   away everything Borte put on the server, its programs too. The backups stay,
   and so do files root put beside Borte's. It is the undo of a failed
   installation with a question in front, so there is one way out and not two.
   [INSTALL.md](INSTALL.md#removing-it) says what is left to do elsewhere.

   CI takes the restored gate off its server at the end of the exit test, with
   Ctrl+C pressed and the terminal gone as soon as it begins. The system's
   users, the units, the firewall's tables, the tunnel, forwarding and every
   file with Borte in its name are then as they were before Borte. The removal
   was stopped at each of its steps and went on from there. It was broken on
   purpose in 22 ways. The tests missed three at first and catch all of them
   now. On the lab's server a removal that was really cut off, by its terminal
   going away in a version without the guard, was finished by the next one.

   *Not tried:* Debian, and a power cut in the middle of one.
2. *Done 27 December 2026.* `borte upgrade`, the new release's own, puts it in
   place of the one that runs: a backup first, the services stopped, a copy of
   all that changes, the new programs and units, and a trial. Whatever fails
   brings the old release back. The audit log says which release runs the gate
   now, and which did before.

   Tried on the lab's gate, an older one with no daily backup and no recovery
   code:

   - It was upgraded in 1.4 s. The pages and web places were silent for 0.9 s
     at most. An open connection to a Direct place answered 1850 messages
     meanwhile, the slowest in 4 ms.
   - An older release, the same one, and the gate's own `borte` changed nothing.
   - A release whose `borted` ends at once was undone in 2.5 s, with every
     program, unit and setting as before.
   - Ctrl+C in the middle put the old release back. A terminal that went away
     did not stop it.
   - The server's power was cut while the new release was tried. After the boot
     no part of Borte ran, there was no tunnel, and forwarding was off. The next
     `borte upgrade` put the old release back, then went on to the new one.

   Of 47 deliberate breaks the tests first missed two, a copy called whole
   before it was, and files put back under services that ran. Each has a test
   now, and all 47 are caught.

   *Not tried:* Debian, a server with an ARM processor, and an upgrade between
   two published releases: there are none yet.
3. *Done 27 December 2026.* CI upgrades a gate for every change
   (`TestServerIsUpgraded`), on a machine that is thrown away. The gate is
   `main`'s, installed and used by `main`'s own test. A release of the change is
   unpacked beside it as [INSTALL.md](INSTALL.md) says, and:
   - a release whose `borted` does not start is undone first: a phone with an
     open connection and an open window notices nothing;
   - the real one takes the gate's place though root's terminal goes away in the
     middle. The same connection and the same window go on, with no new code;
   - the settings, the daily backup, both phones and the admin are as before,
     each try made its own backup first, and the audit log names one upgrade.

   `borte upgrade` was broken in six ways, each on a gate `main` had set up. The
   test first missed one, a daily backup that was not started again: it asked
   systemd for several units at once, and one that runs is enough then. It asks
   for each by itself now, and all six are caught.

   The first server's test failed once in 24 runs, for no fault of the gate's:
   `borted` hands `borte-proxy` its web places at most once a second, and the
   phone opened a new one sooner. The test waits for it now, and asks that the
   page then says "Locked", not only that it is not the wiki.

   INSTALL.md has the lines for a published release. They check it as the ones
   that install do, and `scripts/test-install-lines.sh` runs both against a good
   release and every wrong one: with a wrong one root is asked for nothing.

Then notices by Telegram or mail, as [ADR 0016](adr/0016-notices.md) decides:
off until root turns them on, no name or address in one, and a process of its
own that holds the bot's token and the mail password.

1. *Done 28 December 2026.* The parts:
   `internal/notice` has the fifteen things that are told and every sentence,
   `internal/noticewire` what `borted` and root may ask of `borte-notice`, and
   `internal/noticed` the two senders. The tests run them against a Telegram and
   a mail server of their own. The real Telegram was reached once, with a token
   that is nobody's, and refused it as it should.

   Of 65 deliberate breaks the tests first missed seven. Three have a test now.
   Three were checks that did nothing, and are gone. The last is a second check
   that no password goes out without TLS, and says so.

   Reading the code once more found what no test had: a stranger who wrote the
   bot very long messages could have kept root's chat from being found. Such
   messages fit now, twice over, and a test sends them.

   *Not tried:* a real bot and a real mail server.
2. *Done 28 December 2026.* `borte-notice` on a server, off until root turns it
   on. Nothing does yet: that is step 3. It has a user of its own, no
   capability, no place to write, and two sockets, one for `borted` and one that
   opens for root alone. The firewall lets it reach three ports of the internet
   and the host's resolvers. `borte install`, `upgrade`, `restore` and `remove`
   know it, and a removal says that the bot and the mail account still work.

   It is the first system user a new release brings to a gate that stands. The
   upgrade makes it, and an upgrade that fails or is cut off takes it away
   again.

   Of 55 deliberate breaks every one was noticed. In the lab a gate of the last
   commit was upgraded to this one, then sent notices to a Telegram and a mail
   server of the lab's own, was upgraded again with notices on, and was removed;
   an installation and a restore ran as before. `borted`'s user could not ask
   what is root's, another service could ask nothing, and the journal held no
   secret.

   *Not tried:* a real bot and a real mail server.
3. *Done 28 December 2026.* `sudo borte notices` turns them on, tries them and
   turns them off. Nothing is told yet but the first message and the test: what
   is told, and when, is step 4.
   - `--telegram` asks for the bot's token with no echo and shows a QR code. The
     phone that scans it and presses Start is named in the terminal, and root
     says yes to it. The approved picture has the code and the link for a group;
     the same link as text was added, for Telegram on a computer.
   - `--mail` asks for the mail account and the addresses, and lets root change
     any answer when the mail server does not take the first message.
   - Nothing is kept before the first message was taken. Whatever ends it
     sooner leaves the gate as it was.
   - `borte-notice` answers root which channels are on, so `borte notices` and
     `--test` read no secret.

   CI has a gate send them (`TestServerIsUpgraded`): the phone reads the QR code
   off root's terminal, a Telegram and a mail server of the lab's own take the
   messages, `--test` sends more, `--off` leaves nothing, and the audit log says
   all four. Neither the terminal nor the journal holds a secret.

   Reading and trying it found four things before anybody used it:
   - a yes typed before the chat's name was on the screen would have been one to
     whoever came. It is dropped now;
   - when systemd failed while root turned notices off, the secret went and the
     audit log never said so;
   - systemd leaves a unit off that starts more than five times in ten seconds,
     and quick changes of root's could have silenced notices that way. The
     lab's test failed on it, and `borte-notice`'s unit has no such limit now;
   - CI had never run three older tests of root's command, those of
     `--staging`, because their names did not say that they need root. It runs
     them now, with the new ones, and they pass.

   Of 57 deliberate breaks the tests first missed five, and each has a test now.

   *Not tried:* a real bot, a real phone and a real mail server.
4. *Done 28 December 2026.* The gate tells what happens. `internal/telling`
   reads it off the audit log and looks once an hour at what the log does not
   record; `borted` hands it to `borte-notice`, and the database keeps what has
   not arrived yet.
   - Four records have an action of their own now, so that no notice has to go
     by a sentence with a name in it: a sign-in with a recovery code, a wrong
     try that closed an admin's sign-in, one that closed a person's unlocking,
     and a place outside the ceiling.
   - The approved list says when a certificate is told again. A daily backup had
     no such rule, so one missed message would have been the only one. It is
     told again every seven days.
   - A gate whose `borted` was away when root turned a channel on finds it by
     itself within the hour, by asking `borte-notice`.
   - A restored gate says that its notices are off, and how to turn them on.

   CI has a gate do it (`TestServerIsUpgraded`): an admin gets new recovery
   codes, nobody asks for anything, and a minute later one message arrives by
   Telegram and one by mail, though `borte-notice` was stopped eight times
   meanwhile.

   Reading it found four things before anybody used it: on a full disk one
   notice would have gone out every second; `--off` told `borted` too early, so
   that it could have found the channel still on; a try that ended after root
   turned the channel off and on again counted for the new one; and after the
   clock was put back the whole audit log would have been checked at every
   change.

   Of 83 deliberate breaks the tests first missed eight. Two were lines that did
   nothing, and are gone. The others have a test now.

   *Not tried:* a real bot, a real phone and a real mail server; and a gate that
   ran for weeks. The tests move the clock instead.
5. *Done 28 December 2026.* The Notices card on the gate's page, the menu's mark,
   and the guide ([INSTALL.md](INSTALL.md#9-notices)). The card shows the last
   notice in the words it went out in, where notices go and what is told. While
   one does not arrive it says why, until when Borte tries, and what root can do;
   it changes nothing itself.
   - The pictures had no words for two cases, which the card has: Borte gave a
     notice up after a day, and a mail server refused some of the addresses.
   - The first look at it on a phone's width found that a chat with a long name
     made the page wider than the screen. Such a name takes two lines now.

   CI reads the card on a real gate (`TestServerIsUpgraded`) after a notice
   arrived by Telegram and mail, and again after root turned them off. In a
   browser the tests look at it on a laptop's and a phone's width, and see an open
   page show by itself that a notice arrived.

   Of 29 deliberate breaks the tests first missed five. Two were lines that did
   nothing, and are gone. The others have a test now.

This ends ADR 0016. *Not tried:* the card on a real phone.

Then "Why can't it connect?", as [ADR 0017](adr/0017-why-it-does-not-connect.md)
decides:

1. *Done 28 December 2026.* The answers, which no page shows yet. From what the
   gate knows of a device, `internal/why` says which of five stops it does not
   reach, why, and what to try. `borted` remembers when each device was last
   heard, and when it last asked for one of the gate's own names, in memory
   alone.
   - What the counters show was measured first, in the lab, with a gate and a
     device of the kernel's: the ADR has the table.
   - The tests read every answer whole. A fuzz test gives it any facts, sensible
     or not. It found an end that named nobody: "'s access has ended".
   - The resolver answers UDP and TCP in two places. The first try passed the
     gate's own names on over UDP, which the tests saw. Both ask one place now.

   Of 49 deliberate breaks the tests first missed nine. Three were checks that
   did nothing, and are gone; the resolver no longer runs without the part that
   is told; the other five have a test now.
2. *Done 28 December 2026.* The page. "Why?" beside a device whose tunnel is not
   on leads there, and so does each device's name.
   - It shows the five stops, the one where the way ends, and what to try. It
     looks every five seconds, so an admin on the phone with somebody sees each
     try. While it is open `borted` reads the devices more often, bounded by what
     a read costs.
   - Once nothing stops the device, it says what the gate knows of each place.
     A button has the gate ask a web place's app whether it answers.
   - Added to the approved design: "Ask again" with the time an app was asked,
     one row for all the places no group opens, and a stop of its own words for
     somebody who began to set up their code and did not finish.

   CI reads the page on a real gate (`TestServerIsBackedUpAndLost`), with the
   kernel's WireGuard: before a phone ever called, with another preshared key,
   before its code, and once it is through, when the gate asks a real app. In a
   browser the tests follow a phone from its first packet to its places, on a
   phone's width and a laptop's.

   Looking for faults before the tests found one: an app shows another
   certificate, the admin trusts it, and the page went on saying for ten minutes
   that it is another. Of 42 deliberate breaks the tests first missed two; both
   have a test now.
3. *Done 28 December 2026.* Root's terminal, for the day no page opens.
   - `sudo borte check` says whether every part of Borte runs, whether WireGuard
     listens, where the gate's name leads, until when the pages' certificate is
     good and when a device last came in. Then it says of each device how far it
     gets, and for two minutes what changes.
   - What it says of a device comes from the steps the page asks. The pages'
     certificate was added to the approved design.
   - `borte admin add` and `borte device add` wait for the device once its QR
     code was scanned, and say that it is connected, or where it stopped. An
     admin's recovery codes come before the wait, so a lost terminal cannot
     lose them.

   CI runs it on a real gate (`TestServerIsBackedUpAndLost`): with no certificate
   and no device, watching on a terminal while the first tunnel comes on, and
   with a device added in front of root, whose app scans the code drawn there.
   That found that `borted` knew of a device root had just added only at its next
   read, up to half a minute later. It asks `borte-netd` at once now.

   The same tests found an older fault, once: Ctrl+C at the very moment
   `borte remove` starts a program of the host's ended that program, and the
   removal stopped half way. It could be gone on with, as it said. Measured on
   the lab with Ctrl+C typed in the first 3 milliseconds, 70 of 1,543 tries met
   that moment, and no other way to fail was seen. Borte starts such a program
   again now.

   Of 38 deliberate breaks the tests first missed four. One was a check that did
   nothing, and is gone; the others have a test now.
4. *Large transfers do not stall* — built 28 December 2026.
   - The tunnel's packets are 1,280 bytes instead of 1,420: on the gate, in the
     QR code and in what a remote device's owner types. A gate changes with its
     upgrade.
   - The gate holds TCP to that size on both sides, in the firewall's `forward`
     chain. That was added to the approved design: without it a device added
     before lost what it uploaded to a "Direct" place over a narrow network.

   CI moves megabytes both ways over a network that carries 1,400 bytes and drops
   the rest: in the lab (`TestKernelLabLargeTransfersFitANarrowNetwork`), on a
   whole gate with a device that has the new configuration
   (`TestServerIsBackedUpAndLost`), and after an upgrade with one that still has
   the old one (`TestServerIsUpgraded`).

   The two new rules found an older fault. The kernel answers every part of a
   change to the firewall before Borte reads the first answer, and there was room
   for about 270 answers. **A gate with more than some 250 grants would not have
   started again:** `borte-netd` waited for answers that were lost, and no device
   came in. There is room for every device Borte keeps now
   (`TestKernelTakesEveryGrantAtOnce`, 12,288 changes at once;
   `TestKernelRestoresManyDevicesAfterARestart`). Restarting `borte-netd` with
   4,096 devices and two grants each took 0.4 seconds on the lab's server. Answers that
   were lost can no longer be taken for a later change's either
   (`TestKernelTakesNoOldAnswerForANewOne`).

   Every one of 18 deliberate breaks was caught.
5. *Done 28 December 2026.* The guide
   ([INSTALL.md](INSTALL.md#when-a-device-does-not-connect)): where to look with
   the pages and without them, what `borte check` prints, what helps at each of
   the five stops, how to add a device again, and the tunnel's "MTU" for devices
   added before.

   A test holds the guide's example to what `borte check` prints, and its words
   for each stop to those a device that stops there gets
   (`TestTheGuideSaysWhatCheckSays`). On a whole gate root adds an admin, removes
   them with their device and adds them again under the same name, as the guide
   has it, and the admin signs in from the new device
   (`TestServerIsBackedUpAndLost`).

This ends ADR 0017. *Not tried:* the page on a real phone, `borte check` where a
router stands in front of the server, how long a read takes on a gate with
thousands of devices, and large transfers over a real narrow network.

Then a copy of the audit log on another machine, as
[ADR 0018](adr/0018-a-copy-of-the-audit-log.md) decides:

1. *Done 29 December 2026.* The line, the sender and the check.
   - "Download" and the log server get a record as the same line, which holds the
     hash of the one before. No line is longer than 1,300 bytes, and no message
     longer than the 2,048 every log server has to take.
   - `internal/logserver` sends records over TLS to a server that is held to one
     certificate, and says of eleven ends which it was. Records have arrived when
     the server read them all and ended TLS, or closed as rsyslog does; the two
     are told apart.
   - `borte audit --check FILE...` says whether a copy is whole, on any Linux
     machine and without root. A copy may be shuffled, in several files, among
     other machines' lines, or sent twice.
   - Added to the approved design: files packed with gzip, and lines that say they
     are Borte's and do not fit the log.

   The tests found one fault: Go's TLS takes a connection that just closes for the
   server's own end. Anybody on the way could have had Borte believe that records
   had arrived (`TestNothingIsTakenToHaveArrivedThatMayNotHave`).

   The lab tried it with rsyslog and syslog-ng over TLS. Both wrote every record,
   and `borte audit --check` found their files whole. rsyslog never ends TLS,
   though, so records had not arrived for the first code. It has a result of its
   own now, and Linux is asked whether the server's side took every byte
   (`TestAServerThatClosedFirstHasNotReadTheRecords`). Stopped 50 times while
   records were on their way, neither server was believed to have more than it had.

   CI has a user without root check a real gate's log, whole and with one word
   changed (`TestServerTakesOver`).

   Of 69 deliberate breaks the tests first missed four. One was a check that did
   nothing, and is gone; the others have a test now.
2. *Done 29 December 2026.* `borte-log` on a server, off until root names a log
   server. No command does that yet, and `borted` sends nothing.
   - It runs as `borte-lookup` does, as a user systemd makes for it alone. Its
     unit gives it no network at all. One file beside the unit names the log
     server, with the certificate it is held to, and opens the way to its address.
     Without that file it ends at once, and systemd leaves it at that.
   - `internal/auditsend` is what it and `borted` say to each other. `borted`
     hands over records as the log keeps them, 100 at most, and `borte-log` takes
     each only with the hash that covers it. It answers with how the call ended.
   - `borte install`, `restore`, `upgrade` and `remove` know the eighth program.
     No system user came with it, and `borte-netd`'s firewall is as it was.

   CI has a restored gate send its own audit log to a log server beside it, asked
   by `borted`'s user, and `borte audit --check` finds what arrived whole. With
   another address opened in its place `borte-log` does not get there, and root
   has nothing sent. Taken off while it was on, Borte leaves nothing of it
   (`TestServerTakesOver`). A gate of main's is upgraded to the eight programs, and
   the new one stays off (`TestServerIsUpgraded`).

   That test on a whole server found one fault: `borte install` and `restore` did
   not say where `borte-log` is, so neither set anything up.

   Of 81 deliberate breaks the tests first missed four. One changes nothing, since
   another check refuses the same; the others have a test now.
3. *Done 29 December 2026.* `sudo borte audit --to HOST` turns the copy on,
   `--off` ends it, and `sudo borte audit` alone says how it stands.
   - Root sees the log server's certificate on the terminal and types yes. A
     child that runs as `nobody` looks the name up and at the certificate, so
     root's own process reads nothing from the network. The gate itself and a
     device are refused as log servers.
   - The copy is on once the whole log arrived. Until then, and whatever stops
     that, the copy goes where it went before.
   - `borted` sends each new record within seconds, and once an hour how far the
     log is. `internal/auditcopy` keeps the last record that arrived, with its
     hash. A call that fails is made again after 10 seconds, 1, 5 and 15 minutes,
     then every 15. A log that was written anew goes whole once more.
   - An upgrade shows that `borte-log` starts, then keeps it off until the new
     release holds. A restored gate has no copy on, and the terminal says how to
     turn it on again.

   CI types the command on a restored gate's terminal, says no and then yes, and
   holds the log server's own file to `borte audit --check`. With another address
   opened for `borte-log` the records wait, and go by themselves once it is the
   right one. `--off` leaves nothing of it (`TestServerTakesOver`). An upgrade
   keeps the copy on (`TestServerIsUpgraded`), and sends nothing before the new
   release holds (`TestKernelAnUpgradeSendsNothingBeforeItHolds`).

   Of 131 deliberate breaks the tests first missed 29. Three were checks that
   never mattered, and those are gone; the others have a test now. Closing them
   showed two faults:
   - On a gate without a single record the command waited three minutes for
     nothing. It says now that the log is empty.
   - `borte` holds what its child processes write to a number of bytes, and until
     now that never worked: Go filled the buffer past the check. A child that was
     taken over could have made root's process take up memory until its time was
     over (`TestNothingAChildWritesGoesPastItsCap`).
4. *Done 29 December 2026.* The audit log's page shows both ends of the log: this
   gate with its chain, and the log server with what it has, or that there is no
   copy.
   - While nothing arrives the page says since when, why, what helps and how many
     records wait, and the menu marks it. An open page keeps up with it.
   - When the chain breaks, the page says that the copy shows what stood there,
     but only if that record had arrived.
   - After a day without the copy a notice tells it, and every seven days from
     then on.
   - [INSTALL.md](INSTALL.md#10-a-copy-of-the-audit-log) has the log server's side
     for rsyslog, the daily check of the file, and what to do after a restore.
   - Added to the approved design: of a server that closes without ending TLS the
     page says that the records went there, not that it has them. A notice sends
     the reader to the audit log's page, where the reason is; the one for a broken
     log pointed to the gate's page until now.

   CI holds the page to the log server in the office: without a copy, with it,
   while its address is shut off and once it is open again (`TestServerTakesOver`).

   The guide's lines were walked on the lab's Ubuntu, with its own rsyslog, its
   AppArmor profile and records sent to it as `borte-log` sends them. All arrived,
   and the check found them whole, also once the file was packed and a new one
   begun. The walk showed that rsyslog let every user of that server read the
   file. The guide's settings now let only root and rsyslog.

   Of 42 deliberate breaks the tests first missed one, a copy that was away for
   more than 99 days, and the same for the daily backup. Both have a test now.

This ends ADR 0018. *Not tried:* `borte-log` and `borte audit --to` on Debian and
on ARM, and a log server that is a real one of an organisation.

Then hearing of a newer release, as
[ADR 0019](adr/0019-a-newer-release.md) decides. It is the last of Phase 5's.

1. *Done 29 December 2026.* What is believed of a release's list, and the asking.
   No gate has it yet: nothing runs it.
   - `internal/sshsig` checks what `ssh-keygen` signed, for one key and
     one namespace. Its tests hold it to signatures that OpenSSH made.
   - `internal/updates` has denyfirst's release key and reads a list only once its
     signature holds. It is named after the archives on it, of one release that
     is no candidate, and has to be the one GitHub said it was.
   - `internal/github` asks with three plain requests that hold nothing of the
     gate. It connects to three names of GitHub's alone, follows nothing by
     itself, and says of eight ends which it was.
   - Asked on 29 December, GitHub said that Borte has no release yet. Pointed at
     Porch, the same code found its newest one, and refused it: it is signed for
     Porch.
   - `borte-notice` connects through the same `internal/outside` now.

   80 deliberate breaks. The tests first missed nine: six have a test now, one was
   a check that another made needless and is gone, and two changed nothing, since
   a second check holds the same.

2. *Done 30 December 2026.* `borte-updates`, the ninth program, on a server. Its
   socket is there from the start, and nothing asks on it yet but the lab: root's
   command and the page come with the next two steps.
   - It runs as a user of its own, in `borte-notice`'s sandbox and behind its
     fence, with no capability, file or secret. The firewall lets it out on port
     443 of the internet and to the host's resolvers, and nowhere else.
   - It answers `borted` and root alone, each with places of its own, so a
     `borted` that holds all of its own does not keep root out
     (`TestKernelBortedCannotKeepRootOut`).
   - It asks GitHub once a minute at most and gives its last answer until then. It
     ends when nobody has asked for three minutes, and systemd starts it again
     for the next one.
   - `install`, `upgrade`, `restore` and `remove` know it. An upgrade that is
     undone now takes away the folder of a socket the old release did not have,
     too. Until now such a folder stayed, empty.
   - On the lab a gate of main's was upgraded to the nine programs. There root
     asked, three times within the minute, and the lab's GitHub heard of it once.
     With a release there that a stranger had signed, root heard that denyfirst did
     not sign it (`TestServerIsUpgraded`). What a release signed by denyfirst gives
     is held by the first step's tests: no lab can sign with that key.

   57 deliberate breaks. The tests first missed six. A new gate that fenced one
   user by another's number has a test now, two were checks that others made
   needless and are gone, and one has a comment. The last two changed nothing that
   is promised: a bound's size, and a name that both sides take from one place.

3. *Done 30 December 2026.* `sudo borte updates` looks once, and `borted` can look
   every day. No page turns that on yet, so no gate asks GitHub by itself.
   - Root's command says which release is the newest and which one runs here, and
     prints the lines of [INSTALL.md](INSTALL.md#upgrading) with the release filled
     in. A test holds the two to be the same. It asks `borte-updates` and not
     `borted`, and compares with the `borte` that the gate's units name.
   - It fails, and prints no lines, when denyfirst did not sign what GitHub gave,
     when nobody answers, and when GitHub names an older release than the one that
     runs, or none.
   - `internal/newest` has `borted` look once a day while an admin has it so, and
     once an hour while looks fail. It keeps the newest release the gate ever heard
     of or ran, since when an older one is named, and since when a list was not
     signed. Under another release key all of that is forgotten.
   - On the lab root typed the command on a gate that was upgraded: once with no
     release at GitHub, and once with one that a stranger had signed
     (`TestServerIsUpgraded`). CI has a whole `borted` look by itself, with
     `borte-updates`' own code beside it (`TestBortedLooksForANewerReleaseOnceTurnedOn`).
   - By hand, on that gate and with its own units, root and `borted` looked within
     the same minute, the look turned on in the store. GitHub itself was asked once
     and said that there is no release yet, and `borted` looked no more after a
     restart.

   Of 60 deliberate breaks the tests missed one: the second that the store gets to
   rest between two readings. Nothing is promised of its length.

4. *Done 30 December 2026.* The gate's page has the Updates card. "Check now" looks
   once, and a switch has the gate look every day.
   - The page never waits for GitHub: `borted` keeps that a look is asked for and
     does it, also when it was restarted meanwhile. The page follows it by itself.
   - The switch takes a fresh code or passkey either way and stands in the audit
     log. "Check now" takes none and is no record, since it changes nothing.
   - The card says which release runs, which is the newest and since when that is
     known. It names `sudo borte updates` only when a newer one is out that nothing
     speaks against. It warns of a list denyfirst did not sign, of an older release
     than before, and of three days without an answer, and the menu marks each.
   - "A newer Borte is out" is a notice now, at once and then every seven days
     until the gate runs it. It says that the gate's page tells how.
   - Added to the approved design: a look that goes on, one that had no answer, one
     older than four days, which no longer says what is the newest, and no release
     at all. At the top of the page the day of the installation stands under the
     release that runs.
   - On the lab an admin did both on a gate that was upgraded: "Check now" found the
     list that a stranger had signed, and the switch found no release where one
     runs. The lab's GitHub was asked once for each (`TestServerIsUpgraded`). A
     browser does the same on a laptop's and a phone's screen
     (`TestBrowserTheUpdatesCardLooksAndFollows`).

   The tests noticed all of 57 deliberate breaks. Reading found two things that no
   test held: that what sends the notices knows which release runs, and that the
   card said of a candidate, long after a look, that it was put in place since. Both
   have a test now.

This ends ADR 0019, and with it what Phase 5 set out to build. *Not tried:* a newer
release that denyfirst really signed, since there is none yet, and the notice of it
on a real phone.

## The release path — built 24 December 2026

How a release is built, checked, signed and published, from Rootwell's, which
is the model for every Denyfirst product: [ADR 0013](adr/0013-releases.md),
[RELEASING.md](RELEASING.md) and [VERIFY.md](VERIFY.md). Nothing has been
released. A release holds an archive for each processor with the nine programs
and the licence of everything in them, and each program says which release it
is. CI builds the same bytes twice on Linux and once on Windows, and runs
every script and every line a person pastes against good and wrong releases.

The licence texts came on 25 December 2026. The test that compares them with
what Go compiles in found the [third-party page](third-party/README.md) wrong
twice, and it is corrected: `ti-mo/netfilter` is under the MIT licence, not
Apache-2.0, and `golang.org/x/crypto` was listed with an old version and
without its main use, asking for certificates.

Four gaps in it were closed later the same day:

- `release.ps1` did not see a changed file that git had been told not to look
  at, and ran it. It now asks git with an index of its own.
- The Go settings that switch off the check of what is fetched were left to
  the machine that builds.
- A release's tag could be made while a check on `main` was red. The statement
  that makes it now reads CI, CodeQL and the scan for known vulnerabilities on
  that commit, and that scan ends red when it finds something.
- Nobody was told when CI on `main`, or a check at night, was red. One issue
  now says so while it is ([STAYING-CURRENT.md](STAYING-CURRENT.md)). Each merge
  keeps its own run of CI.

*The first dry run, 27 December 2026,* on the tag `v0.1.0-rc1`, as
[RELEASING.md](RELEASING.md#the-dry-run) has it. GitHub built the candidate, the
maintainer's machine built the same bytes and signed the list, and the draft
was deleted without ever being public. The tag stays.

- The signature is good for Borte and refused under the names of two other
  Denyfirst products, with OpenSSH 9.5, 9.6 and 10.3.
- The lines of [INSTALL.md](INSTALL.md) and [VERIFY.md](VERIFY.md), with the
  signed files in GitHub's place, took the candidate. They stopped at an archive
  with one byte changed, at a list changed to match it, and at a missing
  signature, and unpacked nothing.
- The candidate was installed by INSTALL.md on the lab's server, once the Borte
  there was gone with all it had made. An admin signed in, a phone locked and
  unlocked a web place and a Direct one, `git` cloned by name, and all of it
  held through a restart of the server. Of its 65,535 TCP ports, only its own
  SSH answered from outside, and the UDP port said nothing to a packet without
  a key.
- It found one fault: with a certificate of root's own, `borted` wrote two
  warnings at every start, one telling root to go to Let's Encrypt. Nothing was
  wrong, and it no longer does (`TestRootsOwnCertificateIsNoWarning`).
- Not tried: a newly made server, Debian, and the archive for ARM, which was
  built and compared but never run. The certificates were the lab's own.

Before the first release:

- phases 5 and 6;
- a dry run of that release's own candidate, on newly made servers;
- an independent security review;
- Phase 7, and the owner's word.

The repository settings RELEASING.md names were switched on and read back on
25 December 2026.

## Phase 4 — begun 18 December 2026

Web places ([ADR 0006](adr/0006-web-places.md)): a web app inside the
tunnel at a name with HTTPS, such as `wiki.gate.company.example`, opened by
Borte's own proxy for the devices that may reach it and for no one else.
Nothing is published on the internet. Phase 1 built `borte-netd`'s side:
the web place verbs, the proxy's question `May`, and the proxy's output
rule. Phase 2 built the DNS that answers every name under the pages' name
with the places' address ([ADR 0008](adr/0008-dns-inside-the-tunnel.md)).

The exit, from the [product plan](PRODUCT-PLAN.md): no backend is reached
without a grant, whatever the `Host`, TLS name or address; an unknown place
and one not granted look the same; a desync and fuzz corpus passes;
Keybash, a wiki and Git work behind a name. The steps, in order, each one
pull request or more:

1. **The details the design needs,** added to ADR 0006 on 18 December 2026:
   a web place's name in the browser beside the name people see; an icon
   for every place, from Borte's own; the app's address as an IP address
   and port inside the ceiling; an HTTPS app's certificate checked by name
   when a public authority made it, and otherwise trusted only as the
   exact certificate the admin saw; web places always behind a code; the
   pages the proxy shows instead of a place; the unlock page's links, with
   no address coming back through a parameter; and no path in the log
   until an admin asks for one.
2. **The design, before any page,** for the owner's approval, phone first
   for what a person sees:
   - the Places page: web places beside direct ones, adding one, an HTTPS
     app's own certificate, and one whose certificate changed;
   - the gate's page with the web places' certificate;
   - the unlock page's links, and what the proxy shows instead of a place.
   - *Drawn 18 December 2026,* in
     [design/](../design/README.md#phase-4-web-places): the Places page with
     web places, an icon row for every place, an HTTPS app's own certificate
     and one that changed; the gate's two certificates; the unlock page's
     links and the proxy's four pages. The owner approved it the same day,
     after asking for the icon row and for clearer icons for documents and
     dashboards.
3. **`borte-netd`:** `May`'s refusal says whether the device is locked, the
   same for every name.
   - *Done 18 December 2026.* `May` has a third answer, `Locked`, the
     question's alone and carrying nothing. A device still enrolled whose
     unlock window is closed hears it before its place is looked at, so the
     answer is the same for its own place, another device's and one that
     does not exist; an unlocked device hears yes or the same no as before,
     and an address no device holds, or one whose enrolment ended, is
     refused. `TestMaySaysLockedTheSameForEveryPlace` and
     `FuzzEngineHoldsTheCeiling` hold it; the fuzz found the place looked at
     first within seconds, and that input is kept as a seed.
4. **The store and the admin pages:** a place's icon; web places, their name
   in the browser and their app's address, the certificate step and its
   change, the group dialog, and the unlock page's links.
   In five parts, one pull request each: (a) a place's icon; (b) web places
   in the store and on the Places page; (c) an HTTPS app's certificate; (d)
   the group dialog; (e) the unlock page's links.
   - *4a done 18 December 2026.* The add form offers Borte's ten icons,
     Borte's guess for the ports typed chosen until the admin picks
     another, and every page shows the icon kept. The store is version 5:
     a store of version 4 gives each place the icon Borte showed for it,
     and a place over LDAP, whose book left with the design, the plain one.
   - *4b done 19 December 2026.* The store, now version 6, keeps web places:
     a name in the browser and an app's `http://` address, with no address
     for devices, so no grant can be made from one. The add form asks "How
     people reach it", offers the name in the browser from the first name
     and says in one sentence what will happen; a web place's card links its
     name. `borted` offers them only with `borte-proxy`, which step 6
     brings (`AdminConfig.Look`). An `https://` app waits for
     4c, and a group for 4d, when `borte-netd` learns of web places.
   - *4c, first half, done 19 December 2026.* The add form takes an
     `https://` app. It shows the certificate the app shows: a public one by
     its name, any other with what it was made for, by whom, until when and
     its SHA-256, to be trusted by hand. The place keeps it, still in
     version 6, which no gate runs yet. `appcert.Look` looks; step 6 has
     `borte-proxy` call it.
   - *4c, second half, done 20 December 2026.* A place whose app shows
     another certificate stops: the store keeps the one shown and since
     when, the audit log says so, and so does the place's card. "Look at
     it" shows both certificates and what the app shows now; the admin
     keeps it stopped, or trusts the new one behind a fresh code. The place
     stays stopped even when the app shows the trusted one again, and the
     dialog then offers "Open it again". `pages.StopPlace` keeps a stop;
     step 6 has `borted` call it for `borte-proxy`'s report. The store is
     still version 6, which no gate runs yet.
   - *4d done 20 December 2026.* The group dialog offers web places by
     their name in the browser, always behind a code: "Always open" lists
     only places devices connect to themselves. `borted` now sends
     `borte-netd` which device may open which web place, and tells it of an
     app only while some device may; the store, still version 6, keeps each
     app `borte-netd` may hold, so none is left there by a lost answer.
     `borte-netd` also refuses a change that would make its saved state
     larger than it reads back.
   - *4e done 20 December 2026,* and step 4 with it. Once a code opens a
     device, its page links each web place its person may open, by its name
     in the browser. A locked device's page names the places and says no
     address, and no address comes back through a parameter. A place's long
     name now takes a second line on a phone; it pushed the page sideways.
5. **The wildcard certificate:** `borte-certd` obtains it beside the pages'
   from `borte-proxy`'s request, and the gate's page shows it.
   In four parts, one pull request each: (a) `borte-certd`'s half; (b) the
   renewer in `borted` for both certificates, and `borte-proxy`'s half: its
   key, its request and its files; (c) the gate's page with the two; (d) a
   wildcard of root's own.
   - *5a done 20 December 2026.* `borte-certd` has a second socket, for
     `borte-proxy` alone, and an order there is for `*.<name>` and nothing
     else ([ADR 0009](adr/0009-borte-certd.md#the-web-places-wildcard)).
     The pages' order goes first, the wildcard's begin fifteen minutes
     apart, and the wildcard's makes no ACME account. The lab orders both
     from Pebble through one record
     (`TestLabIssuesTheWebPlacesCertificateThroughTheSameRecord`). Nothing
     asks for the wildcard yet. `INSTALL.md`'s `issuewild ";"` record
     refuses every wildcard, so it goes when step 6 first orders one, and
     the upgrade says so. A gate that has Borte already needs the new
     socket unit and `borte-certd`'s new unit together, with `borte-certd`
     stopped first.
   - *5b done 21 December 2026.* The key, the request, the checks and the
     files of either certificate are one package, `internal/keypair`, which
     `borted` uses for the pages and `borte-proxy` will use for the web
     places, so `borte-proxy` links none of the pages or the store. Each
     certificate has its renewer in `borted`
     ([ADR 0009](adr/0009-borte-certd.md#the-web-places-wildcard)). The web
     places' order gives way, unrecorded, when `borte-certd` begins none,
     and waits for the ACME account the pages' order makes. Every order
     that failed is tried again when its wait ends, and a certificate from
     another CA than root's yes names is due at once. The store notes the
     CA beside each certificate Borte got. Both certificates come through
     `borte-certd`'s two real sockets on Linux
     (`TestBothCertificatesComeThroughBorteCertd`). `borted` runs only the
     pages' renewer until step 6 gives it `borte-proxy` to ask.
   - *5c done 21 December 2026.* The gate's page shows each certificate on
     its own card, the pages' first, each named above its title
     ([ADR 0009](adr/0009-borte-certd.md#certificate-on-the-gates-page)).
     The web places' card says what Borte does while there is none yet,
     waits for the pages' account without calling that a failure, says
     which `CAA` record refuses a wildcard, and names `borte-proxy` when it
     does not answer, with no Renew now then. Each card's Renew now asks
     for its own certificate, and the record names which
     (`TestTheWebPlacesCardFollowsThePagesCard`,
     `TestBrowserEachCertificatesRenewNowAsksForItsOwn`). `borted` gives
     the second card once step 6 gives it the web places' renewer; until
     then the pages' card stands alone, as before.
   - *5d done 21 December 2026; step 5 done.*
     `sudo borte certificate --places --chain FILE --key FILE` gives the
     web places a wildcard of root's own
     ([ADR 0009](adr/0009-borte-certd.md#roots-steps)). `borted` first
     notes it, with its record, once no order for the web places runs.
     From then on Borte orders no wildcard, so none replaces root's, while
     the pages' certificate is renewed as before
     (`TestRootsOwnWildcardStopsOnlyTheWebPlacesOrders`,
     `TestRootsOwnWildcardWaitsUntilNoWebPlacesOrderRuns`). The files go to
     `borte-proxy`'s directory, which is made for it alone when it is not
     there yet, and a running `borte-proxy` is asked to read them. The
     terminal says what was approved in `design/web-gate-own.html`
     (`TestRootsOwnWildcardSaysWhereThingsStand`). Root's next
     `--lets-encrypt` has Borte get both again, and the card's note says
     so. `INSTALL.md` gains the command with the web places in step 6,
     when its `issuewild ";"` record goes too: that record also keeps
     root's own CA from issuing a wildcard.
6. **`borte-proxy`:** the process and its sockets, the question per request,
   the `Host` and the TLS name, the headers Borte removes and sets, the
   limits, WebSocket, connections closed within one second when access ends,
   and the pages it shows instead of a place. How it is built, and how it
   and `borted` work together, is
   [ADR 0012](adr/0012-borte-proxy.md). In seven parts, one pull request
   each: (a) that decision; (b) `borte-netd`'s look; (c) the wire and the
   proxy's control socket; (d) `borte-proxy` serving; (e) the way to the
   app; (f) `borted` and install; (g) the VM, end to end.
   - *6a done 21 December 2026.*
   - *6b done 21 December 2026.* `borte-netd` takes one more verb from
     `borted`, `Look`: it opens an app's address to `borte-proxy` for ten
     seconds, by a kernel timeout in a set of its own, so the proxy can
     read the app's certificate. Only TCP, inside the ceiling and outside
     the tunnel, at most four at once, and nothing is saved
     (`TestALookIsRefusedOutsideTheCeilingAndInsideTheTunnel`,
     `TestNoMoreThanFourLooksAreOpenAtOnce`). The kernel holds the proxy's
     UID to the apps of web places and the looks still open, and never to
     the gateway itself
     (`TestKernelLetsBorteProxyReachItsAppsAndALookForAWhile`). Nothing
     asks for a look yet: `borted` does in part (f).
   - *Part (c) comes in two:* (c1) the protocol, `internal/proxywire`;
     (c2) the proxy's side of the socket and `borted`'s client.
   - *6c1 done 21 December 2026.* `internal/proxywire` is how `borted`
     and `borte-proxy` speak: one request to a connection, in five verbs,
     each field in one form
     (`TestDecodeRefusesMalformedRequests`). The web places' table comes
     in the one set of parts `Split` cuts, and every web place Borte keeps
     is one the proxy takes (`TestATableIsCutIntoItsOneSetOfParts`,
     `TestBorteProxyTakesEveryWebPlaceBorteKeeps`).
   - *6c2 done 21 December 2026.* `internal/proxy` begins `borte-proxy`
     with the socket `borted` asks on and the web places' table: it admits
     `borted`'s UID alone (`TestBorteProxyAnswersBortedAlone`, Linux),
     takes a table only whole and newer
     (`TestATableIsTakenOnlyWholeNewerAndInOrder`), and keeps a stop until
     `borted`'s next table (`TestAStopHoldsUntilBortedsNextTable`).
     `internal/proxyclient` is `borted`'s side: it asks only over a socket
     systemd made (`TestBortedAsksBorteProxyOnlyOverASocketSystemdMade`,
     Linux) and takes only the wildcard's certificate
     (`TestOnlyTheWebPlacesWildcardIsTaken`). Nothing runs either yet:
     part (d) serves the web places, and part (f) wires both.
   - *6d done 21 December 2026.* `cmd/borte-proxy` is the program: it
     takes its three sockets from systemd, serves the wildcard it holds,
     and asks `borte-netd` about every request
     (`TestNothingOpensWithoutBorteNetdsYes`). An unknown place and one
     not granted get the same answer
     (`TestAnUnknownPlaceAndOneNotGrantedAreAnsweredAlike`), and a request
     for another name than its connection's gets `421`, which since 25
     December holds over HTTP/1.1 alone
     (`TestARequestIsOnlyForANameItsConnectionMayCarry`). The four approved pages
     fetch nothing (`TestBorteProxysPageCarriesAllItNeeds`), and port 80
     only leads to HTTPS (`TestPort80OnlyLeadsToHTTPS`). As a process
     beside `borted` and root, it opens only what `borted` sent
     (`TestKernelBorteProxyOpensWhatBortedSends`, CI). No install runs
     `borte-proxy` until part (f).
   - *6e done 21 December 2026.* A place that opens shows its app. The app
     gets what the browser asked for, and `borte-proxy` alone says who asks
     (`TestAnAppAndADeviceGetEachOthersWords`); WebSocket works, and is the
     only other protocol (`TestWebSocketIsTheOnlyUpgrade`). Every
     connection to an HTTPS app checks the certificate its place is held
     to, and another one stops the place for everyone
     (`TestAnotherCertificateStopsThePlace`). Access that ends ends what
     runs within one second, whatever it is and whether or not the device
     reads (`TestAccessThatEndsEndsItsRequestsWithinASecond`), and all of
     it holds for the process itself
     (`TestKernelBorteProxyOpensTheAppItself`, CI).
   - *Part (f) comes in two:* (f1) `borted`'s side of the web places;
     (f2) `borte-proxy`'s units, the installer and `INSTALL.md`.
   - *6f1 done 22 December 2026.* Started with `-proxy`, `borted` keeps
     `borte-proxy`'s table as the store says, and keeps each stop it tells
     (`internal/webplaces`, `TestBortedKeepsBorteProxysTable`, Linux). It
     runs the wildcard's renewer through `borte-proxy`, and only while a
     web place exists
     (`TestTheWildcardIsOrderedOnlyWhileAWebPlaceExists`). The Places page
     then offers web places, and has `borte-proxy` look at an app's
     certificate once `borte-netd` opened its address
     (`TestALookGoesThroughBorteNetdFirst`); the gate's page shows the
     wildcard's card from the first web place on. No unit passes `-proxy`
     until part (f2), so every gate is as before.
   - *6f2 done 22 December 2026, and part (f) with it.* `borte install`
     sets up `borte-proxy` with the rest: its two listeners on the web
     places' address, the socket `borted` asks on, and its service, which
     runs as its own user with no capability and reaches only the
     ceiling's TCP networks, behind `borte-netd`'s rule
     (`TestBorteProxyRunsWithNoCapabilityAndReachesOnlyTheCeiling`,
     `TestBorteProxyListensOnlyOnTheWebPlacesAddress`). `borte-proxy`
     takes the units as the installer writes them
     (`TestTheInstallersUnitsAreOnesBorteProxyTakes`). `INSTALL.md` builds
     six programs, no longer advises `issuewild ";"`, and says what an app
     sees. On the VM, installed from scratch by `borte install`:
     `borte-proxy` is ready after `borte-netd`, at install and after a
     reboot; `borted` sends it the table at once, and again after it is
     killed and after `borte-netd` restarts; a locked device gets the
     Locked page at a web place's name, under a wildcard of root's own; and
     from `borte-proxy`'s own control group nothing outside the ceiling is
     reached. A gate installed before has no web places until it is
     installed anew.
   - *6g done 22 December 2026, and step 6 with it.* On the VM, with every
     process as `borte install` set it up, an admin adds two apps, puts them
     in a group, and a device opens them by name: Git, by `git` itself, and
     a small HTTPS app with a certificate of its own, a form, a cookie and a
     WebSocket, in a real browser too. Seen there:
     - the first web place brings the wildcard with nothing asked of root,
       from a test CA and through the DNS record, in five minutes, nearly all
       of them the wait for the name servers;
     - `git` clones, and pushes 60 MB; 400 MB come down and 60 MB go up
       whole; the app is told the device's address and none it invented;
     - a locked device's requests never reach an app, a device in no group
       gets the same page at every name, and not even an unlocked one
       reaches an app around the gate;
     - a lock, a group that changes and a device revoked end a WebSocket, a
       stream, a download and an upload within one second, and a place
       removed ends the stream it had;
     - another certificate stops the place until the admin trusts it;
     - what was unlocked stays so after `borte-proxy` is killed, after
       `borte-netd` restarts and after the gate reboots.

     It found two faults, both mended. A connection closed at the end of
     access went on sending a slow device what the system still held, half
     a megabyte in that run; it is now reset
     (`TestADeviceGetsNothingMoreOnceItsAccessEnded`). And a device with
     nothing to unlock was shown the Locked page, whose button led to a page
     with nothing to unlock; it now gets "No place here"
     (`TestADeviceWithNothingToUnlockIsNotToldItIsLocked`).
7. **The exit suite:** requests that name every other place, a `Host` unlike
   the TLS name, absolute-form URIs and IP literals; a byte comparison of
   the answers for an unknown place and one not granted, in DNS and HTTP;
   the desync and fuzz corpus; log scans.
   - *Done 22 December 2026.* The tests write HTTP/1.1 and HTTP/2 byte by
     byte, and the app behind them takes a request only in the one form
     every server reads alike.
     - 75 requests, most of which name another place or machine, sent while
       one place is open to the device, while it is locked, while
       `borte-netd` is silent and with nothing granted
       (`TestADeviceReachesOnlyThePlacesItMayOpen`).
     - 86 requests, most of which two servers could read differently, in the
       same four states (`TestARequestsFramingNeverReachesTheApp`), and a
       fuzz target that starts from both lists (`FuzzWhatAnAppReads`).
     - A body longer than its request says, sent before the app has the
       request and after
       (`TestABodyPastItsLengthNeverReachesTheApp`).
     - The answers for no place, one not granted and a stopped one, compared
       byte by byte over both protocols
       (`TestAnUnknownPlaceAndOneNotGrantedAreAnsweredAlike`), and the
       resolver's for 300 types of question
       (`TestAWebPlacesNameIsAnsweredLikeNone`).
   - It found three faults, all mended.
     - HTTP/2 lets a space into a query, and the app's request line then
       held two versions: `GET /a?x HTTP/1.1 HTTP/1.1`. Such a request is
       now refused, as HTTP/1.1 already refuses it.
     - `X.Forwarded.For` reached the app. A server that makes every mark in
       a header's name an underscore, as lighttpd does, could then tell its
       app that the request came from whichever device the sender named.
       lighttpd refuses such a request itself since 1.4.83, of June 2026.
       The header is now removed like the others.
     - Over HTTP/2, a request whose length is no number, as `+5`, could
       reach the app without its body, and nothing said so. It is now
       refused, as over HTTP/1.1.
   - On the VM, with a real device and the real processes:
     - no way of naming Board on a connection for Git reached it, and the
       device found two ports open at the places' address, 80 and 443, and
       none at the apps;
     - both answers were the same, in DNS for 69 types over UDP and TCP and
       in HTTP, and took as long. Over three runs of 40 rounds, a place not
       open and none differed by less than the 7 µs the measure can tell, no
       more than two names with no place did. An answer takes about 440 µs;
     - with `borted` and its sockets stopped, a window that ended took a
       WebSocket, a stream, a download and an upload with it: the gate held
       none of their connections 747 ms later;
     - no path, query, cookie, body or unknown name sent is in a journal of
       Borte's, the audit log or the store;
     - in the browser an admin was signed in with, a page of a web place's
       could not lock a device, add a person, sign the admin out, read or
       frame the admin pages, or replace their cookie.
   - One limit came of it: web places share a parent name, so one place's
     page can set a cookie the others get
     ([ADR 0006](adr/0006-web-places.md#consequences)).
8. **Real apps,** on the VM and then with the owner on real phones:
   Keybash, a wiki and Git behind a name.
   - *The VM's half done 24 December 2026.* Each app ran as its makers ship
     it, unless said otherwise, and was used from a device, in a real browser.
     - *Gitea,* for Git and the wiki, as a web place: signing in, a file
       uploaded from the page, a wiki page written and read, `git` cloning
       and pushing 300 MB, and 200 MB of large files. Its live channel closed
       within a second of a lock.
     - *Keybash, as a web place:* a server added, a terminal, 4 MB of output
       in two seconds, and 24 MB uploaded whole. A terminal left quiet for
       135 seconds still answered. A lock closed the terminal and the Files
       page within about a second, and nothing the person had started was
       left on the server. For this, a lab copy of Keybash was changed: as it
       is, Keybash wants the port in `Host` and `Origin`, which browsers
       leave out on 443, and refuses every request at such a name.
     - *Keybash, as a Direct place,* unchanged and with its own certificate:
       all of the same worked. A lock stopped the person, but told neither
       side. The page still said "Connected" 90 seconds later, and Keybash
       kept the terminal open for more than two minutes, until its own check
       for a lost device ended it.
   - The gate has one address on the apps' network, for web places and Direct
     ones alike, so Keybash's limits for one address are shared by everyone
     behind the gate: after 30 wrong sign-ins from one device within a
     minute, the next from the gate's address was refused, whoever it was
     for.
   - *Keybash again, on 25 December 2026,* with the changes its makers made
     since, built from its main branch and installed by its own installer,
     both unchanged. It behaves as it should in both ways now.
     - *As a web place,* told the port browsers use and that the gate says
       who asks (its `--browser-port` and `--gate`): all of the above worked
       at a name on 443. A lock ended the terminal and the Files page in half
       a second, and left nothing running on the server. After unlocking, the
       person was still signed in to Keybash.
     - Each person behind the gate has limits of their own in it. After 30
       wrong sign-ins within a minute, the next from that device was refused,
       also with somebody else's address written in its headers, while another
       device signed in. Keybash's Activity shows each device's own address.
     - *As a Direct place,* the page now said the connection was lost about
       six seconds after the lock, and by then the server had nothing left of
       it. Before, both waited for more than a minute.
   - *Keybash from a phone, 25 December 2026,* on the public test server, at a
     name of the gate's. The owner made the first account, added a server and
     used its terminal from an Android phone. "Lock now" ended the terminal
     about a second later, and connecting again showed Locked.
     - "Back" then showed Keybash's list of servers. Keybash opens a terminal
       in a tab of its own, so "back" had closed that tab and shown the first
       one as it was left. Tried on the lab's gate, that tab gets nothing more
       from Keybash while the device is locked: every question it asks is
       refused, and what is opened from it or loaded anew shows Locked.
     - No session started there at first, for a reason that was not Borte's.
       That server runs Debian 13, whose newer bubblewrap needs a system call
       (`openat2`) that systemd refuses to a service with
       `RestrictSUIDSGID=yes`, as Keybash's has. With that one setting off on
       the test server, sessions start. Keybash's makers have been told, and
       the trial is to be repeated with their own answer.
   - *An iPhone, 25 December 2026, and a fault of Borte's it found.* In
     Chrome on the owner's iPhone, Keybash's terminal opened, and "Lock now"
     ended it. Gitea, opened after it, showed only "This is not the address
     of this connection."
     - Every web place has one address and one certificate, so a browser may
       send both places' requests over one connection. `borte-proxy` answered
       the second place's with `421`, which other browsers take as a word to
       ask again on a new connection. An iPhone's show it to the person. With
       one web place, as in the trials before, it could not be seen.
     - Now each request is asked about and answered for the place it names,
       on whichever connection it came
       ([ADR 0012](adr/0012-borte-proxy.md#each-request),
       `TestOneConnectionCarriesSeveralPlaces`). Who may open a place is
       decided as before. Fourteen deliberate breaks were each caught.
     - The iPhone is to be tried again with this in place, and "back" after
       a lock with it.
   - Not tried: Keybash's remote desktops.
   - *A fault of Borte's, found and fixed the same day.* Keybash's makers
     asked that a Direct place's connections be cut when access ends, and
     looking for how showed that a lock stopped only what the device sent.
     The firewall let every reply of an open connection through, so what the
     app still sent reached a locked device: over TCP until the app had filled
     the window, over UDP without an end. Now replies are held to the same
     grants, and a refused TCP packet is answered with a reset, so both sides
     know ([ADR 0010](adr/0010-unlocking.md#the-window)).
     - The lab sends real packets through all three ends of access: a lock, a
       grant taken back, and the kernel's own timeout
       (`TestKernelLabEndsADirectPlaceBothWays`). The device was told within
       two milliseconds of sending. With the old rule the same test shows the
       fault at all three.
     - A first version would have ended every open connection at a restart of
       `borte-netd`, in the moment its new table holds no grant yet. The
       table now stays silent until the grants are back
       (`TestKernelLabKeepsSessionsAcrossARestart`).
     - Ten deliberate breaks of the rules were each caught.
     - On the test VM, on one connection with the old rule and the new in
       turns, the new one carried 100.5% of the old one's traffic to the
       place and 98.9% to the device, at about 2 Gbit/s; the runs differed by
       more than that.
   - *Another fault of Borte's, found on 25 December 2026 while Keybash was
     tried again.* A device just added was no one's on the gate's page until
     `borted` next read `borte-netd`'s devices, up to 30 seconds later: its
     person saw no places, and the right code was refused. For as long, a
     device removed could not be added again with the same key. Now the pages
     know both at once
     (`TestANewDeviceIsItsPersonsAtOnce`,
     `TestAnAddedDeviceIsHeldAtOnceAndAnEarlierReadKeepsIt`). On the test VM
     a new device waited about 20 seconds for its places before, four times
     out of five; now they are in the first answer, 0.1 seconds after it was
     added.
   - Limits for one address and what an app is told when access ends are now
     in [INSTALL.md](INSTALL.md#7-web-places).
   - *The phones, begun 24 December 2026.* The owner opened Gitea by its name
     on a public test server, unlocked, made an account and a repository, and
     locked the device. The app's page stayed on the screen after the lock,
     until the browser was started again.
     - In Chrome on the lab's gate, a page left alone did stay, a reload or a
       link showed Locked at once, and "back" from there brought the app's
       last page up from the browser's memory. The Locked page then had the
       browser forget the app. It took Chrome about 20 ms more, with 25,000
       other files in its cache.
     - That was not enough. On an Android phone the owner went back twice,
       and the second time brought Gitea up again. The lab had tried only
       a private window, a reload and one "back". In an ordinary window, a
       browser started again showed the app's pages from its disk without
       asking the gate, and so did "back" before Locked was shown. A link to
       Locked and then "back" brought up the page just left.
     - Now no browser keeps an app's page, and Locked drops the page just
       left too ([ADR 0012](adr/0012-borte-proxy.md#the-pages-it-shows),
       `TestBrowserALockedAppDoesNotComeBack`). Tried again with Gitea on the
       lab's gate, after a reload, a link and a restart: every "back" showed
       Locked. Chrome still brings up a page left less than three minutes
       ago when "back" is pressed before anything else; after three minutes
       it showed Locked.
     - On the owner's Android phone, 25 December 2026, it holds: after "Lock
       now", three times "back" and a browser started again showed Locked or
       the unlock page each time, and never Gitea. The iPhone is still to be
       tried. The phone also showed the device's address broken onto two
       lines: an address now stays on one, on a screen 360px wide too
       (`TestBrowserALongNameKeepsTheTunnelWhole`).
     - The page left alone stays on purpose. What was typed before the lock,
       in Gitea's issue form and in a plain one, was still there to be sent
       after unlocking. A plain form also has it after Locked and "back".
       Gitea's does not once the person leaves it: the browser asks first.
     - The first web place's name showed a browser error for about six
       minutes, until its certificate came, and no page said why. Now, until
       it comes, the Places page and an unlocked person's page say the place
       is not open yet and give no link, and both pages turn to links by
       themselves once it is there
       (`TestBrowserThePagesFollowTheCertificateOnItsWay`). The design is
       `design/web-places-wait.html`.

## Phase 3 — done 18 December 2026

Begun 13 December 2026. Locking and unlocking for everyone. A device reaches
the places it is granted only after its person types a code on the unlock
page, and then only for a window its admin chose. Places a group keeps
always open need no code. The decision to lock inside the tunnel, with the
official apps and no client of our own, is in
[ADR 0004](adr/0004-lock-and-unlock.md).

The owner decided these on 13 December 2026:

- **The window.** The admin chooses it per group: 1, 4, 10 or 24 hours, with
  10 hours by default. The person cannot change it.
- **What needs a code.** A place a group names needs unlocking unless the
  admin marks it "Always open" for that group. A new place needs unlocking.
- **No window that never ends.** A group whose people should need no code
  has its places always open. A window that never ends would ask for a code
  once and protect nothing after it.
- **Unlocking again.** A person may unlock again before the window ends; the
  new window starts then.
- **The end.** When the window ends, the device's connections to the places
  that need a code end with it.

Phase 1 built the kernel's side, which Phase 3 puts to use: `borte-netd`'s
`Unlock` and `Lock` verbs, grants that need an unlock, and the kernel's
`unlocked` and `grants_locked` sets. A window is never longer than 24 hours
or the device's enrolment, and a new window replaces the old one
(`TestEngineRefusesPastAndOverlongTimes`). It ends by the kernel's own
timeout with nothing else running (`TestKernelExpiresGrantsWithoutBorteNetd`).
Since step 4, `borted` marks each grant that needs a code, and an admin's
sign-in unlocks the device they signed in on. Since step 5, a person unlocks
their device with their code on the unlock page, and sets their code up
there with a setup code. Since step 6, the admin pages choose each group's
window and the places it keeps always open, say and end each device's
window, keep each person's code, and set a code up in person or from afar.
Since step 8, a person may unlock with a passkey and an admin may sign in
and confirm with one, on Android, iPhone and Windows alike; the code still
comes first.

The exit, from the [product plan](PRODUCT-PLAN.md), holds: unlocking works with
the official iOS and Android apps, and a window ends with `borted` stopped
(step 7). The steps, in order, each one pull request or more:

1. **The decisions, in [ADR 0010](adr/0010-unlocking.md):**
   - how a person gets the code's key, in the same room and from afar;
   - which window holds for a person in groups with different windows;
   - a place that is always open for one group and needs a code for
     another;
   - whether an admin's own device unlocks with the admin's sign-in;
   - the limits on wrong codes, and what the audit log records;
   - what the unlock page shows a device whose person has no code yet.
   - *Done 13 December 2026.* Beyond the owner's decisions: a person's
     window is the shortest of their groups that give them a place needing
     a code; a place always open for one of their groups is always open for
     them; `borte-netd` keeps open and locked ports on one network apart;
     the code is set up in the admin's dialog in person, or from afar with a
     one-time setup code on the unlock page; signing in on an admin device
     unlocks it; wrong codes follow the admins' rule, per person; and the
     store's conversion keeps today's grants always open.
2. **The design, before any page,** approved by the owner, phone first:
   - the unlock page, locked and unlocked;
   - setting up a person's code;
   - the group dialog's window and "Always open";
   - what People, Devices and "Who can reach what" show of the locks.
   - *Drawn 13 December 2026,* in [design/](../design/README.md#phase-3-unlocking):
     the unlock page's states on a phone, setting up a code in person and
     from afar, a person's code, a group's window and always-open places,
     and the locks on People, Devices and "Who can reach what". The owner
     approved it the same day.
3. **The store:** a person's sealed code key with its last step and wrong
   codes; a group's window and which of its places stay always open. This
   means a new store version, with its conversion.
   - *Groups done 13 December 2026:* store version 2. Each group keeps its
     window, one of 1, 4, 10 or 24 hours, and the places it keeps always
     open, which must be places it opens
     (`TestAGroupKeepsItsWindowAndAlwaysOpenPlaces`,
     `TestAGroupRefusesAWindowOrAlwaysOpenPlaceItCannotHave`). A version 1
     store converts as `borted` opens it, whole or not at all
     (`TestOpenConvertsAVersion1FileWhole`,
     `TestAConversionThatFailsLeavesTheFileAsItWas`). Every group gets the
     default window and keeps every place it opens always open, so no one is
     cut off (`TestConvertingVersion1KeepsEveryPlaceAlwaysOpen`). Until step
     6 gives the group dialog these choices, a group made on the pages gets
     the default window, and a place added to a group needs a code; nothing
     asks for a code before step 4.
   - *Codes done 13 December 2026:* store version 3, with each person's
     code in package `unlock`. The key is sealed for its use and its person
     (`TestASealedKeyOpensForItsPersonAndUseAlone`). A person gets one only
     while they have none: in an admin's dialog, where it waits two minutes
     for its first code, or from afar with a setup code (ten letters, kept
     only as a keyed hash, once, for a day), which shows a key once on the
     device it was typed on (`TestAPersonSetsUpTheirCodeInPerson`,
     `TestAPersonSetsUpTheirCodeFromAfar`,
     `TestASetupCodeWorksOnceForItsPersonAndDay`). A code is taken once, from
     the person's own devices, and wrong codes count across all of them by
     the admins' rule (`TestProveTakesEachCodeOnce`,
     `TestWrongCodesCloseUnlockingAndDouble`,
     `TestMalformedInputIsNeitherReadNorCounted`). A reset keeps the wait,
     and removing a person removes their code
     (`TestResetRemovesTheCodeAndWhatWaits`). Nothing uses a code before
     step 4.
4. **`borted`'s grants:**
   - `borte-netd` keeping open and locked ports on one network apart;
   - the grants that need a code, from each group's choice;
   - the window, from the person's groups;
   - unlocking and locking through `borte-netd`.
   - *Open and locked apart done 14 December 2026:* `borte-netd` keys a
     grant by whether it needs an unlock as well as by device, protocol and
     network, and `RevokeGrant` names which it takes back. One device can
     reach some ports of a network always and others only while unlocked:
     each kind is held, replaced, swept and taken back on its own, in its own
     kernel set (`TestOpenAndLockedGrantsOnOneNetworkStayApart`, and the
     engine's fuzz test, which now models both sets). In the lab an open and
     a locked grant share a network, and a port in both is open
     (`TestKernelLabHoldsTheCeiling`). The state file's format is unchanged;
     an earlier `borte-netd` refuses a file holding both kinds on one
     network as damaged, and lets no one in.
   - *Locked grants and the window done 14 December 2026:* a place needs a
     code unless one of the person's groups keeps it always open, so groups
     add up. `borted` sends each device an open grant and one that needs a
     code per protocol and network, and takes each back by its kind. The
     window is the shortest among the groups that give the person a place
     needing a code; a group whose only such place another group keeps open
     does not shorten it (`TestReachLocksWhatNoGroupKeepsOpen`,
     `TestSyncSendsEachDeviceItsGrantsAndTakesBackTheRest`). A place now
     always open, or a longer window, widens what a device reaches, and asks
     for a fresh code (`TestScopesCountEveryPlaceAndWidenedSaysWhoGains`).
     The record of what `borte-netd` took is read only in the bytes `borted`
     writes (`TestADamagedSentRecordFailsSent`). A group made on the pages
     keeps nothing always open, so its places need a code from now on; the
     pages say which only from step 6.
   - *Unlocking and locking done 14 December 2026:* `borte-netd`'s `Unlock`
     names the device by its key as well as its address, so a window opens
     only for the device that holds both (`TestUnlockNamesTheDeviceByItsKey`,
     and the engine's fuzz test). Package `window` opens a device's window
     for its person's window from now, never past the person's or the
     device's end, and ends one device's or every device of a person's; each
     is asked of `borte-netd` in the same store transaction as its audit
     record, and an unlock the store cannot record is locked again
     (`TestOpenUnlocksForTheShortestWindowAndRecordsIt`,
     `TestAnUnlockTheStoreCannotKeepIsLockedAgain`). An admin's sign-in, by a
     code or a recovery code, unlocks the device they signed in on when it is
     a person's; a wrong code, a device no one holds and a window
     `borte-netd` does not open leave the sign-in as it is
     (`TestSigningInUnlocksTheAdminsOwnDevice`).
   - *Checked on the test VM 14 December 2026,* with the kernel tests: a
     place that needs a code stayed shut to its person's device until an
     admin signed in on it, then opened for the group's window while
     another port on the same network stayed shut; the window outlived
     restarts of `borte-netd` and `borted`, and a recovery code opened it
     too. The journal held neither the code key nor the recovery code.
5. **The unlock page:**
   - what `borted` knows of each device's window;
   - the page and its code, with the limits and the audit records;
   - setting up a code from afar.
   - *Each device's window done 14 December 2026:* `borte-netd`'s `Peers`
     says until when each device's window is open, and a window past its
     end reads as locked before the sweep takes it away
     (`TestPeersSayWhenEachWindowEnds`, and the engine's fuzz test).
     `borted` keeps it with the devices it reads every 30 seconds, and
     hears of each window it opens or ends at once; a read that began
     before keeps it (`TestTakenHearsOfEachWindowBorteNetdTookAndNoOther`,
     `TestAWindowIsSaidAtOnceAndAnEarlierReadKeepsIt`). The unlock page
     shows it.
   - *The page and its code done 14 December 2026:* every device that is
     no admin's sees the unlock page at the pages' name. A person's device
     that reaches a place sees which places need their code and which are
     always open, then until when it is open, with the time left, or until
     when unlocking is closed. A person with no code yet is asked to see
     their admin, one whose places are all open is told nothing needs a
     code, and any other device sees only that it is inside the tunnel
     (`TestTheUnlockPageSaysWhatEachDeviceMayKnow`). The right code opens
     the window of the device it was typed on alone, and the audit log
     records it (`TestAPersonUnlocksTheirDeviceWithTheirCode`,
     `TestACodeUnlocksOnlyTheDeviceItCameFrom`). Wrong codes count for the
     person across their devices and close unlocking by the admins' rule,
     each in the audit log (`TestWrongCodesCountAcrossThePersonsDevicesAndClose`).
     Anything malformed, or from anywhere but these pages, is refused
     unread (`TestUnlockRefusesMalformedRequestsUnreadAndUncounted`,
     `TestEveryDeviceRequestComesOnlyFromThesePages`).
   - *Setting up a code from afar done 14 December 2026:* a person with a
     setup code types it on the unlock page from one of their own devices.
     It is used up and shows the key for their authenticator app once, on
     that device: as a link that opens the app, in fours, and as a QR code.
     The app's first code, typed there within ten minutes, makes the key
     theirs and unlocks the device; a page loaded again meanwhile asks only
     for that code and shows no key
     (`TestAPersonSetsUpTheirCodeFromAfarAndUnlocks`). Wrong setup codes
     and wrong first codes count as wrong codes and close unlocking by the
     admins' rule (`TestWrongSetupCodesAndFirstCodesCountAndClose`); a
     setup code is tried only for the person whose device it is typed on
     (`TestASetupCodeWorksOnlyOnThePersonsOwnDevice`), and anything
     malformed is refused unread
     (`TestSetupRefusesMalformedRequestsUnreadAndUncounted`). An admin makes
     setup codes from step 6.
   - *Checked on the test VM 14 December 2026,* with the kernel tests. A lab
     tool did what step 6's pages will: it locked the device through
     `borte-netd`'s `Lock` and made a setup code in the store. The unlock
     page showed the window `borte-netd` keeps; locked, it asked for the
     admin. Given a setup code, it asked for it, refused malformed input,
     another site and a wrong setup code, and took the right one typed in
     lower case with dashes. The key was shown once, in that answer alone,
     and the page loaded again held none. A wrong first code counted; the
     right one set the code up and opened the group's window to its place
     while another port stayed shut. Locked again, the next code opened it,
     and a code used once was refused. The window outlived restarts of
     `borte-netd` and `borted`, and the journal held neither the key, the
     setup code nor a code.
6. **The admin pages:**
   - *A group's window and its always-open places done 14 December 2026:*
     the group dialog chooses how long each unlock lasts, 1, 4, 10 or 24
     hours with 10 first, and which of the group's places stay open with no
     code; a place newly ticked needs one. What is chosen reaches
     `borte-netd` as open or locked grants. The group's card says the window
     while a place needs a code and marks each place kept always open; the
     audit log says both; "Who can reach what" puts a lock on each place
     behind the chosen person's code and says it in its sentence
     (`TestAGroupChoosesHowLongAnUnlockLastsAndWhatStaysOpen`). Keeping a
     place always open or an unlock longer waits for a fresh code, and
     needing the code again or a shorter window never does
     (`TestKeepingAPlaceOpenOrAnUnlockLongerNeedsAFreshCode`). A window the
     dialog does not offer, none, or an always-open place the group does not
     open is refused unread
     (`TestAGroupsWindowAndOpenPlacesRefuseWhatIsNotOne`).
   - *A device's lock, and locking it now, done 14 December 2026:* each
     device that reaches a place needing its person's code says on the
     Devices page whether it is locked or open until when, as `borte-netd`
     says. "Lock now" on one open asks first, in its row, and says which
     connections end. It needs no fresh code, since it only narrows:
     `borte-netd` locks the device and the audit log records it in one
     transaction (`TestTheDevicesPageSaysEachDevicesLockAndLocksOneNow`).
     Anything but one device ID is refused unread, a device Borte does not
     keep is not found, and `borte-netd` down or refusing locks nothing and
     records nothing (`TestLockingADeviceRefusesWhatCannotBeLocked`).
   - *An admin's own window, and unlocking it again, done 14 December
     2026:* an admin whose device is a person's, and reaches a place
     needing that person's code, sees at the menu's foot until when their
     places are open, or that they are locked. "Unlock again" asks for a
     code typed then: it counts as a fresh code, a wrong one opens nothing,
     and the right one opens that device alone for its person's window from
     now, recorded in the audit log
     (`TestTheMenuSaysTheAdminsOwnWindowAndUnlocksItAgain`). An admin
     whose device has nothing to unlock, or whose address holds a device
     with another key, sees nothing of it and is refused before the code is
     tried. Anything but one code is refused unread, and `borte-netd` down
     or refusing opens nothing (`TestUnlockingAgainRefusesWhatCannotBeUnlocked`).
   - *A person's code on the People page, done 14 December 2026:* a Code
     column says whether each person's code is set, not set, waiting for
     its setup, or closed after wrong codes until when, and "Not needed"
     for someone none of whose groups' places needs one. Each opens a
     dialog that says when the code was set up and how, when it last
     unlocked and on which device, what closed it, and nothing secret
     (`TestThePeoplePageSaysEachPersonsCode`). "Let them try now" ends a
     wait only with a fresh code, and the audit log says so
     (`TestEndingAWaitNeedsAFreshCodeAndRecordsIt`). "Reset code" asks
     first, needs no fresh code, removes the code or the setup code
     waiting, then locks every device the person holds
     (`TestResettingACodeLocksTheirDevicesAndRecordsIt`). "Lock both
     devices" locks each device they hold and no one else's
     (`TestLockingAPersonLocksEachDeviceTheyHold`).
   - *Setting up a person's code, done 14 December 2026:* a person with
     no code, or one waiting, has "Set up their code" in their code
     dialog. In person, the admin's dialog shows a new key as a QR code
     alone, for two minutes, and takes the first code it gives; a wrong
     one changes nothing, another admin's dialog cannot finish it, and a
     key or setup code made after it ends it
     (`TestAnAdminSetsUpACodeInPerson`,
     `TestAKeyShownWaitsTwoMinutesAndOnlyTheLastOne`). From afar, it makes
     a setup code, shown once, good once for a day from the person's own
     devices; a new one ends the one before
     (`TestAnAdminMakesASetupCode`). Showing a key and making a setup code
     each need a fresh code, and the audit log records both and the setup,
     never the key or the setup code (`TestNoAnswerCarriesASecret`).
   - *The font from the first draw, done 14 December 2026:* every page
     preloads Schibsted Grotesk before its style sheet, and links each
     static file by a version of its contents, which the browser keeps a
     year without asking again; a new Borte that changes a file links it
     anew (`TestThePagesLinkEachStaticFileByItsVersion`,
     `TestPagesServeOnlyTheirStaticFiles`). Before, each page asked whether
     the style sheet, and only then the font, had changed, and drew its
     text in the system font until they answered: over a slow tunnel the
     text changed a second later.
   - *The setup offered after adding a device, done 14 December 2026:* a
     device added in person, for someone whose places need a code they have
     not set up, ends with "Set up their code too?", which opens the same
     dialog while they are there. It is not offered for someone whose
     places are all kept open, nor for one with a code, nor for a device
     added by its public key (`TestAddingADeviceInPersonOffersSettingUpTheirCode`).
   - *Checked on the test VM 14 December 2026,* with this tree's five
     programs, as an admin on their own device, which their person holds in
     a group whose place needs a code:
     - **The group's window.** It changed to 4 hours. Kept always open, the
       place moved to `borte-netd`'s open grants and was reached with no
       window. Needing the code again moved it back.
     - **Lock now.** The Devices page said until when the device was open.
       "Lock now" ended its window at once, and the menu's foot then said
       its places were locked.
     - **Unlock again.** It refused a wrong code. The right code opened the
       device for the group's 10 hours.
     - **The person's code.** After wrong codes in a row on the unlock page,
       the People page said the code was closed, and until when. "Let them
       try now" ended the wait, and the right code unlocked. "Lock their
       device" locked it. "Reset code" locked it too, and the old key was
       refused.
     - **Setting a code up.** In person, a QR reader read the key shown as
       a QR code. A wrong first code was refused, and the right one set the
       code up. From afar, a setup code typed on the unlock page, on the
       person's device, showed a key there. Its first code set the code up
       and opened the window.
     - **Adding a device in person.** It offered the setup for someone with
       no code, and not for someone with one.
     - **Static files.** Each was linked by its version and kept a year. The
       plain path was asked for each time.
     - **The journal.** It held no key, no setup code and no code.
7. **Real phones with the owner,** *done 18 December 2026:*
   - the official iOS and Android apps, with their captive-portal checks;
   - on the VM, a window that ends with `borted` stopped.
   - *The VM, 14 December 2026:* a group's window was one hour. A lab
     device unlocked with its person's code and reached its place. Then
     `borted` and its five sockets were stopped: it starts from its
     sockets, so stopping the service alone does not stop it. An hour
     later the kernel had ended the window by itself. The device was no
     longer unlocked, its grant stayed locked, and it reached nothing
     (`TestKernelExpiresGrantsWithoutBorteNetd`). Once `borted` started
     again, the unlock page asked for a code, and nothing opened by itself.
   - *The phones, on the live gate with the official apps:* a test place
     answered on one address and port, which a group granted behind a
     code. Android on 14 December 2026 and the iPhone on 18 December 2026
     each reached nothing there while locked, and reached it once
     unlocked: Android with the code, the iPhone with a passkey. Another
     port and another address of the same network, not granted, stayed
     shut on both. While locked, each phone kept its internet outside the
     tunnel, and neither warned of a Wi-Fi sign-in or of no internet: the
     tunnel carries only the gate's block and the ceiling's networks
     (`TestPlanWritesExactlyTheseFiles`). On both, "Lock now" on the admin
     pages shut the place again, and on Android it ended a connection that
     was open; unlocking again opened it
     (`TestKernelRevokesInFourStepsForReal`).
   - *Fixed after the owner's first phone test, 14 December 2026:*
     - "Lock now" is a button of its own, first among an open device's
       actions. The open state is only said, and a locked device offers no
       lock (`TestTheDevicesPageSaysEachDevicesLockAndLocksOneNow`).
     - An admin's own device with no person is no warning on the People
       page, since it opens the admin pages without one. The dialog still
       offers to give it a person, and says it reaches no place until then
       (`TestAnAdminsOwnDeviceWithNoPersonIsNoWarning`).
     - A setup code shows as its two groups on one line. The dialog split
       it by a dash, which `borted` never writes, so the whole code broke
       over two lines (`TestTheSetupCodeIsSplitWhereBortedSplitsIt`).
     - The People page's column is "Access ends" and the Devices page's is
       "Ends". A device whose end is its person's says so
       (`TestTheDevicesPageSaysWhenEachDeviceEnds`).
8. **Passkeys,** for people and for admins, decided in
   [ADR 0011](adr/0011-passkeys.md). Begun 15 December 2026, at the owner's
   request. A person unlocks with a passkey on the unlock page, and an admin
   signs in and confirms with one; codes stay. The Go standard library
   checks each passkey, with no new dependency. *Done 18 December 2026,*
   with the owner on real devices. In order:
   1. the decision, in ADR 0011; *done 15 December 2026;*
   2. the pages drawn, approved by the owner; *done 15 December 2026,* in
      [design/](../design/README.md#phase-3-passkeys);
   3. the check and the store, Go only, with store version 4; *done 15
      December 2026,* in `internal/passkey`, held by the passkey rows of
      [SECURITY-INVARIANTS](SECURITY-INVARIANTS.md);
   4. people: the unlock page, People and the audit log. The unlock page
      is *done 15 December 2026:* a person adds a passkey within ten
      minutes of unlocking a device, unlocks with it there and on their
      other devices, and removes it, each in the audit log, held by the
      unlock page's passkey rows of
      [SECURITY-INVARIANTS](SECURITY-INVARIANTS.md). People is *done 15
      December 2026:* the Code column counts a person's passkeys, their
      code dialog lists them and says which one last unlocked, an admin
      removes one there, and a reset says it removes them;
   5. admins: the gate page, sign-in and the fresh-code dialog. The gate
      page is *done 15 December 2026:* an admin adds and removes their own
      passkeys there behind a fresh code, each in the audit log; their row
      counts them, and other admins see only how many. Sign-in and the
      dialogs are *done 15 December 2026:* an admin signs in with their
      passkey on their admin device, and uses it wherever a code proves it
      is them: the fresh-code dialog, "Unlock again" and "Everyone out",
      which asks every time. A refused passkey counts as a wrong code, and
      a browser without passkeys shows the code alone. Held by the admin
      passkey rows of [SECURITY-INVARIANTS](SECURITY-INVARIANTS.md)
      (`TestAnAdminSignsInWithTheirPasskey`,
      `TestAnAdminUsesOnlyTheirOwnPasskeys`);
   6. the browser test with Chromium's virtual authenticator, and the test
      VM. The browser test is *done 16 December 2026:* CI drives the pages
      in Chrome over its DevTools protocol, at a laptop's size and a
      phone's. A person adds a passkey, unlocks two devices with it and
      removes it. An admin adds one, signs in with it, answers a fresh
      check, unlocks again and sends everyone out. A browser without
      passkeys sees the code alone
      (`TestBrowserAPersonAddsAPasskeyAndUnlocksWithIt`,
      `TestBrowserAnAdminSignsInAndConfirmsWithAPasskey`,
      `TestBrowserWithoutPasskeysOffersTheCodeAlone`). It found that a
      page whose clock is some 24 days or more behind the gate's loaded again
      and again, waiting for a time further ahead than a browser can; it
      now waits as long as it can
      (`TestBrowserAPageWaitsForATimeFarAheadOfItsClock`). The test VM is
      *done 16 December 2026:* the five programs went in over the earlier
      version as an update does, and the store became version 4 with its
      audit log whole. Edge with the virtual authenticator, reaching the
      pages from an admin device's tunnel address, added the admin's
      passkey, signed in with it after borted restarted, and used it for
      "Unlock again" after "Lock now". On the unlock page it added the
      person's passkey and unlocked with it once locked. People removed
      the person's passkey with no fresh check; the admin's own went behind
      a fresh check that the passkey answered. The audit log said each,
      and no page logged an error;
   7. real devices with the owner on the live gate. Android first, 16
      December 2026: the phone added a passkey with its fingerprint and
      unlocked with it. Three findings came back. The page still offered
      to add a passkey after a passkey had unlocked it. Pages showed a
      change only once loaded again. On a phone the passkey button, its
      sentence and the code boxes were too much at once. The first and the
      last are fixed: two tiles, "Passkey" and "App code", replace the
      passkey-first layout wherever a code is asked for, and the code's
      boxes open only once chosen, as the owner approved in
      [design/](../design/README.md#two-ways-in-side-by-side)
      (`TestBrowserAPersonAddsAPasskeyAndUnlocksWithIt`,
      `TestBrowserAnAdminSignsInAndConfirmsWithAPasskey`). A page that a
      passkey opened lists the person's passkeys, with Remove for the ten
      minutes, and offers none to add
      (`TestAPersonAddsAPasskeyAndUnlocksWithIt`). The second is fixed
      too: the unlock page and the admin pages check their state every 15
      seconds while in view and at once on coming back, and load anew
      when it changed, but not while a dialog is open or a field holds
      what was typed ([ADR 0007](adr/0007-admin-pages-and-sign-in.md)).
      A phone an admin locks shows it is locked; a device that connects
      shows on the admin's page. Neither a check nor a page loaded by
      itself counts as a click, so an admin page left open still signs
      out after 15 minutes idle (`TestBrowserAPageKeepsUpWithTheGate`,
      `TestNoCheckOrPageLoadedByItselfKeepsASessionOpen`). The owner saw
      it work on the phone. The phone also showed that a long device name
      pushed the tunnel's lock aside on the unlock page: both ends are now
      as wide as each other and a long name breaks onto lines inside its
      own (`TestBrowserALongNameKeepsTheTunnelWhole`). The phone also showed
      "Add a passkey" as one more section after the code, with a name to
      type: the Passkey tile now sets one up, the code still first, and
      once the code unlocks, one tap saves a passkey under the device's
      name (`TestBrowserAPersonAddsAPasskeyAndUnlocksWithIt`). "Connected" on
      Devices read as if a device had signed in to Borte: it now says
      "Tunnel on", lit in green beside its lock, or "Tunnel off" and when
      it was last seen, and every new configuration keeps an idle tunnel
      on with `PersistentKeepalive = 25`
      (`TestTheDevicesPageShowsEachDevicesStateAsMarks`,
      `TestDeviceConfigurationIsExactlyWhatTheAppsImport`). On the phone
      the light's ring and its dot's beat were hard on the eyes, and the
      admins' devices sat among everyone's: the light now holds still, and
      the admins' devices have a list of their own
      (`TestBrowserATunnelThatIsOnIsLit`). On the unlock page the dashes
      that ran up to the lock came and went at its edge: the tunnel is now
      two still lines of dashes that mirror each other around the lock
      (`TestBrowserTheTunnelsDashesHoldStillAndMirror`). Before Windows
      Hello: a passkey used from another device, as an iPhone's from a
      Windows computer, may come back with no user handle, which Borte
      refused as malformed. It is now checked like any other, since the
      handle is not signed; a handle that is sent must still be the owner's
      (`TestAPasskeyWithNoUserHandleUnlocks`,
      `TestAnAdminsPasskeyWithNoUserHandleSignsIn`). On the iPhone a saved
      passkey opened the device, yet each tap first opened the code under
      the Passkey tile: Safari opens a passkey's prompt only inside the
      tap, and the page asked Borte for the challenge after it. Each page
      now asks before the tap, so the tap goes straight to the prompt
      (`TestBrowserAPasskeyIsAskedForInsideTheTap`); a page open when
      `borted` starts again, the sign-in page too, loads anew by itself
      and asks again (`TestAPagesStateChangesWhenBorteStartsAgain`).
      The page's foot now draws "by denyfirst." as denyfirst's mark and
      "borte." in the sentence beside it as Borte's, at the owner's word
      (`TestTheMenusFootIsOneColumnAndThePageEndsWithTheMaker`).
      On the iPhone, a passkey's prompt put away opened the code under
      "No passkey on this phone yet?", though the phone held one: the
      browser answers both alike. The page now remembers, in the browser
      alone, the passkeys the device itself saved or used, and then says
      "Passkey not used" in one quiet line under the tiles, with the code
      shut: under the Passkey tile the code opens only to set one up
      (`TestBrowserAPromptPutAwaySaysWhatThisDeviceHolds`).
      The owner then used the iPhone in Safari and in Chrome, which on an
      iPhone shows the same passkey prompt: Face ID follows the phone's
      own "Use passkey" sheet, which is Apple's step and no page can skip.
      On Windows the owner signs in to the admin pages with Windows Hello
      and its PIN, and has used it with the Android phone too; Windows
      takes a moment to show its own window, with the page's request sent
      at the click (`TestBrowserAPasskeyIsAskedForInsideTheTap`). Sub-step
      7 is *done 18 December 2026,* and with it step 8.

## Phase 2 — done 13 December 2026

Begun 2 December 2026. The admin pages inside the tunnel. The decisions are in
[ADR 0007](adr/0007-admin-pages-and-sign-in.md). Phase 2's exit holds:

- The authorisation suite passes (`TestEveryRouteIsInTheExitSuite`,
  `TestEveryPageNeedsASessionFromItsDevice`,
  `TestEveryChangeNeedsThesePagesASessionAndItsToken`,
  `TestEveryChangeTakesOnlyItsOwnFields`,
  `TestEveryChangeNamesOnlyObjectsOfItsOwnKind`).
- So do the CSP and cookie tests
  (`TestEveryAnswerCarriesTheHeadersAndOnlyTheSessionsCookie`).
- Only admin devices reach the admin pages
  (`TestThePagesNameLeadsOnlyAdminDevicesToTheAdminAddress`,
  `TestOnlyAnAdminDeviceSignsAnyoneIn`).
- The live test on a real server and domain passed on 11 December 2026
  (step 8).

The steps, in order, each one pull request or more:

1. **The design, before any page.** No page is built before its design is
   approved, so no page is redone.
   - *Done 2 December 2026, approved by the owner:* sign-in, "Who can reach
     what", People, Devices, adding a device with the QR code shown once,
     Places and the audit log ([design/](../design/README.md)). The style
     sheet, icons and font are in `web/`, and tests hold the palette's
     contrast, Borte blue's distance from the verdict colours, and the
     mockups' freedom from inline style and script.
   - *Done 2 December 2026, approved by the owner:* the gate's page (what
     the internet sees, the admins and their admin devices, the certificate,
     "Everyone out"), the fresh-code prompt, "Everyone out" itself, a new
     admin's codes shown once, and the dialogs that add a person or a group
     and assign the devices root enrolled. Adding a place is drawn on the
     Places page. Every colour now comes from the palette, and
     `design/check.html` finds nothing cut off or wider than the screen at
     ten widths from 360 to 1360 pixels. Between 761 and 960 pixels the menu
     keeps only its icons.
   - *Done 10 December 2026:* a calmer pass over Devices, People and Places,
     at the owner's word: clearer by design, not by more text, with even
     spacing, icons and tidy insides ([brand.md](brand.md), "Marks before
     words").
     - The sentence under each title is gone. A device's row shows its
       state as a mark with how long ago in short, the places it reaches as
       two chips and "+N", and "Nothing" as a dashed chip that says why on
       hover and to screen readers. An admin's device wears the shield on
       its tile. The tabs are All, Connected, No person and Admin.
     - People shows groups as chips; a group's card shows its places as
       chips; Places shows, on each card, the groups that open it. Places
       had said "No group opens it yet" on every card, whatever opened it;
       it now reads the groups.
     - A device past its own end, whose person's access has not ended,
       said its person's groups opened nothing. It now says its own end has
       passed.
     - Revoking a device marks its row "Revoked" in red at once, with
       "Nothing" for its reach.
     - In a browser, at 390, 860, 1200 and 1360 pixels, in light and dark,
       nothing is cut off. Below 1280 pixels a device's person shows as a
       face, so its name stays whole.
     - Of 26 deliberate breaks of the new code, tests caught all 26. The
       first run missed three and could not apply two: the tests now hold
       that a named device shows neither its address nor "Nothing" beside
       its places, and count a person's one connected device; the two were
       rewritten so they apply.
   - *Done 10 December 2026:* the same pass over the gate's page, the audit
     log, "Who can reach what" and the sign-in page.
     - The gate's facts carry icons, and the port stands apart as a pill.
       Each admin's sign-in is a mark, and their recovery codes are ten
       marks, amber from three left and red at none.
     - The certificate card shows the life it has left as a bar beside
       "N days left", and who issued it and whether Borte renews it as
       chips. When "Renew now" waits, the card says under it when it opens.
     - Each audit record's tile keeps its kind's icon. A refusal or a
       failure wears a red or amber mark and a stripe at the row's edge,
       and only it is said in a word. Where a record was done and its hash
       sit by icons.
     - "Who can reach what" counts people, devices with those connected,
       and places under its title, each a link to its page. The sign-in
       page shows the device as Devices does: an admin's with the shield,
       one that signs no one in barred in red.
     - The life is counted in whole seconds, so root's own certificate of
       a hundred years or more cannot overflow it, and one whose dates are
       the wrong way round shows none.
     - In a browser, at 390, 860 and 1360 pixels, in light and dark,
       nothing is cut off; on a phone the gate's facts stand one a row.
     - Of 30 deliberate breaks of the new code, tests caught all 30.
   - *Done 11 December 2026,* from what the owner saw in the live test:
     - On a wide screen the page's column sits in the middle of the room
       beside the menu, so the space falls evenly on both sides; at 1920
       pixels it is 268 pixels a side, where it had all been on the right.
     - The menu's foot says the admin's name, "Admin" with the device's
       address, and "Signs out in N min" by a clock, each on one line. On
       hover it says why: 15 minutes without a click, or 8 hours in all.
       It had read "N min left", broken over two lines.
     - A button that cannot act yet, such as "Renew now" before its week,
       keeps its face on hover: a secondary button's hover had darkened it
       under its dark words.
     - A device that is no admin's, opening the pages' name, is sent to the
       pages' listener, which had answered "There is no page here." It now
       sees one card: the device, by its tunnel address, joined to the gate
       by the tunnel, and that the admin pages open only on an admin's own
       device (`TestADeviceThatIsNoAdminsSeesItIsInsideTheTunnel`). The card
       names only the address the request came from, reads no session
       (`TestThePagesListenerReadsNoSession`), answers GET and HEAD at the
       root alone, and carries every header. Of 8 deliberate breaks of it,
       tests caught all 8.
     - In a browser, at 375, 980, 1280 and 1920 pixels, in light and dark,
       nothing is cut off.
   - *Fixed 11 December 2026,* found in the live test:
     - **The problem.** A device that had connected read "Never
       connected" after an update. A device's last contact came only from
       the kernel, whose count starts again when `borte-netd` or the host
       restarts. An admin could take a device in use for one never used.
     - **The fix.** Each read of `borte-netd`'s devices now keeps every
       device's latest handshake with it, in the same transaction as the
       adoption (`people.Saw`). A connected device's record is rewritten
       at most once in five minutes, so after a restart its last contact
       reads early by less than that, never late.
     - **What the pages show.** The Devices page and the dialog that
       assigns a device show the later of the kernel's handshake and the
       kept one. Whether a device is connected is still the kernel's word
       alone.
     - **Tests.**
       - `TestSawKeepsEachDevicesLatestHandshakeAcrossRestarts`
       - `TestAdoptKeepsEachDevicesLatestHandshake`
       - `TestADevicesLastContactOutlivesARestart`
       - `TestADamagedDeviceRecordFailsTheList`, which now also covers a
         damaged handshake.
       
       Of 16 deliberate breaks, tests caught all 16. The first run missed
       two:
       - one break changed nothing, and was replaced by one that does;
       - the other showed that the pages' own guard against a handshake in
         the future changed nothing, so the guard was removed. `Saw` still
         keeps one as now.
     - **On the VM.** A lab device shook hands, went quiet, and
       `borte-netd` restarted. The kernel then reported no handshake, and
       the Devices page said "Last seen 3 min ago".
   - *Fixed 11 December 2026,* found in the live test:
     - **The problem.** Updating Borte made every device shake hands
       again. `borte-netd` opened the tunnel by removing every peer, then
       put the saved ones back, so each restart ended every session. On a
       network that slows each new tunnel for its first minutes, every
       update slowed every device the same way.
     - **The fix.** `borte-netd` now opens the tunnel as the last run left
       it. The restore sets each saved peer again in place, which keeps its
       session: the kernel skips an unchanged key and port, and setting a
       peer's address and preshared key ends nothing. Every peer the
       restored state does not hold is removed first, in the same batch:
       a device whose enrolment ended while `borte-netd` was down, or a
       peer it never saved. The preshared key is now always set, the zero
       one for none, so a kept peer gets exactly the saved one.
     - **Failing closed.** Clearing the tunnel at every start used to
       keep the last run's devices out whenever the start failed. Now a
       start that cannot restore removes every peer itself:
       - when the state file cannot be read or is damaged;
       - when the kernel's peers cannot be read;
       - when the kernel or the disk refuses the state.

       A running engine is never emptied this way.
     - **What did not change.** A reboot still ends every session, since
       the interface is made again.
     - **Tests.**
       - `TestRestoreKeepsTheKernelsSessionsAndRemovesTheRest`
       - `TestAFailedRestoreLetsNoOneIn`
       - `TestResumeLetsNoOneInWhenTheStateCannotBeRead`
       - `TestKernelKeepsThePeersAcrossAReopen`
       - `TestKernelRestoresTheSavedStateAfterARestart`, which now also
         covers a stray peer and a damaged file.
       - `TestKernelLabKeepsSessionsAcrossARestart`: a device with an open
         connection goes on after the restart without a new handshake. A
         device whose enrolment ended during the restart is out, and so is
         a peer `borte-netd` never saved.

       Of 14 deliberate breaks, tests caught all 14. Nine break the
       engine and five the kernel side. Among them: opening the tunnel
       with every peer removed again, leaving a stray in the kernel,
       keeping an old preshared key or address, and a RemovePeers that
       removes nothing.
     - **On the VM.** The installed `borte-netd` restarted while the lab's
       admin device was connected:
       - both sides kept the same handshake;
       - the card answered 0.04 seconds after the restart;
       - the admin sign-in answered too.

       On the live gate the update to this version left the tunnel as fast as
       before: 100 of 100 DNS answers right after it.
   - *Done 11 December 2026,* asked for in the live test: removing a device
     asks first. One click on Remove or Lost device removed it at once,
     and that cannot be undone.
     - **The Devices page.** Remove and Lost device now open a dialog that
       says what follows. If the device has a person, it names them and
       says they keep their other devices. If it is an admin's device, it
       says the admin pages no longer open on it. "Keep" has the focus.
     - **The People page.** In the dialog that gives devices from the
       terminal a person, "Remove it instead" first asks inside its row:
       Keep, or Remove device.
     - **Already asking.** People, groups, places and "Everyone out" asked
       already, so with this every action that cannot be undone asks.
     - **Tests.** `TestRemovingADeviceAsksFirst`. Of 6 deliberate breaks of
       the markup, tests caught all 6. In a browser:
       - each path was clicked through: Keep, Escape, an admin's device,
         Remove device;
       - at 375 pixels the row's question fits.
   - *Done 11 December 2026,* asked about in the live test: every device
     on the live gate was "Unnamed device", and so were the admins' own
     devices.
     - **The cause.** Root enrols an admin's device in the terminal, and
       it has no person, so it had no name. The admin names a device when
       they add it, or when they give it a person.
     - **The Devices page.** It now calls an admin's device with no person
       by its admin, as Borte already knows them: "Leyla's admin device".
       The remove dialog says the same. The dialog that gives devices a
       person said so already.
     - **Unchanged.** A device given a person keeps the name it was given,
       even when it is an admin's. A device in `borte-netd`'s admin set
       that Borte names no admin for stays unnamed, and says it is an
       admin's device in words a screen reader reads.
     - **A long name** wraps to a second line rather than being cut.
     - **Tests.** `TestTheDevicesPageShowsEachDevicesStateAsMarks`. Of 6
       deliberate breaks, tests caught all 6. In a browser:
       - the name was read whole at 1024 pixels, on two lines;
       - at 375 pixels it fits on one line.
   - *Done 11 December 2026,* asked for by the owner after the live test:
     - **Faces.** A face's initials sat about a pixel high: the line was
       centred, and a line keeps room for letters below it. The line is now
       cut to the capitals' height, and the space above takes half of what
       is left, so the capitals sit in the middle at every size
       (`TestAFaceCentresItsInitialsByTheirCapitals`). Measured in a
       browser, every face's capitals are within 0.01 pixel of its middle.
     - **The menu's foot** is one column on the menu's edges: who is signed
       in, the scheme in three even parts with an icon each, then "Sign
       out" in words, as the menu's last item. It had been a row of
       controls at both ends with a line of credit under it.
     - **The page's foot.** "by denyfirst." left the menu for the foot of
       every page, beside "Collects nothing. What Borte knows stays on this
       gate." It sits at the bottom of a short page and after a long one.
     - **The fold.** A round tab on the menu's edge folds the menu to its
       icons and opens it again, its chevron pointing the way the menu will
       go. Folding, the words fade at once, "orte" folds into the "b.", and
       the page glides across with the menu. On the way no icon moves more
       than two pixels and nothing spills over the page. Folded, each icon
       is named on hover and to screen readers.
       - The fold is kept in `__Host-borte-rail`, which holds only
         `folded`, so the server draws the next page folded before any
         script runs (`TestTheFoldCookieTakesOnlyFolded`,
         `TestTheMenuIsDrawnFoldedOrOpenAsItsCookieSays`).
       - It exists only where the whole menu fits, from 961 pixels.
         Narrower, the menu keeps its icons as before, and a phone opens it
         from the top bar (`TestTheMenuFoldsOnlyWhereTheWholeMenuFits`). A
         reader who asks for less motion gets none.
     - **Tests.** Also `TestTheMenusFootIsOneColumnAndThePageEndsWithTheMaker`
       and `TestTheScriptSetsOnlyTheThemeAndFoldCookies`. Of 16 deliberate
       breaks, tests caught all 16. In a browser, at 375, 846, 1000 and
       1360 pixels, in light and dark, nothing is cut off, and four folds
       and opens in a row spilled nothing over the page.
2. **Three new `borte-netd` verbs:** `Peers`, `AddAdmin` and `RemoveAdmin`.
   *Done 2 December 2026.* An admin device is an enrolled device with a
   flag: it leaves the set with its enrolment, and the kernel ends its
   membership on time without `borte-netd`. `Peers` answers in pages of
   eight with WireGuard's counters and no preshared key. The lab proves only
   admin devices reach the admin page. It also found that the gate's own
   replies still reached a device taken out of the set over an open
   connection, so the output chain now sends from the admin address only to
   devices in the set.
3. **`borted`'s foundation:** the process and its systemd sockets, TLS 1.3
   with an uploaded or test certificate, the bbolt store, the hash-chained
   audit log, the secret filter on the logs, the client of `borte-netd`, and
   the installer's new files.
   - *Done 2 December 2026:* the store (`internal/store`, bbolt with a schema
     version, in a directory only `borted` may enter), the audit log
     (`internal/audit`, a SHA-256 chain with its head kept apart) and the
     secret filter (`internal/logsafe`), which `borte-netd`'s log already
     passes through.
   - *Done 2 December 2026:* the process (`cmd/borted`). It refuses root
     and cannot be read through `/proc` even by its own user. It takes from
     systemd only its two HTTPS sockets, each bound to exactly its tunnel
     address. It serves the pages over TLS 1.3, `X25519MLKEM768` first, and
     only for the pages' name (`internal/pages`); any other `Host` gets
     `421`, and every answer carries ADR 0007's headers. It takes a
     certificate that names the pages' name and nothing else, and reloads
     it on `SIGHUP` without dropping the one in use. It asks `borte-netd`
     through a client that takes only whole replies, from a socket root
     made (`internal/netclient`). The test VM found that Go's own listeners
     use Multipath TCP since Go 1.24; the socket check takes it as TCP.
   - *Done 2 December 2026:* the installer's new files. `borte install`
     takes the pages' name (`--name`) and writes `borted`'s service and its
     two listeners. `borted` runs with no capability, in a user namespace
     and a network namespace of its own, and each listener admits devices'
     addresses only. `borte certificate` puts a certificate in place once
     it passes `borted`'s own rules, then has `borted` read it again. On the
     test VM:
     - the install took 1.2 seconds;
     - `systemd-analyze security` rates `borted` 0.2, "SAFE";
     - a device reached the pages over HTTP/2 through the tunnel, while
       TLS 1.2, an address for a name, another `Host` and the admin page
       were refused;
     - with the device's block left out of a listener's address list, the
       device was shut out, so the list holds without the firewall;
     - after a reboot, the listeners were bound 1.8 seconds before `wg0`
       existed, and `borted` served the certificate again.
4. **DNS inside the tunnel** ([ADR 0008](adr/0008-dns-inside-the-tunnel.md)):
   the resolver answers the pages' name and passes the rest on without
   logging queries. Device configurations gain a `DNS` line.
   - *Done 2 December 2026:* the resolver and `borte-lookup`.
     - `borted`'s resolver (`internal/resolver`, `internal/dnswire`) leads
       admin devices to the admin address and others to the pages, every
       name under the pages' name to the places, and gives no address for
       the names the host's own resolver makes up. The test VM's resolver
       gave out `_gateway` and the host's name on both `127.0.0.53` and
       `127.0.0.54`, which is why. What it passes on is rebuilt from the
       question alone, and an answer that leads into the gate gets
       `SERVFAIL`.
     - `borte-lookup` (`cmd/borte-lookup`, `internal/lookup`) is the one
       process with a way out for DNS. It takes queries only from
       `borted`'s user, only as `borted` rebuilds them, and asks the host's
       resolvers with a fresh random ID.
     - Of 74 deliberate breaks of the new code, tests caught 73. The
       74th dropped the check that a query's extra record is OPT; it
       changes nothing, because the parser itself refuses to read any
       other record as OPT.
   - *Done 3 December 2026:* the wiring.
     - `borted` takes the resolver's UDP and TCP sockets on the pages
       address at 53 and answers there. It reads the admin-device set from
       `borte-netd` page by page every 30 seconds and keeps the last whole
       set when a read fails.
     - `borte install` reads the host's resolvers from `/etc/resolv.conf`
       and writes `borte-lookup`'s socket and service and the resolver's two
       sockets. `borte-lookup` runs as a user systemd makes for it, with no
       capability and no file, and may reach only those resolvers.
     - A device's configuration names the pages address as its DNS server.
     - On the test VM:
       - the install took 0.8 seconds;
       - `systemd-analyze security` rates `borte-lookup` 1.2, "OK"; what
         it counts against it is the network it needs and the real UIDs
         its check reads, and `borted` stays at 0.2;
       - a device asked through the tunnel and got:
         - the pages' name, in any case, and a name under it;
         - an empty answer for IPv6;
         - outside names over UDP and TCP;
         - `REFUSED` without recursion and for a zone transfer;
         - no address for `_gateway`, the host's name or `localhost`;
       - `borte-lookup`, pointed at `1.1.1.1` outside its unit's address
         list, got no answer while the host itself reached it, so the list
         holds;
       - the pages' name followed the admin-device set within 30 seconds
         both ways;
       - after a reboot, the resolver's sockets listened 3.2 seconds before
         `wg0` existed;
       - no name reached a log.
     - Of 34 deliberate breaks of the new code, tests caught all 34.
5. **Admin sign-in:** `borte admin add` in root's terminal, TOTP and
   recovery codes, sessions, the fresh factor, and the root-only socket the
   CLI uses.
   - *Done 3 December 2026:* root's side.
     - `borte admin add`, `list` and `remove` talk to `borted` on root's
       socket (`internal/rootwire`), which systemd makes root's alone and
       `borted` takes only at its path.
     - An admin's app scans their sign-in key and proves it with a code
       (`internal/factor`) before anything is kept. The key is sealed under
       a key systemd keeps as an encrypted credential (`internal/seal`), and
       the ten recovery codes are kept only as keyed hashes
       (`internal/admins`). ADR 0007 now says why that replaces Argon2id.
     - `borted` checks everything before `borte-netd` enrols the admin
       device, and removes the device again if a later step fails. Every
       change and refusal is in the audit log.
     - On the test VM:
       - the install took 0.5 seconds and said the host has no TPM2;
       - an admin added by their device's public key, and one whose new
         device scanned its QR code here, were both led to the admin
         address and reached it, while an ordinary device was shut out;
       - the sign-in key's QR code read as the key shown beside it;
       - three wrong codes, Ctrl+C at the key, and a name taken in another
         case changed nothing. Ctrl+C while the device's QR code was shown
         removed the admin and the device;
       - removing an admin shut their device out of the admin page at once
         and led it to the pages within a second; with `--revoke` the
         device was revoked;
       - only root reached root's socket, not `borted`'s own user;
       - none of 22 sign-in keys and recovery codes reached the journal;
       - `systemd-analyze security` still rates `borted` 0.2, "SAFE";
       - after a reboot, `borted` opened the same sealing key and the
         audit log was whole.
     - The VM found two flaws, both fixed in the same change:
       - When an admin's device sent its public key, the recovery codes'
         screen wiped the device's settings before root could read them.
         They now come last and stay on the screen.
       - Go's `os.Root` follows a link that stays inside its directory,
         even when asked not to, so a link beside the sealing key was read
         as the key. The name itself must now be a regular file, and the
         file opened must be that one.
     - Of 59 deliberate breaks of the new code, tests caught 53. Each of
       the other six removes one of several checks that refuse the same
       thing, and the rest still refuse it: a stream socket where root's
       should be (two checks) and a link beside the sealing key (four). With
       both checks of a pair broken at once, the tests catch it. An earlier
       run missed four more, and four tests were added for them: the two
       derived keys kept apart, a link inside the credentials directory, a
       removal while `borte-netd` cannot list its devices, and an unknown
       flag alone.
   - *Done 3 December 2026:* the admin's side.
     - The sign-in page names the admin by the device it is asked from, and
       takes a code from the sign-in key or a recovery code only from that
       admin's own device while it is in the admin-device set.
     - Wrong codes are counted on the admin's record. Four in a row cost
       nothing; the fifth closes sign-in for 15 minutes, and each later one
       doubles the wait, up to a day. A restart does not open it.
     - Sessions live in `borted`'s memory alone (`internal/session`), in a
       `__Host-` cookie, bound to the device's address and key. They end
       idle, after eight hours, when the device leaves the set and when root
       removes the admin.
     - The fresh factor is a code from the sign-in key within ten minutes.
       The changes that need it come with the pages.
     - Every change needs `Sec-Fetch-Site: same-origin`, the pages' own
       `Origin` and a JSON body, and within a session, the session's CSRF
       token too.
     - A signed-in admin lands on the gate's page, which for now lists the
       admins. The pages' listener reads no session.
     - In a browser, at 800 and 375 pixels in light and dark, the code
       boxes, a wrong code, the right one, the theme, the narrow menu,
       sign-out, a recovery code and a closed sign-in all worked, with no
       policy violation.
     - On the test VM, from a lab admin's device through the tunnel:
       - the sign-in page named the admin by their device, at
         10.229.120.9;
       - a wrong code was refused, the right one signed them in with a
         `__Host-` cookie, and the same code again was refused;
       - the gate's page showed them signed in, with the session's clock
         and a 43-letter CSRF token;
       - a fresh code renewed the fresh factor. Another origin, a
         same-site request, a form body and a missing CSRF token were each
         refused;
       - the pages' address answered 404 at `/sign-in` and `/`, even with
         their cookie;
       - sign-out and a restart of `borted` each ended the session;
       - the fifth wrong code in a row closed sign-in for 15 minutes with
         `Retry-After: 900`, and it stayed closed after a restart;
       - the audit log gained a record for each code tried and for the
         sign-out, and none for the tries while closed;
       - neither the session's token, the sign-in key nor any code reached
         the journal;
       - `systemd-analyze security` still rates `borted` 0.2, "SAFE";
       - the tests of `borted`, the sessions, the admins and the pages passed
         as `nobody`, and a minute of fuzzing the API's reader found
         nothing in 9.9 million inputs.
     - Of 53 deliberate breaks of the new code, tests caught all 53. An
       earlier run missed three, and three tests were added for them: a
       recovery code matched by its first bytes only, a session kept after
       its admin's device changed, and a body read past its bound.
   - *Next:* the pages (step 6), each change that needs a fresh code
     asking for one in the confirm dialog.
6. **The pages:** People and groups, Places, Devices (QR once, by public
   key, lost device, until), "Who can reach what", "Everyone out", and the
   adoption of devices root enrolled. In five parts: places; people and
   groups; the devices root enrolled and the grants they make; devices; then
   "Who can reach what" and "Everyone out".
   - *Done 3 December 2026:* places.
     - `internal/places` keeps each place: a name people know, and where it
       is, typed as `10.20.1.20:445`, `10.20.2.0/24:22` or
       `10.20.0.53:53/udp`. A network must be written as it starts; the
       addresses the ceiling can never hold are refused as they are typed.
     - systemd hands `borted` a copy of the ceiling at each start, and
       `borted` does not start without one. The Places page shows it, and
       refuses a place outside it under the field, with what root allowed
       there and what is missing. `borte-netd` still checks every grant
       against its own reading of the file.
     - Names follow one rule for admins and places (`internal/names`);
       objects are named by 128 random bits (`store.NewID`).
     - The menu now has Places and the gate, with the place count. A place
       is removed after a dialog asks.
     - In a browser, at 375, 800, 980, 1150 and 1360 pixels, in light and
       dark: adding, a refusal outside the ceiling, the dialog and removing
       all worked, nothing was cut off, and the policy logged no violation.
       At 1150 pixels the approved two columns cut an address short, so
       place cards now take one or two columns by the room they have, and a
       long address or ceiling rule wraps.
     - On the test VM, reinstalled from this code, through the tunnel from
       the lab admin's device:
       - without a session, the Places page sent to sign-in;
       - signed in, it showed the lab ceiling's two rules and no place;
       - three places inside the ceiling were added, and they stayed across
         a restart of `borted`;
       - a place outside the ceiling was refused (403) with what root
         allowed there;
       - these were refused under their field: a name taken in another
         case and a place already there (409), and a network not written
         as it starts, loopback and a name that looks like a key (400);
       - a body with another key or a key twice, no CSRF token, another
         origin and no session were each refused;
       - a name with markup was shown as text;
       - a removed place answered 404 the second time;
       - the audit log gained a record for each place added, refused or
         removed, and none for input that named no place;
       - `borted` refused to start without its copy of the ceiling, and
         named the unit line that hands it over;
       - no sign-in key, cookie or CSRF token reached the journal;
       - `systemd-analyze security` still rates `borted` 0.2, "SAFE";
       - the tests of `borted`, the ceiling, places, the pages, the store,
         the admins and the install passed as `nobody`, and a minute of
         fuzzing the place parser found nothing in 8.2 million inputs.
     - Of 64 deliberate breaks of the new code, tests caught 62. The two
       left back each other on purpose: the copy's name is checked before
       it is opened, and the opened file after; removing both is caught.
       An earlier run missed five:
       - tests were added for four: a record under a key Borte never
         writes, a lookup by such a key, a removal without the change
         checks, and a ceiling rule drawn twice;
       - the fifth was a check for the unspecified address that the
         ceiling's own list already makes, so it was removed.
   - *Done 3 December 2026:* people and groups.
     - `internal/people` keeps each person (a name, an optional email, their
       groups, and when their access ends, if it does) and each group (a
       name and the places it opens). Who is in a group is kept on the
       person. At most 1024 people and 128 groups; an end is after now and
       within five years, and one that has passed may stay as it is.
     - Nothing points at what is gone: removing a group takes everyone out
       of it, and removing a place takes it out of every group, in the same
       transaction. A stored list is written as `[]` when empty, and a
       record read back with `null`, no list, an ID twice or out of order is
       damage.
     - The People page lists people with their groups and when access ends
       (shown in the reader's own time), and groups as cards with what they
       open and the faces of who is in them. Dialogs add and change a person
       or a group; a group is changed by clicking its card. The menu counts
       people.
     - Each change, and each refusal by the store, is one audit record in
       the same transaction, in a sentence that fits the log. Input that
       names nothing is answered and not recorded.
     - Nothing in this part widens a device's reach, since no device belongs
       to a person yet; the fresh code for widening comes with the devices
       root enrolled, as ADR 0007 now says device by device.
     - In a browser, at 375, 800, 980, 1150 and 1360 pixels, in light and
       dark: adding, changing and removing people, making and changing a
       group, a refusal under its field, Escape and focus all worked, nothing
       overlapped or was wider than the screen, and the policy logged no
       violation. A date in a row overran its menu and a group card's own
       menu overflowed, so an end is shown as a short date with 24-hour
       time and the whole card opens the group.
     - On the test VM, reinstalled from this code, through the tunnel from
       the lab admin's device:
       - without a session, the People page sent to sign-in;
       - two places, a group opening both and two people were added, and
         they stayed across a restart of `borted`;
       - these were refused under their field: a name taken in another case
         (409), an email Borte does not keep, an end that has passed, an end
         of 0, an end six years ahead and a name that looks like a key
         (400);
       - a group or place that is not there, and a person's ID given as a
         place, were refused (409) and recorded;
       - a number in a list, an ID twice, another key, a key twice, no CSRF
         token, another origin and no session were each refused;
       - a renamed group kept its places and took both people in;
       - a name with markup was shown as text;
       - removing a place took it out of the group, removing the group took
         both people out of it, and a second removal answered 404;
       - the audit log said each change in a sentence, the refusals included;
       - no sign-in key, cookie or CSRF token reached the journal, and
         `systemd-analyze security` still rates `borted` 0.2, "SAFE";
       - the tests of people, the pages, places and the store passed as
         `nobody`, in shuffled order.
     - Of 98 deliberate breaks of the new code, tests caught all 98. An
       earlier run missed seven, and tests were added for them: DEL and
       angle brackets in an email, a domain label of 64, a list past its
       bound, a group keeping its own name, a list written as `null`, and a
       group card counting the faces it hides. The `null` case also made a
       stored `null` list count as damage.
   - *Done 3 December 2026:* the devices root enrolled and their grants.
     - `borted` reads `borte-netd`'s devices every 30 seconds and, after a
       whole read only, adopts each new one, not yet assigned, and drops each
       one root revoked with what Borte sent it (`internal/people`,
       `internal/grants`). Each one found or gone is an audit record by
       "Borte". At most 4,096 devices are kept; the lowest addresses first.
     - The People page says how many devices no one holds yet, and one
       dialog gives each a person and a name (pre-filled as "Rauf's device").
       A device someone holds is not given again, so a page loaded before it
       was given cannot move it. A person's row counts their devices and
       those connected now.
     - `borted` is the only writer of grants: each device gets one grant per
       protocol and network with the whole port list, until its person's
       end. After each kept change and each whole read it takes back what a
       device no longer reaches, then sends what changed, and records what
       `borte-netd` holds. The page says how many devices still wait.
     - A change that widens what some device reaches asks for a fresh code
       in the confirm dialog, which names the people who gain, then sends
       the change again. A sign-in by recovery code no longer counts as
       fresh. Narrowing never asks.
     - In a browser, at 375, 800 and 1360 pixels, in light and dark: the
       banner, the Assign dialog, the pre-filled names, the fresh-code hint
       shown only when it applies, the confirm dialog after a recovery
       sign-in with its sixth digit sending at once, a wrong code, Escape and
       focus all worked; on a phone the dialogs are bottom sheets.
     - On the test VM, reinstalled from this code, with a namespace playing
       the network behind the gate:
       - a device root enrolled by its public key reached nothing, and the
         People page offered it within one read;
       - assigning refused a device or person that is not there, a group as
         the person, an empty, 65-letter or bidi name, a path, another key,
         no CSRF token, another origin and no session;
       - given to Rauf, the kernel held one grant with his end two days out,
         and the device reached the jump host and nothing else;
       - giving it again, to Aysel, was refused (409) and recorded;
       - signed in by a recovery code, opening the intranet to Rauf's group
         asked for a fresh code (403) and changed nothing; after a wrong code
         and a right one, the same change reached the kernel and the device
         reached the intranet;
       - after a restart of `borte-netd` the kernel held the same grants;
       - with Rauf's end 75 seconds out, the kernel dropped both grants on
         time and the device reached nothing;
       - revoked by root, the device's grants went with it, and the page and
         audit log said so; all stayed across a restart of `borted`;
       - no device key, recovery code, sign-in code, cookie or CSRF token
         reached the journal.
     - Of 98 deliberate breaks of the new code, tests caught all 98. The
       first run missed five and could not build eight:
       - tests were added or sharpened for three: devices adopted out of
         address order past the cap, the devices no one holds counted as
         someone's, and a person named once per device in the fresh-code
         sentence;
       - one was a check that `Scopes` already makes, so it was removed; a
         later run then missed a device that reaches nothing counted as a
         scope, and a test was added for it;
       - one re-read a person the same transaction had just read, so it
         could not fail, and the break was dropped;
       - the eight were rewritten so they build.
     - Found on the way and fixed: a device someone held could be given to
       someone else by a second request (the first VM run), and an audit
       sentence ending with a name such as "Nərmin Ə." got a second full
       stop.
   - *Done 4 December 2026:* devices (step 6c).
     - The Devices page lists every device with its state in a sentence
       (connected now and from where, or when last seen), what it reaches,
       its person and its end, in four tabs: all, connected now, not
       assigned, admin devices. The device the session is on says so. At
       4,096 devices the page says Borte holds as many as it may, and adding
       is off.
     - Adding a device in person: `borted` makes its key pair in memory and
       `borte-netd` its preshared key; both reach the page once, inside the
       QR code, which the page takes away after two minutes. Neither is
       stored, logged or shown again. A configuration too long for a code is
       refused before anything is enrolled.
     - Adding by public key: the page shows what the owner types, which
       holds no secret, and the device gets no preshared key.
     - A new device takes the block's lowest free address and skips one
       `borte-netd` holds in quarantine, trying at most 64. The store, the
       fresh-code check, `borte-netd` and the audit record are one
       transaction; a device `borte-netd` enrolled but Borte could not keep
       is removed again.
     - "Lost device" revokes in one click, and the row ticks off
       `borte-netd`'s four steps. A device no one should hold is removed the
       same way, from its row or from the Assign dialog. An admin cannot
       revoke the device they are signed in from.
     - A device can have an end of its own; it stops at the earlier of that
       and its person's end, and the kernel ends it even while `borted` is
       down.
     - A fresh code is asked for a device for someone who reaches places,
       for a later end, and for any change to an admin device.
     - `borted` takes the installer's settings as a systemd credential,
       read as the ceiling is.
     - In a browser, at 375, 800 and 1360 pixels, in light and dark: the
       list and its tabs, both ways of adding, a wrong key, the code taken
       away at the end of its two minutes, "Cancel and remove", "Lost
       device" and its four steps, a device's end before and after its
       person's, and the confirm dialog after a recovery sign-in.
     - On the test VM, reinstalled from this code:
       - a device added in person: its code, decoded by `zbarimg`, held one
         private key and one preshared key, and brought a tunnel up that
         reached the jump host its person's group opens and nothing else;
       - a device added by its public key: what its owner typed brought a
         tunnel up with no preshared key, reaching nothing;
       - adding refused a known key, a key that is not one, a zero key, the
         person's own device name in capitals, someone not there, a field it
         does not take, a 65-letter name, no CSRF token, another origin and
         no session;
       - "Lost device" took the device out of the tunnel at once; the next
         device took the address after the one held for a day;
       - a device's own end 75 seconds out reached the kernel as a timeout,
         and three seconds after it the device reached nothing and left
         the list;
       - signed in by a recovery code, a device for Rauf and the end of the
         admin's own device each asked for a fresh code, and revoking the
         device the session is on was refused;
       - a device root enrolled after the pages' changes was adopted at the
         next read, and removed from the page as no one's;
       - all stayed across a restart of `borted`; the audit log recorded each
         change and refusal; no device key, preshared key, recovery code,
         sign-in code, cookie or CSRF token reached the journal or the
         store;
       - `systemd-analyze security` still rates `borted` 0.2, SAFE, and the
         tests of the changed packages passed as `nobody`, in shuffled
         order.
     - Of 118 deliberate breaks of the new code, tests caught all 118. The
       first run missed five and could not build twelve:
       - tests were added for three: a device kept at the address
         `borte-netd` refused, the Devices page calling Borte full when it is
         not, and a credential that is not a regular file opened before it
         is refused;
       - two were halves of a check `wgconf` already makes, so one half was
         removed;
       - the twelve were rewritten so they build.
     - Found on the way and fixed: the installer wrote its settings only
       once the services ran, so `borted`, which now takes them at start,
       could not start (the first VM install). They now go in just before
       the services start, and go again if one does not.
   - *Done 4 December 2026:* "Who can reach what" (step 6d, first half).
     - The page an admin lands on, at `/`: people on one side, places on
       the other, and the one door between them, the WireGuard port the
       settings name. Choosing a person draws a line through the lock to
       each place they reach and says it in a sentence, with when it ends
       in the reader's own zone. The gate's page moved to `/gate`.
     - What a person reaches is what `borte-netd` lets through:
       `people.Reached` keeps the places `Reach` grants, inside the ceiling
       and of the device's address family. A place outside the ceiling
       says so, and a person who reaches nothing is told why.
     - The page draws from eight people, those connected now first, and
       links to the People page for the rest. It only reads.
     - In a browser, at 375, 800 and 1360 pixels, in light and dark: the
       lines for each person, an end three days out, an ended person, "1
       more person", the order following who is connected, and the people
       scrolling sideways on a phone.
     - On the test VM, reinstalled from this code, the page was checked
       against real tunnels:
       - Rauf reached the jump host and not the wiki, as the page said;
         Aysel, in no group, reached nothing, as it said;
       - when his group opened the wiki, the page and his tunnel widened
         together;
       - three seconds after his laptop's own end, the page said every
         device of his had ended, and the kernel held nothing for it;
       - without a session the page sent the browser to sign in; after a
         restart of `borted` it said the same; the page wrote no audit
         record; no key or token reached the page or the journal;
       - `systemd-analyze security` still rates `borted` 0.2, SAFE, and the
         tests of the changed packages passed as `nobody`, in shuffled
         order.
     - Of 50 deliberate breaks of the new code, tests caught all 50. The
       first run missed two and could not build three: the tests now pin
       one person's state rather than any on the page, and name groups so
       an order by ID shows; the three were rewritten so they build.
     - *Fixed 10 December 2026:* the script found this page's map by
       `[data-reach]`, which the dialogs on Devices and People also hold.
       There it found a dialog's line instead, stopped, and no button on
       those two pages answered. The map is now found by `[data-reach-map]`,
       which only this page holds. `TestNoAttributeIsLookedUpBothPageWideAndInsideAPart`
       refuses any name the script looks up both across a page and inside
       a part, and `TestTheMapIsFoundOnlyOnItsPage` keeps the map's name on
       this page alone; three deliberate breaks, each caught. In a browser,
       Add device and Add person open again, and the map still draws.
   - *Done 4 December 2026:* "Everyone out" (step 6d, second half), which
     ends step 6.
     - The gate's page has the switch, and its dialog says what happens:
       every device leaves at once, the admin's own too, the server gets a
       new key, and root adds an admin again from the terminal.
     - It takes a code typed in that dialog, every time; an earlier fresh
       factor or a recovery code is not enough, and a wrong code counts
       against the sign-in limit.
     - In one transaction with its audit record, `borted` forgets every
       device and admin and asks `borte-netd` for a new server key, which
       revokes every device first. If `borte-netd` does not do it, nothing
       changes and a record says so. Every session then ends, and a read of
       `borte-netd`'s devices that began before is not adopted.
     - The device that asked is out too, so no answer reaches it: the page
       checks whether Borte still answers it, then says everyone is out.
     - In a browser, at 375 and 800 pixels in light and at 1360 in dark:
       the card and the dialog as drawn, a wrong code, the line that says
       the page is waiting, and "Everyone is out" once the page no longer
       reached Borte.
     - On the test VM, reinstalled from this code, with Nərmin on her admin
       device, Rauf's laptop added in person and Aysel's phone by its key,
       all three tunnels up:
       - the dialog asked to send all 3 devices out; a wrong code, no code,
         no session and no CSRF token were refused, and the kernel, the key
         and the tunnels stayed as they were;
       - with the right code, no answer reached her device; the server key
         changed, WireGuard held no peer, the admin set and the allow sets
         held no device, and no tunnel reached the gate or a place;
       - the audit log said who sent everyone out, from which device, and
         that Borte forgot 3 devices and 1 admin; `borte device list` and
         `borte admin list` showed none, and `borted`'s next read recorded
         nothing more;
       - root added Nərmin again under the same name, at the next free
         address, since the old ones are held for a day; the old session's
         cookie and the old sign-in key's code were refused, the new one
         signed her in, and the old configurations still reached nothing;
       - no key or token reached the journal: `borted` and `borte-netd`
         logged nothing during the test. `systemd-analyze security` still
         rates `borted` 0.2, SAFE, and the tests of the changed package
         passed as `nobody`, in shuffled order.
     - Of 40 deliberate breaks of the new code, tests caught all 40. The
       first run could not build two, which were rewritten so they build.
   - *The gate itself, 6 December 2026,* from the gate's approved design:
     - The gate's page opens with four facts: what the internet sees (the
       endpoint devices dial and its UDP port), the tunnel's addresses,
       these pages' name, and the day root installed Borte, in the
       reader's own zone.
     - The installer keeps the install's time in the settings, in UTC to
       the second. `borted` and root's CLI take the settings only in that
       form, and the admin pages do not start without the block and the
       time.
     - A real name is longer than the design's sample address, and at
       1360 pixels the design's single line cut it short. A fact now wraps
       rather than being cut: the endpoint before its "· UDP" part, the
       day before "by root". In a browser at 375, 800 and 1360 pixels, in
       light and dark, nothing was cut or wider than the screen, and the
       console was empty.
     - Of 21 deliberate breaks, the tests caught all 21. The first run
       could not build two, which were rewritten so they build. It also
       missed one, the pages' name said in the endpoint's place, because
       the tests' endpoint was the pages' name; the test now has an
       endpoint of its own.
     - On the test VM, `borted` and `borte` from this code refused the
       settings of the earlier install, which had no time: `borted` did not
       start and said why, and `borte device list` said the settings were
       damaged. With the time added from when the installer had written the
       file, `borted` started and Kamran's gate page showed the gate's address
       with "UDP 51820", its block, its name and "4 Dec 2026, by
       root". No secret reached the journal, `systemd-analyze security`
       still rates `borted` 0.2, SAFE, and the tests passed as `nobody`.
   - The gate's page still lacks the certificate, from its approved design;
     it comes with `borte-certd` (step 8).
7. **The audit page,** with the chain checked.
   - *Done 4 December 2026,* from its approved design
     ([ADR 0007](adr/0007-admin-pages-and-sign-in.md), "The audit log
     page").
     - The page lists the newest hundred records, newest first, by day in
       the reader's own zone: each with a mark and a word for its kind, who
       acted in bold, where it came from and its hash. A refusal is red, a
       failure amber, and "Older records" goes back by record number.
     - Each time the page is drawn, `borted` walks the whole chain, one walk
       at a time, and the banner says it is whole or where it breaks, with
       a link to that record, marked in the list. Reading the page writes
       nothing.
     - "Download" gives the whole log as JSON Lines, each record with its
       own and the previous SHA-256. It is taken only from the page, the log
       records who took it before it is read, and a record that cannot be
       read ends it as a failed download.
     - In a browser, at 375 and 800 pixels in light and at 1360 in dark,
       with 265 records: the page as drawn, a refusal and a failure, a
       record changed behind Borte's back and the link to it, the older
       pages, and a copy of every record; nothing cut off or wider than the
       screen, and no policy violation in the console.
     - On the test VM, with `borted` from this code over the store of the
       "Everyone out" test:
       - the page listed its 18 records and called the chain whole, as the
         lab's own reader did; an older page and odd queries behaved as
         designed;
       - a copy held 19 lines, the last its own record, and the lab
         computed every record's hash again from the record itself;
       - a copy asked for from anywhere but the page, without a session or
         by `HEAD` was refused, and none was recorded;
       - with record 5 changed behind Borte's back, the page said the chain
         breaks there and marked it; changed back, the chain was whole
         again;
       - `borted` logged no key or token, `systemd-analyze security` still
         rates it 0.2, SAFE, and the pages tests passed as `nobody`, in
         shuffled order.
     - Of 67 deliberate breaks of the new code, tests caught all 67. The
       first run could not build one, which was rewritten so it builds, and
       two changed nothing the code does; they were replaced by breaks that
       do. One of those found a case the tests lacked: a copy whose own
       record starts a part of a thousand alone.
   - The exit suite (step 9) came next, while step 8 waits for the owner.
8. **`borte-certd`:** Let's Encrypt by DNS-01 with the narrowest token, the
   CNAME route, and renewal by ACME Renewal Information. The decisions are
   in [ADR 0009](adr/0009-borte-certd.md). Only the last part needs the
   owner's test domain and DNS token. Five parts, one at a time:
   1. *The decisions,* ADR 0009, 6 December 2026: deSEC first and the CNAME
      route for every other provider; the pages' key stays in `borted`,
      which sends only a request; renewal by ARI; `borte-certd` fenced to
      HTTPS and DNS on the internet.
   2. *The issuing core:* an order, step by step, against a provider; the
      deSEC client; ARI and the waits after a failure; a CI lab with Pebble
      and its DNS test server.
      - *Done 6 December 2026,* in `internal/issuer` and `internal/desec`.
        No process runs it yet; part 3 does.
      - One order runs at a time (`TestOneOrderRunsAtATime`). It takes only
        a P-256 request for the pages' name alone
        (`TestCheckRequestTakesOnlyARequestForThePagesName`) and refuses a
        token that can manage tokens before anything else is asked
        (`TestATokenWithTooMuchPowerOrdersNothing`).
      - It follows at most eight CNAMEs (`TestFollowStopsAfterEightCNAMEsOrACircle`)
        and asks the CA to check only once every name server holds the
        value (`TestVisibleWaitsForEveryNameServer`). It takes back only a
        chain that fits the request (`TestTheChainMustFitTheRequest`).
      - The value is noted before it is written and removed after every
        order. One a crash left goes before the next order
        (`TestLabRemovesTheRecordACrashLeft`,
        `TestAnOrderFirstRemovesWhatAnEarlierOrderLeft`).
      - The deSEC client adds and removes only its own value
        (`TestAddAndRemoveTouchOnlyTheirOwnValue`). It follows no redirect,
        and no error holds the token or deSEC's words
        (`TestNoErrorHoldsTheTokenOrDeSECsWords`).
      - Renewal follows the CA's ARI window. The CA is asked again between
        an hour and a day, and without its word renewal is at two thirds
        of the life (`TestRenewalFollowsTheCAsWindowAndFallsBackToTwoThirds`).
        After a failed order the next waits an hour, doubling to a day
        (`TestBackoffDoublesFromAnHourToADay`).
      - CI runs nine whole orders against Pebble v2.10.3 and its DNS test
        server, with a strict fake deSEC, and fails if one is skipped
        (`TestLabIssuesThroughAZoneAtDeSEC`,
        `TestLabIssuesThroughACNAMEIntoAZoneOfItsOwn`).
      - Of 112 deliberate breaks, the first runs caught 93. Five did not
        build, and were rewritten so they do. Fifteen went unseen, each a
        case the tests lacked, which they now hold. The cases included an
        answer to another DNS question, a circle of CNAMEs walked to its
        end, a 403 from deSEC, and a P-384 key signing with SHA-256. One
        showed that Pebble picks a profile at random when none is asked
        for, so the lab now reads the profile each order sends. All 112
        are caught now.
      - Fuzzing DNS answers found that a name's bytes beyond ASCII come
        through as they are. No such name is ever followed, asked or
        written, and `FuzzReadAnswer` now holds that, with the input it
        found kept.
      - `gosec` flagged the client's URL join. The client now puts its path
        below deSEC's API as it is, and refuses one that could leave it
        (`TestNoRequestLeavesTheAPI`).
      - Whether a deSEC token limited to one record set may still list its
        zones is not documented. Part 5 checks it.
   3. *The processes and root's steps,* in three parts, one at a time:
      1. `borte-certd` and its socket.
      2. `borted`'s side: the key, the request, the checks, the audit, and
         when to renew.
      3. The rest, in three parts of its own, one at a time: the units and
         both fences; root's steps, `borte certificate --lets-encrypt` with
         the DNS token and the agreement; and a VM run with Pebble.
      - *Part 1 done 7 December 2026,* in `cmd/borte-certd`,
        `internal/certd` and `internal/certwire`. No unit runs it yet; part
        3 does.
      - It admits only `borted`'s user, and a connection carries one
        request in its one form (`TestServeAnswersEachUserOnItsOwnSocketAlone`,
        `FuzzDecodeCertRequest`, `FuzzDecodeCertReply`). The verbs are when
        to renew, issue, the state, and the CA's subscriber agreement, which
        root reads before saying yes; ADR 0009 now names the fourth.
      - An order is for the pages' name from root's unit, never `borted`'s
        word, and stops when `borted` leaves or says anything more
        (`TestTheOrderStopsWhenBortedLeavesOrSaysMore`).
      - The DNS token comes only from systemd's credential. Without one,
        `borte-certd` still reads the agreement, and orders stop at the
        token with a reason of their own
        (`TestTheTokenComesOnlyFromSystemdsCredential`,
        `TestAnOrderWithoutATokenStopsAtTheToken`).
      - Only the agreement's address and the account's travel from the CA,
        each in printable ASCII, so a terminal or a page can show them
        (`TestValidTermsTakesOnlyWhatATerminalCanShow`).
      - Of 110 deliberate breaks, the first run caught 88. Seven did not
        build and were rewritten so they do, and three ran again after the
        Pebble lab failed for a moment. Of the twelve unseen, three changed
        nothing the code does and were dropped, one ran against the wrong
        package, and the rest were cases the tests lacked, which they now
        hold: a wait sent with a stage, terms a terminal cannot show, too
        long a chain, a state with no CA, and a connection still waiting
        when `borte-certd` stops. One was a real flaw: the strict JSON
        reader took `[]]`, and now refuses anything after the value but
        white space. A second run of 108 missed two in the lab, the
        account's address and a CA that names no agreement; each now has a
        unit test, and all 108 are caught.
      - *Part 2 done 8 December 2026,* in `internal/certclient`,
        `internal/renew` and `borted`. `borted` asks `borte-certd` only when
        root's unit names its socket; part 3 writes that unit.
      - Each order makes a new key in `borted`, and only a request for the
        pages' name leaves it
        (`TestTheRequestAsksForItsOneNameAloneWithANewKey`).
      - `borted` keeps what comes back only after the checks an uploaded
        certificate passes, and only when each certificate of the chain
        signed the one before it (`TestAChainBortedWouldNotTakeIsRefused`).
        The key is written first. A key left without its chain is refused
        at the next start, and `borted` then orders a certificate at once
        (`TestARenewedCertificateIsKeptAndReadBackAtStart`).
      - It renews at the time `borte-certd` gives and starts at most one
        order an hour. After failures it waits an hour, doubling to a day,
        and a failure from before a restart still counts
        (`TestFailuresWaitAnHourDoublingToADay`,
        `TestARestartAfterAFailureStillWaits`).
      - No order runs until root says yes to the agreement. `borted` keeps
        that yes in its store, and in part 3 only root's socket sets it
        (`TestNoOrderWithoutTheAgreement`).
      - Each new certificate, failure and refusal is in the audit log in
        plain words. Every sentence fits the log, even for the longest name
        (`TestEveryRecordFitsTheAuditLog`).
      - Of 57 deliberate breaks, the first run caught 50. Four did not
        build and were rewritten so they do. Of the three unseen, one
        changed nothing the code does and was dropped; the other two were
        cases the tests lacked, which they now hold: an agreement read with
        an error beside it, and the plain sentence kept for a certificate
        that holds a control character. All 56 are caught. The Linux-only
        parts, the client's check of who made the socket and the files
        `borted` writes, were not broken here; their tests run in CI.
      - *The units and both fences done 9 December 2026,* in
        `internal/install`, `internal/firewall`, `internal/inside` and
        `borte-netd`. `borte install` now writes `borte-certd`'s socket and
        unit; nothing asks it for a certificate until root's steps.
      - `borte-certd` runs as a user of its own with no capability, and
        systemd denies it every network inside, the tunnel's block and the
        ceiling's networks, each IPv4 one in its NAT64 form too, but the
        host's resolvers
        (`TestBorteCertdRunsWithNoCapabilityAndReachesNothingInside`). The
        installer's command line is one `borte-certd` takes as it is
        (`TestTheInstallersUnitsAreOnesBorteCertdTakes`).
      - Only its socket is enabled, root's and open to `borted`'s group
        alone, and `borted`'s unit never pulls `borte-certd` in
        (`TestEachOfBorteCertdsSocketsIsOneUsersAlone`,
        `TestBortedRunsWithNoPrivilegeInASandbox`).
      - `borte-netd`'s output chain lets `borte-certd`'s UID send DNS to
        its resolvers wherever they live, then nothing to the gateway, a
        network inside or the tunnel's block, then only TCP 443 and DNS on
        port 53. A kernel test sends from its UID to 39 addresses and ports
        and counts what leaves
        (`TestKernelLetsBorteCertdReachOnlyHTTPSAndDNSOnTheInternet`, CI).
        It needs no rule for replies, so it has none.
      - Both fences take one list of what is inside, with each IPv4 network
        again in its NAT64 form (`TestEveryNetworkInsideIsListed`,
        `TestEachIPv4NetworkComesAgainThroughNAT64`).
      - On the VM, systemd 255 starts a unit whose encrypted credential is
        missing, and the service then finds no file: so `borte-certd` starts
        without a token until root gives one, as part 1 expects.
      - Of 91 deliberate breaks of the list, the checks, the units and the
        command line, the first run caught 82. Five did not build and were
        rewritten so they do. The four unseen were cases the tests lacked,
        which they now hold. A bad resolver flag was refused only because
        the test changed both resolvers, so the check against one named
        twice hid the check of each. And `borte install` was not held to
        saying that `--certd` names another program's file. All 91 are
        caught.
      - Of 28 breaks of the output chain, run as root on the VM, 27 were
        caught. The one unseen was HTTPS over UDP, as QUIC sends it, which
        the kernel test now tries; all 28 are caught.
      - *Root's steps done 9 December 2026,* in `cmd/borte`, `borted`,
        `internal/rootwire`, `internal/renew` and `internal/install`.
        `sudo borte certificate --lets-encrypt` gets the pages' certificate;
        ADR 0009 now says how each step works.
      - Root's yes, the agreement and the order travel on root's socket in
        their one form each, and an order's stages reach root's terminal
        once each, in order, and for an order alone
        (`TestRequestsTravelInTheirOneForm`,
        `TestRepliesTravelInTheirVerbsOneForm`,
        `TestRootRefusesStagesOutOfPlace`).
      - `borted` keeps root's yes with its record in the audit log, or
        orders nothing (`TestRootsYesIsKeptWithItsRecord`,
        `TestRootsOrderWithoutAYesKeptOrdersNothing`). Root leaving or
        pressing Ctrl+C stops the order, and the yes stays
        (`TestRootLeavingStopsTheOrder`, `TestCtrlCStopsTheOrder`). One
        certificate request runs at a time, beside root's requests about
        admins, and `borted` stops only after it
        (`TestRootsCertificateRequestsRunBesideItsOthers`).
      - Root types the DNS token with the echo off, and the echo is on
        again whatever happens (`TestTheTokenIsReadWithNoEcho`). The token
        reaches `systemd-creds` on standard input alone, never as an
        argument or in the environment, and is encrypted under
        `borte-certd`'s credential name
        (`TestTheSecretReachesSystemdCredsOnStandardInputAlone`). On the
        VM, systemd 255 gave a credential encrypted this way to a unit
        that loads it by that name, and refused it under another name.
      - `--staging` changes only the CA, through a drop-in that sets the
        directory variable of `borte-certd`'s unit
        (`TestTheStagingDropInSetsOnlyTheCA`,
        `TestKernelTheCAIsChosenByTheStagingDropInAlone`).
      - Root's own certificate is put in place only after `borte-certd` is
        off and stopped and `borted` has forgotten root's yes, so no order
        replaces it (`TestRootsOwnCertificateWaitsUntilNoOrderCanReplaceIt`,
        `TestRootsOwnCertificateForgetsTheYes`).
      - Root's command does not look up where the challenge record's zone
        lives, as ADR 0009 first said; it prints both routes. That lookup
        would be a DNS query from root's terminal that tells nothing the
        two short texts do not.
      - Of 74 deliberate breaks of the code every platform builds, the
        first run caught 61. Eleven did not build and were rewritten so
        they do; two of those changed nothing the code does, because a
        check beside them refuses the same reply, and were dropped. The two
        unseen were cases the tests lacked, which they now hold: a
        certificate that came but could not be written, said in plain
        words, and a staging drop-in without its `[Service]` section. All
        72 are caught.
      - Of 42 breaks of the Linux-only code, run as root on the VM, the
        first run caught 39. Two did not build and were rewritten so they
        do. The one unseen was `borted` not waiting for a running order
        before it stops: the fake `borte-certd` ended a stopped order at
        once, so `borted` was never caught out. It now takes a moment, as
        the real one does while it removes its record. All 42 are caught.
      - The order of the steps that put root's own certificate in place is
        held by a unit test with systemd and `borted` faked. The VM run
        with Pebble ran them for real.
      - *The VM run with a lab CA done 9 December 2026.* On the VM, a
        network namespace of its own at TEST-NET addresses holds Pebble
        2.10.3, a name server for the zone `borte.test` and a fake deSEC
        that writes into it. The host's resolver sends `borte.test` there,
        and a drop-in points `borte-certd` at Pebble and the fake deSEC,
        trusting the lab's CA alone. Root's command ran on a terminal, as
        root types it. The lab kit is not part of Borte.
      - With the real units, root's command got a certificate from Pebble
        in under a second. The pages served it at once, and the SHA-256 a
        device saw was the one root's terminal showed. A token deSEC
        refused was said in plain words, and Enter kept a token given
        before. Ctrl+C while the order waited for the record stopped it,
        and the fake deSEC saw the record removed. Root's own certificate
        then turned `borte-certd` off and forgot root's yes. The token was
        in neither the journal nor anything root's terminal showed.
      - From `borte-certd`'s own cgroup and user, a probe reached Pebble and
        the fake deSEC on 443, the zone's name server on 53 and the host's
        resolver, and nothing else: not Pebble's management port, not port
        80, not the gate's own addresses, the pages or their DNS, not a host
        behind the gate and not the VM's own network. `systemd-analyze
        security` rates `borte-certd` 1.2.
      - The run found two faults, both fixed in this part:
        - Root's yes held for an agreement, not for a CA. Let's Encrypt's
          staging service names the same agreement as Let's Encrypt, so a
          staging drop-in left behind would have had the next renewal bring
          a certificate browsers do not trust, under the yes to Let's
          Encrypt. Now the yes is the CA and its agreement, kept together
          and carried by every order, and `borte-certd` refuses an order
          for another CA before anything else
          (`TestAnOrderRunsOnlyOnTheCARootSaidYesTo`,
          `TestTheYesKeptIsOnlyOneRootCouldGive`,
          `TestRootsOrderWithoutAYesKeptOrdersNothing`). `borte-certd`'s
          wire form is version 2 for it. On the VM, with `borte-certd`
          moved to another directory, `borted`'s own order was refused at
          "Checking the request", deSEC was not asked, and root's yes again
          brought a certificate.
        - Root's command changed things before root's yes: after a
          certificate of root's own, typing no left `borte-certd`'s socket
          on, and `--staging` left its drop-in when root said no or the
          agreement could not be read. Now nothing stays changed until
          root's order goes to `borted`
          (`TestKernelRootsStepPutsTheCAAndTheSocketBackUnlessItOrders`,
          `TestKernelAStepThatFailsPutsTheCAAndTheSocketBack`). On the VM, no
          after root's own certificate left the socket off, and `--staging`
          with an agreement that could not be read left no drop-in.
      - Of 34 deliberate breaks of the code every platform builds, the
        first run caught 33. The unseen one took the newest reason out of
        those `borte-certd`'s wire carries: no test sent that failure
        across it, and one now does. All 34 are caught.
      - Of 22 breaks of the Linux-only code, run as root on the VM, 21 are
        caught. Three first did not build, because they left a value
        unused, and were rewritten so they do. Reading `install.Write` for
        them showed a drop-in root wrote without its last line's end could
        not be put back, since `install.Write` writes only whole lines; it
        now gets one, and a break of that is caught. The one unseen leaves
        out putting the drop-in back when choosing the CA failed. That
        matters only when `install.Write` has renamed its file into place
        and the directory then will not sync, which no test can bring
        about; the put-back stays, on the safe side.
      - All the changed packages' Linux tests pass on the VM as root and as
        `nobody`.
   4. *The gate's page:* the certificate card from its approved design,
      "Renew now", and the `CAA` record offered. It comes in two parts: 4a,
      the card, and 4b, "Renew now".
      - *The card done 9 December 2026* (part 4a), in `internal/pages`,
        `internal/renew` and `borted`. ADR 0009 now says what it shows.
      - It says where the certificate came from: the CA by the issuer's
        own name when that is short plain text, and "put in place by
        root" unless it is Borte's own. Whatever a certificate, its CA or
        `borted` says reaches the page as text
        (`TestTheCertificateCardEscapesWhatItShows`).
      - A certificate is Borte's own only when it is the last one `borted`
        got and put in place. The store keeps its SHA-256 alone, noted only
        once it serves, and a note that fails leaves it serving
        (`TestOursIsTheLastCertificateBorteGot`,
        `TestKeptNotesOnlyACertificateInPlace`).
      - It says what comes next: the day of the next try, an order running
        with its step, or the last try's failure with when Borte tries
        again. `borted` keeps this in memory and learns how the last order
        ended from `borte-certd` when it starts; an order `borted` stopped
        counts as none (`TestThePictureSaysHowOrdersEnded`,
        `TestThePictureFollowsTheOrderRunning`). None of it shows unless
        root's yes is kept (`TestTheCardSaysWhatBortedKnows`).
      - It warns only where a person is needed: once a try fails, or when
        root's own certificate has thirty days or less; urgently at
        fourteen days when the certificate is root's or a try failed, and
        once it has ended. The menu marks the gate on every page while it
        warns (`TestTheCardWarnsOnlyWhereItSays`,
        `TestTheCertificateCardSaysWhereItCameFromAndWhatComesNext`).
      - The `CAA` record is offered only for Let's Encrypt's production
        service, while root's yes names it, and only for an account a
        quoted record carries as it is
        (`TestCAAOnlyNamesAnAccountAtLetsEncryptItself`).
      - Of 71 deliberate breaks, the first run caught 65. Five did not
        build and were rewritten so they do; one of those changed nothing,
        because `renew.Agreed` gives no yes with its error, and was dropped.
        The one unseen offered a `CAA` record for `borte-certd`'s account
        while root's yes named another CA; a test now holds it. All 70 are
        caught.
      - On the VM, with `borted` from this branch and the Pebble lab, the
        card was read as an admin's device gets it:
        - root's own lab certificate, three days from its end: "put in
          place by root", urgent, and the gate marked in the menu on the
          People page;
        - root's `--lets-encrypt` with a token the fake deSEC refused: the
          card said the try had failed, at which step and why, and when
          Borte tries again, beside root's certificate;
        - with the right token: Borte's own certificate from Pebble, its
          key made on the server, no warning and no mark, and the SHA-256
          on the card was the one a device saw.
        - The token was not in the journal, and the changed packages'
          Linux tests pass as root and as `nobody`.
      - Seen there: for up to an hour after a new certificate, the card
        names no day for the next try, because the loop asks `borte-certd`
        at its next step. It still says Borte renews it when the CA
        suggests, which holds. Part 4b looks at this with "Renew now".
      - *Renew now done 9 December 2026* (part 4b), in `internal/renew`,
        `internal/pages`, `borted` and the pages' script. ADR 0009 says its
        limits.
      - Any signed-in admin may press it, with no fresh code. It orders
        under root's yes only while one is kept and no order runs, fifteen
        minutes after the last try and a week after the last certificate
        Borte got, ending on a whole minute, the time the card names. That
        last one counts from the certificate in use when it is Borte's,
        from `borte-certd`'s last order when `borted` starts, and from any
        certificate the CA gave since, even one `borted` could not keep.
        Root's own order is not held to these
        (`TestRenewNowKeepsLetsEncryptsLimitsClear`).
      - Its audit record is written before the order starts, while no other
        can start, and a refusal records nothing. The order runs in
        `borted`, not in the request, and `borted` stops only once it has
        ended (`TestRenewNowStartsAnOrderOnlyOnceRecorded`,
        `TestRenewNowRunsOnBortedsOwnContext`,
        `TestRenewNowIsRecordedBeforeBorteOrders`,
        `TestRenewNowReachesTheRenewer`).
      - The card shows the button only while no order runs. Until it may
        start, the button is off, says why and from when, and turns on by
        itself then. While an order runs, the page asks again every two
        seconds and loads anew when the step changes or the order ends; the
        script writes no HTML of its own
        (`TestTheCertificateCardSaysWhereItCameFromAndWhatComesNext`,
        `TestThePagesNeedNoInlineStyleOrScriptAndNoHTMLSink`).
      - After a new certificate, the card names the next try at two thirds
        of its life until the loop asks `borte-certd`, which closes the
        hour seen in part 4a (`TestThePictureSaysHowOrdersEnded`).
      - The audit page now names every action `borted` records; Renew now's
        had no word of its own at first
        (`TestEveryActionBorteRecordsHasItsWord`). `issuer.MayRenewNow`,
        an older ten-minute rule nothing called, is gone.
      - Renew now asked once `borted` has begun to stop is refused before
        anything is written, so `borted` never stops with one of its orders
        about to start; a refusal leaves nothing for it to wait for
        (`TestRenewNowRunsOnBortedsOwnContext`).
      - Of 46 deliberate breaks, the first run caught all 46. Eight more were
        caught too: the refusal while `borted` stops, the whole minute, and
        the next try left out while an order runs. The pages' script has no tests of its own beyond the
        sinks it may not use, so it was checked in a browser: the order
        followed step by step, both waits, a refusal's words, a session
        that ended, and a phone's width.
      - On the VM, with `borted` from this branch, the Pebble lab and the
        requests an admin's page sends from her device:
        - Borte's own certificate from earlier that day: the button off
          until a week after it began, said so, and Renew now refused with
          the same time.
        - Root's order stopped with Ctrl+C, then `borted` restarted: the
          card waited fifteen minutes after that try, and Renew now was
          refused until then.
        - Fifteen minutes on, Renew now started the order in `borted`, the
          card showed it running with no button, and a second press was
          refused. The admin's record came before Borte's record of the new
          certificate, which the device then saw; the week began again.
        - Root's own certificate: no button, and Renew now said renewals
          are off. Root's `--lets-encrypt` then got a certificate seven
          seconds after the last, as root's order is not held to the week.
        - The token was not in the journal, and the changed packages'
          Linux tests pass as root and as `nobody`. Once, with the final
          build just installed, the pages' tests failed as `nobody` in
          shuffled order; 23 runs after it passed, and that run's output
          was not kept, so the cause is not known.
      - Seen there: while an order ran after a failed try, the card still
        said when Borte would try again. It now leaves that out while an
        order runs.
   5. *Live:* Let's Encrypt's staging service, then production, with the
      owner's test domain, as part of the first test on a live server.
      - *The install guide done 9 December 2026:* `docs/INSTALL.md`, which
        the live test follows as any user would. There was none before.
        It was checked from scratch on the VM: a fresh clone built as it
        says, Borte removed and installed with its commands, the
        certificate with Pebble and the fake deSEC standing in for Let's
        Encrypt and deSEC, the first admin, and the pages opened from the
        phone's namespace by the name Borte's DNS gave. From the internet
        side the pages did not answer, and only the WireGuard port listened
        outside the tunnel.
      - *The plan for the live test.* The owner brings what only the owner
        has: a new server with a public address (Ubuntu 24.04), the
        provider's firewall passing only the WireGuard port and SSH from
        the owner's own address; a name under `denyfirst.dev`, whose zone
        is at deSEC, with its own `CAA` records allowing Let's Encrypt by
        `dns-01` and no wildcard, since the domain's own record names
        another account; a
        deSEC token made as the guide says, typed by the owner on the
        server alone; and a phone with the WireGuard and authenticator
        apps.
      - It checks: the guide followed word for word; Let's Encrypt's
        staging service, then production; the phone's browser trusting the
        pages; the narrower `CAA` record the gate's page offers, then put in
        place; Renew now waiting its week; the token in no log; and from
        another network, the server answering on the WireGuard port alone.
      - *Read in deSEC's source, 9 December 2026,* since its docs leave
        these out. deSEC's web pages make only tokens that can write every
        record: policies exist only in its API. So the guide makes the
        token through the API, from the admin's own computer, with a
        helper token deleted at the end; `auto_policy` gives the token a
        default policy that may not write from its first moment. A token
        restricted by policy may still list its zone with `owns_qname`:
        deSEC narrows that list only for its "override" tokens. Policies
        hold for bulk writes too, which `borte-certd` uses. A token may read
        its own policies, given its `id`.
      - *A token wider than the record is refused, done 10 December
        2026.* Root gives the token's ID with the token, and they are kept
        together as one credential. Once the zone is found, before anything
        is written or noted, `borte-certd` reads the token's own policies:
        the default must not write, and every policy that writes must name
        that zone, the record's name and `TXT`. A token without policies,
        all deSEC's web pages make, is refused, and so is an ID that is not
        the token's. `borte certificate` now points at the install guide
        rather than the web pages, and reads the ID with the echo off too,
        so a token pasted there does not show. Each prompt now shows only
        once the echo is off: the VM run caught a token sent the instant
        its prompt appeared showing on the screen, which the old order
        allowed. A token kept that cannot be read no longer stops
        `borte-certd`: stopping left root no way back, since root's command
        reads the CA's agreement through it. It is not used, and every
        order stops at the token, saying to give it again. Two reasons are
        new on the wire, so `borted` and `borte-certd` go together.
        - Tests: `TestNarrowTakesOnlyATokenThatMayWriteTheRecordAlone`
          (seventeen policy sets), `TestNarrowFollowsTheCNAMERoute`,
          `TestNarrowRefusesAnIDThatIsNotTheTokens`,
          `TestNarrowTrustsNoAnswerItCannotRead`,
          `TestNarrowSendsNothingForANameOutsideTheZone`,
          `TestTheFakeWritesOnlyWhereThePoliciesLet`,
          `TestAnIDGoesIntoAPathOnlyAsAUUID`,
          `TestTheCredentialHoldsTheIDAndTheToken`,
          `TestLabRefusesATokenThatMayWriteMoreThanTheRecord`,
          `TestAnOrderWithATokenThatCannotBeReadStopsAtTheToken`,
          `TestTheTokenComesOnlyFromSystemdsCredential` and
          `TestTheTokenIsReadWithNoEcho`. Two more held the questions for the
          ID and the token, which ADR 0021 replaced. The fake deSEC now holds
          writes to the token's policies, ranked as deSEC ranks them.
        - Breaks: 40, each caught, the Linux-only ones on the VM.
        - VM run with the real programs and the lab's deSEC: the old
          credential not used while `borte-certd` stayed up; a narrow token
          issued; no policies, a default that writes, the whole zone and
          another record each refused with nothing written; another ID
          refused; the token and its ID on no screen and in no journal.
          The Pebble lab's ten orders, and the Linux tests, pass there.
      - *The first live order, 10 December 2026,* on a new Debian 13
        server, with the name under `denyfirst.dev`, its own `CAA` records
        and a token made as the guide says. `borte install` worked on
        Debian unchanged, taking the host's resolvers straight from
        `/etc/resolv.conf`. The staging order then failed at "Let's
        Encrypt is checking the record". `borte-certd` had seen the record
        on both of deSEC's name servers and told Let's Encrypt at once.
        Borte does not see Let's Encrypt's own words, but the cause fits.
        deSEC's name servers are anycast, so `borte-certd` sees only the
        copy nearest the server. deSEC's users measure up to about three
        minutes before some copies have a change, and deSEC gives no sign
        that all have it. Let's Encrypt looks from five places, and every
        order writes a new value, so a retry meets the same race.
        - The fix: once every name server answers, `borte-certd` waits five
          minutes more before telling the CA. That also outlasts the five
          minutes for which deSEC's zones let a resolver keep an earlier
          try's "no such name". The step now says it takes a few minutes.
        - Tests: `TestTheCAIsToldOnlyOnceTheCopiesOutOfSightHadTimeToCatchUp`
          and `TestLabIssuesThroughAZoneAtDeSEC`.
        - Breaks: 7, each caught.
        - The next live order shows whether this was all.
      - *The live test, done 10–11 December 2026,* on that Debian 13
        server, with the owner following the install guide.
        - **The certificate.** With the fix above, Let's Encrypt's staging
          service issued, then its production service. The computer's
          browser opens the pages under that certificate with no warning.
        - **The first admins.** Root added the owner as the first admin,
          on the phone (Android), then a second admin device, the owner's
          computer. Each joined the tunnel and signed in with its
          authenticator code.
        - **From the internet.** From another network, every TCP port of
          the server was tried. None of Borte's answered. Only the shell's
          own port answered, which the provider's firewall passes from the
          owner's address alone.
        - **The token.** Searched for on the server, the deSEC token was in
          no log.
        - **`CAA`.** The gate's page offered the narrower record, naming
          Borte's own account at Let's Encrypt. The owner put it in place
          at deSEC. Both of deSEC's name servers then served it letter for
          letter as the page gave it, and the domain's own record was
          unchanged.
        - **Renew now** waited its week: closed, saying when it opens, a
          week after the certificate.
        - **Who can reach what, 11 December 2026.** For the test, a
          throwaway place inside the ceiling ran on the server in its own
          network namespace, answering on two addresses and two ports. It
          was removed after the test. The owner's computer, an admin's
          device with no person, was tried at each step:
          - before any grant, it reached nothing;
          - a place on a port outside the ceiling was refused, and the
            audit log said so;
          - with a place, a group opening it and a person in the group, it
            still reached nothing until it was given to that person;
          - given to them, it reached the place in 0.27 seconds. The other
            address inside the ceiling, and the port outside it, stayed
            shut;
          - taking the person out of the group cut a connection held open
            to the place within two seconds, and no new one opened;
          - removing the person, the group and the place, each asked first,
            left the device as it was. Every step was in the audit log, and
            its chain was whole.
        - **What the owner asked for, or saw, during it** is fixed above, in
          step 1:
          - the page's sides;
          - the menu's foot;
          - the card for a device that is no admin's;
          - the audit log's words for a device found;
          - last contact kept across restarts;
          - sessions kept across a restart of `borte-netd`;
          - asking before a device is removed;
          - an admin's device called by its admin.

          One more is fixed here. In the dialog that makes or changes a
          group, a place's address and ports were cut with "…". They now
          wrap, the ports as one, so "TCP 443" never splits:
          `TestThePeoplePageListsPeopleAndGroups` and
          `TestParseWhereReadsWhatPeopleType`. Of 3 deliberate breaks, tests
          caught all 3.
      - *Fixed 11 December 2026,* found in the lab VM's log after the live
        test: Borte never renewed a certificate on its own.
        - **The problem.** Every hour `borted` asks `borte-certd` when to
          renew the certificate in use. The wire carries whole seconds
          alone, but the answer's times came from the clock, from a time
          picked in the CA's window, or from two thirds of a life that ends a
          second short of whole days, as Let's Encrypt's do (45 days less a
          second under the `tlsserver` profile), and none was whole. The answer
          was refused before it was sent, `borted` logged "borte-certd did
          not say when to renew", and it ordered nothing. A first order and
          "Renew now" do not ask, so both worked: the live gate got its
          certificate, which would have expired on 24 January 2027.
        - **The fix.** The issuer's answer is in whole seconds: the renewal
          rounded down, never later than chosen, and the next question to
          the CA rounded up, never before the CA said. `borte-certd` rounds
          it again where it writes the answer, whatever answers for the
          issuer.
        - **Tests.** `TestRenewalIsInWholeSecondsWhenNothingElseIs`, with a
          clock in parts of a second and the live certificate's life;
          `TestWholeRoundsTheRenewalDownAndTheNextQuestionUp`;
          `TestWhenAnswersARenewalInPartsOfASecondInWholeSeconds`. The old
          tests' clocks were whole seconds, which hid it. Of 6 deliberate
          breaks, tests caught all 6.
        - **On the VM.** Its log held the refusal 36 times since 9 December,
          at each start of `borted` and every hour after. With the fix, a
          restart and the minute after it log none.
        - **The gate's page now says it.** The card said "Renews on its own"
          all the while, which is how this stayed hidden. Now, while
          `borte-certd` does not say when to renew, the card turns to a
          warning: a "Not renewing" chip in place of "Renews on its own",
          and "Borte cannot renew it: borte-certd does not say when it is
          due; see: journalctl -u borte-certd", with when Borte asks again.
          The menu marks the gate's page. Renew now stays, since an admin's
          order does not ask. A new certificate, an answer, or root taking
          back the yes ends the warning. A try that failed still says
          "Renews on its own", since Borte tries again. The same chip shows
          when `borted` runs without `borte-certd`.
          `TestTheGatesPageHearsWhenBorteCertdDoesNotSayWhen`,
          `TestANewCertificateOrNoYesEndsTheSilence`,
          `TestTheCardSaysWhatBortedKnows` and
          `TestTheCertificateCardSaysWhereItCameFromAndWhatComesNext`. Of 11
          deliberate breaks, tests caught all 11.
9. **The exit suite:** IDOR, mass assignment and secrets in answers for
   every endpoint; CSP, cookie, `Host` and CSRF tests; and a lab test that a
   revoked device's admin session ends.
   - *Done 5 December 2026.*
     - Every route of the admin pages is made by one of three functions,
       which set its access and wrap it in that access's checks: open (the
       pages' files, the sign-in page, signing in), a page that needs a
       session from its device, or a change that needs these pages' origin,
       JSON, a session and its CSRF token. The pages lost their own copies
       of the session check, so a page cannot forget it.
     - The suite walks the same routes, 29 of them, and fails on one it does
       not list. It calls every page without a session, with a made-up
       token, from another device, once its device left the set or its
       admin was removed, and after fifteen idle minutes; every change in
       24 ways these pages never send one; every change with a field it does
       not take, such as `admin`; every field that names an object with
       another kind's ID, an admin's, one no object holds, or none; and
       every route for another `Host`, a connection for another name, or
       no TLS. Each is refused, and nothing changes but a refusal in the
       audit log.
     - It reads every answer of every route, refusals included, for a
       sign-in key, a recovery code, the sealing key, a preshared key, a
       session's token or a CSRF token in any form, for the pages' headers,
       for its cookies and for its JSON's shape, and the log for the same
       secrets. The script sets only the theme's cookie.
     - It found one gap: signing out read no body, so it took any field.
       It now takes an empty object, as the page sends.
     - Of 41 deliberate breaks of what the suite guards, the suite alone
       caught all 41. The first run missed one, which changed nothing the
       code does; it was replaced by one that does.
     - On the test VM, with `borted` from this code and two admins signed
       in, Nərmin on her admin device and Kamran on his:
       - root revoked Nərmin's admin device from the terminal in 0.02 s; it
         reached nothing at once, and her session was over 17 s later, at
         `borted`'s next read of `borte-netd`'s devices, as Kamran's gate
         page showed. Her cookie, sent from Kamran's device afterwards,
         found no session left, so no "session moved" record was written;
       - root added Nərmin again, and Kamran revoked her new admin device
         from the Devices page: her session ended at once, and the device
         reached nothing. Kamran's gate page went on saying her device was
         in the admin-device set until `borted`'s next read, up to 30 s;
       - `borted` logged no secret, `systemd-analyze security` still rates
         it 0.2, SAFE, and the suite passed as `nobody`, in shuffled order.
   - *Its two VM findings fixed, 5 December 2026:*
     - A device the pages revoke now leaves `borted`'s admin-device set at
       once, not at its next read of `borte-netd`'s devices. The gate's
       page, root's admin list and the resolver say so straight away. A read
       that began before the revocation leaves the device out too. Of two
       reads that overlap (root's socket reads after its changes), the set
       is the one that began later, so an earlier read cannot undo it.
     - The audit log names an admin device as its admin's, by address and
       key: "Kamran Q. removed the device 10.229.120.9 (Nərmin Ə.'s admin
       device)." rather than "…, which no one held." So do a device's end,
       and a device gone from `borte-netd` after root revoked it.
     - Of 23 deliberate breaks, the tests caught all 23. The first run
       missed one, an admin device known by its address alone, and a test
       now holds it: an address back from its day in quarantine, under
       another key, is no admin's.
     - On the test VM, Kamran revoked Nərmin's admin device from the Devices
       page. 0.23 s after the click, his gate page and root's admin list
       said it was out of the admin-device set, and they still said so
       after `borted`'s next read. Root then revoked her next admin device
       from the terminal: at the next read, the audit log said it had been
       hers. `borted` logged no secret, and the tests passed as `nobody`.
   - *`borte admin remove` says what became of the device, 6 December 2026:*
     - Seen in that check: removing an admin whose device was already
       revoked still said the device "stays enrolled" and offered
       `borte device revoke`. `borted` now tells root, by the device's
       address and key, whether it left the admin-device set, was out of it
       already, was revoked, or was gone already. The command and the audit
       log say so, and the revoke hint comes only with a device that stays
       enrolled.
     - Of 26 deliberate breaks, the tests caught all 26.
     - On the test VM, root removed five throwaway admins: one whose device
       left the set, one whose device root had revoked from the terminal,
       one whose device Kamran had just revoked from the Devices page, and
       two with `--revoke`, one of them already revoked. Each command and
       audit sentence said what had happened. `borted` logged no secret, and
       the tests passed as `nobody`.

## Phase 1 — done 1 December 2026

Begun 30 November 2026. Done in Phase 1:

- The ceiling file (`internal/ceiling`): its strict format, the addresses it
  can never hold, the coverage check `borte-netd` will run on every request,
  and the ownership and mode checks on the file and the directories above it.
  The rows it holds are in [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md).
- CI fuzzes every parser for 30 seconds on each run.
- The message format of `borte-netd`'s two sockets (`internal/netwire`):
  one bounded binary form per verb, replies that carry a secret only where
  the verb needs one, and a proxy question that cannot tell an unknown place
  from a refused one. Writing it found a wording error, now corrected: a
  device's preshared key does reach `borted` once, inside its QR code
  ([ADR 0003](adr/0003-device-keys-and-enrolment.md)).
- The socket server (`internal/netd`, `internal/activation`): systemd
  creates both sockets as root and hands them over by name; each admits only
  its one peer UID by `SO_PEERCRED`; a verb on the wrong socket, a malformed
  or oversized message or a passed file descriptor ends the connection;
  connections are bounded per socket. The first dependency arrived with it,
  `golang.org/x/sys` ([third-party](third-party/README.md)).
- The decision engine behind the sockets (`netd.Engine`): every request
  checked against the tunnel block, the ceiling and what is enrolled, turned
  into kernel changes, and committed only after the kernel took them;
  revocation in four steps with a day's quarantine; expiry by `Sweep`;
  "Everyone out" on key rotation; the proxy's question answered from the
  same state. A fuzz test drives random scripts of requests, clock steps and
  sweeps and checks the ceiling, the tunnel and the lock after every step.
  The `Grant` message gained `NeedsUnlock`, for places that open only after
  an unlock (ADR 0004); web places always need one.
- The `inet borte` table (`internal/firewall`), programmed over netlink with
  `google/nftables`: device-to-device drop, the grant sets with kernel
  timeouts, the locked and unlocked sets, tunnel listeners only through
  `wg0`, spoofed tunnel addresses dropped, and the proxy's output rule that
  drops every address of the gateway itself (`fib daddr type local`).
  CI builds it in a fresh network namespace and checks that the kernel takes
  the table and its changes and ends grants by timeout on its own. The
  engine now refuses grants across address families and replaces an unlock
  window instead of adding beside it.
- Kernel WireGuard over netlink (`internal/wireguard`): the `wg0` link, its
  MTU and exactly the gateway's addresses, the server key in a file only
  `borte-netd` can read and replaced by one rename, peers with one address
  and a preshared key, and a revoked device's conntrack entries deleted.
  `internal/kernel` joins it with the firewall in revocation order: peer,
  allow sets, connections. A CI test drives the real engine against the real
  kernel and reads back that a revoked device's peer, set elements and
  connections are gone. The weekly version check now understands Go
  pseudo-versions, because `wgctrl` has never been tagged.
- `borte-netd` keeps its state and restarts into it (`netd.Snapshot`,
  `internal/privfile`): saved before every kernel change and put back if the
  kernel refuses, so a restart never undoes a revocation; restored against
  today's ceiling, tunnel and clock, so a narrower ceiling takes effect at
  the next start; a damaged file stops it. `cmd/borte-netd` joins the
  ceiling, the firewall, the tunnel, the engine and the sockets, sweeps
  every second and refuses to run as root. Fuzzing the restart found that a
  shorter enrolment left an open unlock window longer; it now shortens it.
- A device's configuration and its QR code (`internal/wgconf`,
  `internal/qrcode`): the configuration is written from checked values only,
  so no value can add a line; the family's QR encoder from Keybash now
  reaches version 20 at levels L and M (a typical configuration is about 330
  bytes, past Keybash's 213), still drawing Keybash's codes module for
  module, and a terminal can show it black on white.
- The installation's plan (`internal/install`): the system users, the
  ceiling, `borte-netd`'s two socket units and its service with
  `CAP_NET_ADMIN` alone in a systemd sandbox, forwarding and the WireGuard
  module, every file with its owner and mode, and a random tunnel block
  clear of the host's networks. Nothing is written yet.
- Root's command line, `borte` (`cmd/borte`, `internal/devices`):
  - `borte install` creates the users, writes each file of the plan private to
    root, then hands it to its owner and mode and renames it into place, and
    starts `borte-netd`.
  - `borte-netd` now tells systemd it is ready only once its firewall is in
    the kernel (`Type=notify`). Forwarding is turned on by a unit ordered
    after it, so it never runs ahead of the firewall at boot.
  - On a host that forwarded nothing before, the firewall now drops all other
    forwarded traffic. Turning forwarding on for devices no longer makes the
    host a router between its other networks. Writing the installer found
    this gap.
  - `borte device add` draws a new device's QR code on the terminal only,
    once and for two minutes. Ctrl+C removes the device again.
  - `borte device add --public-key` enrols a device whose owner made the key,
    without any secret moving. `borte device list` and `borte device revoke`
    complete the set.
  - `borte-netd` refuses root. The CLI therefore asks through a child that
    holds `borted`'s UID alone and cannot be traced; the child never sees a
    device's private key.
  - The tunnel block is now also refused in ranges the ceiling refuses, such
    as link-local.
  - CI checks the installer's file writing and the relay as root.
  - Run on a test VM (Ubuntu 24.04.5, systemd 255, kernel 6.8):
    - The install took under two seconds.
    - Each refusal said which answer to fix.
    - A failing `borte-netd` was reported, and no settings were written, so
      the install can be run again.
    - A QR code was read back by an independent decoder (zbar), and a device
      in its own network namespace completed a handshake with the preshared
      key. A device enrolled by its public key connected too. Ctrl+C removed
      a device, and the two-minute limit cleared the screen.
    - After revocation the device got no new handshake, and its address was
      held for a day.
    - After a reboot, forwarding stayed off until `borte-netd`'s firewall was
      in place (57 ms later), and the device reconnected.
  - The VM run found two faults, now fixed:
    - The kernel takes the forwarding setting only from a holder of
      `CAP_NET_ADMIN`, so the forwarding unit now runs as a passing user
      with that one capability.
    - systemd 255's `enable --now` reports success even when a unit fails,
      so the installer now starts the units apart and checks each one.
  - `borte-netd`'s sandbox was tightened on the VM: no internet sockets, no
    privileged or resource system calls, `/proc` limited to itself. The
    `systemd-analyze security` exposure went from 2.0 to 1.1.

- The network-namespace lab (`internal/lab`) proves the Phase 1 exit with
  real packets. Each test builds its own namespaces: the gate with the real
  engine, firewall and kernel WireGuard, two devices with kernel WireGuard,
  the network behind the gate, and a stranger on the internet. CI runs it as
  root with the other kernel tests; on the test VM it takes 18 seconds.
  - A scan of all 65,535 TCP and UDP ports of the gate's public address and
    of the tunnel's three addresses gets no answer from Borte, not even a
    reset. The host's own open ports do show, so the scan is not blind. A key
    the gate does not know gets no handshake.
  - Devices cannot reach each other, in either direction.
  - A device reaches exactly its grants. Even when it routes everything into
    its tunnel, it reaches on the gate only DNS, the unlock page and the web
    places: not the admin page, not the host's services, not loopback; and
    through the gate neither a metadata endpoint nor the internet.
  - Revocation took about 20 ms on the test VM. An open session stopped in
    both directions, and the gate refused the key's next handshake.
  - A tunnel address sent from another interface is dropped, and inside the
    tunnel a device cannot use another device's address.
  - On a host that forwarded nothing before, the stranger and the network
    behind cannot reach each other through the gate.
  - Each test runs where Borte's own rule is the only wall: forwarding and
    loopback routing are on and the reverse-path filter is off.
  - Sixteen deliberate breaks of the firewall, WireGuard and the engine were
    each caught, and the lab passed again once each was restored.
- CI's kernel step looked only in `internal/`, so the relay's root test in
  `cmd/borte` had not run there. It runs now.

Left for Phase 2:

- Devices enrolled by root's CLI are known to `borte-netd` alone. Settled in
  ADR 0007: `borted` adopts them on its first start, and root's CLI asks
  `borted` from then on.
- A grant replaces the device's earlier grant for the same protocol and
  network; it does not add to it. The lab found this. Settled in ADR 0007:
  `borted` always sends the whole list of ports.
- Promised rows that name Phase 1 but need later parts: a compromised
  `borted` on the real socket (Phase 2), expiry with `borted` stopped (Phase
  3), `borte-proxy`'s output rule with real packets (Phase 4), user text kept
  out of configuration (Phase 2), and log scans (every phase).

Docker's `FORWARD` policy is `DROP`, which drops devices' traffic on a host that
also runs Docker. Tried on 27 December 2026 with that policy, though without
Docker itself: "Direct" places do not open, web places do.
[INSTALL.md](INSTALL.md) asks for a server without Docker.

## Phase 0 — done 30 November 2026

- The plan, the threat model and ADRs 0001–0006.
- The repository's rules, signed commits, CI gates and the weekly version
  check.
- The name, colour and tab icon ([brand.md](brand.md)).

Still open from Phase 0:

- The tab icon's `b` is Schibsted Grotesk's `p` mirrored top to bottom, as an
  interim; it is replaced by the font's own `b` outline once a glyph tool
  exists.
- Trademark and domain checks for "borte".
- The default unlock window and which places need unlocking by default.
