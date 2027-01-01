# Installing Borte

Borte is not released yet. Install it to try it, on a server with nothing
sensitive behind it.

## What you need

- **A Linux server with systemd,** reached from the internet at a fixed
  address or name. Borte is tested on Ubuntu 24.04 and Debian 13, on x86-64.
  It needs the kernel's WireGuard module, which both have.
- **One UDP port open to the internet,** 51820 unless you choose another.
  Open nothing else for Borte at your provider's firewall. How you reach the
  server's shell is yours to keep narrow, for example your provider's
  console, or SSH allowed only from your own address.
- **No Docker on that server.** Docker drops what a server forwards for others,
  so "Direct" places would not open, while web places do.
- **What you open through Borte stands on other machines.** A program on the
  gate's own server cannot be a place: Borte lets devices reach nothing of that
  server but itself.
- **A computer with Go 1.27.5** to build Borte, until it has a release.
- **A name for the pages,** in a domain you control, such as
  `gate.example.org`. Devices find it through Borte inside the tunnel, so it
  needs no address record on the internet.
- **For a certificate browsers trust,** a way to write one DNS record of that
  domain. Borte gets the certificate from Let's Encrypt, which looks for that
  record. [Two ways](#4-the-pages-certificate): Borte writes it, through a free
  account at [deSEC](https://desec.io), or you write it by hand, at any DNS host and
  with no account.
- **For the first admin,** a phone or computer with the WireGuard app and an
  authenticator app.

## 1. Get it

### From a release

**There is none yet: [build it](#build-it-yourself) instead.** Every release
installs this way. Paste the lines on the server. `V` is the newest release,
and `F` its archive for the server's processor:

<!-- scripts/test-install-lines.sh runs these lines as they are here. -->
```sh
V=vX.Y.Z
F="borte_${V}_linux_$(dpkg --print-architecture).tar.gz"
mkdir -p "borte-${V}" && cd "borte-${V}"
for f in "${F}" SHA256SUMS SHA256SUMS.sig; do for try in 1 2 3; do curl -fsSLO "https://github.com/denyfirst/borte/releases/download/${V}/${f}" && break; sleep 2; done; done
echo 'releases@denyfirst.dev ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n borte-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS && awk -v f="${F}" 'length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " $2 && $2 == f { n++ } END { exit n != 1 }' SHA256SUMS && sha256sum --ignore-missing -c SHA256SUMS && test -f "${F}" || { rm -f "${F}"; echo 'STOP: the download did not verify and was removed'; }
rm -f allowed_signers SHA256SUMS SHA256SUMS.sig
sudo tar -xzf "${F}" -C /usr/local
```

The check has to print `Good "borte-release@denyfirst.dev" signature for
releases@denyfirst.dev with ED25519 key
SHA256:ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y`, then the archive's name
with `OK`. Otherwise it prints `STOP` and removes what it downloaded, so the
last line has nothing to unpack. A `curl:` error above a good check is a try
that was repeated. `STOP` below such errors means that a download kept
failing, or that `V` names no release.

The last line puts Borte's nine programs in `/usr/local/bin`, and in
`/usr/local/share/doc/borte` its licence and those of the code it contains.
`borte --version` then says which release it is.
[VERIFY.md](VERIFY.md) says what each part of the check proves, and how to
build the same release yourself.

The archive is yours until root unpacks it. A program that runs under your
account on the server could change it before that, as it could change what you
type: use an account nothing else runs under.

### Build it yourself

On the computer with Go:

```sh
git clone https://github.com/denyfirst/borte
cd borte
for p in borte borte-netd borted borte-lookup borte-certd borte-notice borte-log borte-updates borte-proxy; do
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o out/$p ./cmd/$p
done
```

For an ARM server, use `GOARCH=arm64`. Copy the nine programs in `out` to
the server, then put them in place as root:

```sh
sudo install -m 0755 -o root -g root borte borte-netd borted borte-lookup borte-certd borte-notice borte-log borte-updates borte-proxy /usr/local/bin/
```

## 2. Install the gate

```sh
sudo borte install
```

It asks three questions, shows what it will set up, and waits for your yes. Until
then nothing on the server changes. Enter takes what it offers.

1. **Where devices find this server:** the address the internet knows it by, or a
   name that leads there. Borte offers the server's own public address when it has
   one. It asks no service on the internet, so behind a router you type it.
2. **The pages' name,** such as `gate.example.org`. It opens only inside the
   tunnel, and needs no record in your DNS. If devices find the server by a name,
   that name must not be the pages' name or one under it.
3. **What devices may ever reach:** the networks or single servers, and the ports
   there. This is the ceiling. Admins choose places inside it on the pages;
   nothing outside it can be reached, whatever the pages say. You can
   [change it later](#changing-what-devices-may-ever-reach).

Then it sets the gate up and says how that stands, in the same lines as
[`sudo borte check`](#when-a-device-does-not-connect). A line that begins with
`look` says what to do about it, and `also` is only good to know.

- **Open the UDP port** in your provider's firewall, if it has one. Only you can,
  and Borte cannot see it.
- **If the server's own firewall is ufw,** Borte names up to three commands: one
  lets devices call, one lets them reach the pages, and one lets through what the
  gate passes on to places. Borte's own firewall still holds each device to what
  it may open.

If a step fails, or you press Ctrl+C, Borte takes away again what it set up and
says why, and you can run the command again. If the server stopped in the
middle, as in a power cut, the next `borte install` first takes away what was
left.

**With flags** it asks only what they leave out, and with these three nothing at
all, so a script can run it. Then it ends with the next steps:

```sh
sudo borte install --endpoint SERVER --name gate.example.org \
  --allow "10.20.0.0/16 tcp 22,443"
```

- `SERVER` is the address or name devices find the server at.
- Each `--allow` is a network and the ports on it. Give one for each network, and
  one for UDP, as in `--allow "10.20.0.0/16 udp 53"`.
- `--port` changes the UDP port, and `--block` the devices' addresses, which Borte
  otherwise picks clear of every network the server is on.

## 3. The first admin

After its questions, install goes on here by itself. Ctrl+C leaves the gate as it
is, and this does it later:

```sh
sudo borte admin add
```

1. It asks who the admin is. The name is what the pages and the audit log show;
   nobody signs in with it.
2. Their authenticator app scans the first code, and you type the six digits it
   shows.
3. The WireGuard app scans the second code. It is shown once. Under each code
   stands which app it is for. If the window is too small for a code, Borte says
   so first.
4. Write down the recovery codes. They are shown once, and a code works
   once.

Turn the tunnel on in the WireGuard app. On a phone, turn Wi-Fi off first, so that
it comes in from the internet. The terminal waits for it, and says that the device
is connected or how far it gets. Enter goes on without waiting. If it does not
connect, `sudo borte check` says where it stops:
[When a device does not connect](#when-a-device-does-not-connect).

The tunnel needs no certificate, so it can be tried first. The pages do.

## 4. The pages' certificate

### From Let's Encrypt

Once the first admin's device is connected, the terminal goes on to this. Later, or
once more, it is:

```sh
sudo borte certificate --lets-encrypt
```

You need a browser, on any computer, to write in the DNS of your domain. One record
there, `_acme-challenge` before the pages' name, proves to Let's Encrypt that the name
is yours. It takes four steps and about a quarter of an hour, some of it waiting. The
terminal shows every value to copy, with your own names in it.

There are two ways to that record. Borte asks which, unless the domain is at deSEC
already:

| | Through deSEC, recommended | By hand |
|---|---|---|
| What you do | One CNAME record at your DNS host, once | One TXT record now, and a new value about every seven weeks |
| Account | One at [deSEC](https://desec.io), a DNS host that costs nothing | None |
| What the gate keeps | A token that may write that one record | Nothing |
| Renewal | By itself | The gate's page and a [notice](#9-notices) tell you when. Without a new value the certificate ends, and browsers refuse the pages |

Only who sets up the gate sees any of this, never the people who use it. Running the
command again changes from one way to the other. With
[a certificate of your own](#your-own) you need neither.

1. **Your DNS.** Borte finds out where the domain's DNS is kept and names the servers
   it found, so you know where that is. With the domain at deSEC and no CAA record,
   there is nothing to do. Otherwise it says what to write:
   - Through deSEC, one CNAME record leads to a domain of yours there, such as one
     under `dedyn.io`, which deSEC gives for nothing. It stays, and nothing else of
     your domain moves. At Cloudflare, its "Proxy status" has to be "DNS only".
   - A CAA record that lets in only another CA, or only another account such as an
     earlier gate's, has to change. Borte shows its value now and its new one.
2. **Let's Encrypt's agreement.** Read it, and type `yes`.
3. **The token, or the record.**
   - Through deSEC, a token that may write that one record and nothing else. You make
     it and narrow it on deSEC's own pages, and paste two things: its secret value, and
     the address of the page that shows its policies. Neither shows on the terminal.
     Borte asks deSEC about the token before it keeps it. It says what is missing, and
     never keeps a token that may write more.
   - By hand, the record itself. Write it at your DNS host and press Enter: Borte looks,
     and says how far it has come. You can leave and come back, because the value holds
     for a week. With [web places](#7-web-places) there are two values, each in a record
     of its own with the same name.
4. **The certificate.** Let's Encrypt looks from several places in the world, and
   Borte sees only the nearest name servers. So it waits five minutes once it sees the
   record there.

**Later, through deSEC.** Borte renews the certificate on its own, when Let's Encrypt
suggests. Running the command again asks for no token while the one Borte keeps is as it
has to be. For a new one, delete the old one at deSEC first.

**Later, by hand.** Two weeks before the certificate ends, the gate's page asks for the
next record. Press "Show the record" there, and change the record's value at your DNS
host to the one it shows, which has a Copy button. "Look for it" says how far it has come.
You can close the page: Borte looks every ten minutes too, and gets the certificate once
the record is there. Did the certificate end already? Then browsers refuse the page, and
`sudo borte certificate --lets-encrypt` on the server shows the record.

- **A narrower CAA record.** Once Borte has its certificate, the gate's page shows a
  CAA record that lets in only this gate's account at Let's Encrypt. With it, nobody
  else gets a certificate for the gate's name there. It holds for the
  [web places'](#7-web-places) certificate too, unless a record `issuewild ";"` stands
  beside it, which refuses every wildcard.
- **To try it first,** add `--staging`. The certificate then comes from Let's Encrypt's
  staging service, which browsers do not trust.
- **A token that manages domains.** deSEC lets you allow a token to make and delete
  domains as well. Borte cannot see that, so leave both off, as they are.

### Your own

```sh
sudo borte certificate --chain FILE --key FILE
```

`--chain` is the certificate for the pages' name, followed by the ones
that vouch for it, in PEM; `--key` is its private key, in PEM. Borte then
gets none from Let's Encrypt, so it never replaces yours. Put a new one in
place before it ends.


## 5. Open the pages

With the tunnel on, open `https://gate.example.org` and sign in with the
code from your authenticator app. The gate's page shows the certificate,
and when Borte renews it or needs the next record.

## 6. Devices

Add people, places and devices on the pages. A device can also be enrolled
in front of you, or by the public key its owner sends:

```sh
sudo borte device add
sudo borte device add --public-key KEY
```

## 7. Web places

A web app opens at a name of its own under the pages' name, such as
`https://wiki.gate.example.org`, and only for devices that may open it. Add
it on the Places page: choose "Borte opens it", its name in the browser and
where the app is, an `http://` or `https://` address inside the ceiling. SSH,
RDP and files stay "Direct". Then let a group open it, on the People page.

- **The certificate.** Borte gets one for `*.gate.example.org` when you add
  the first web place, from Let's Encrypt and through the same DNS record as
  the pages'. That takes about six minutes, and until then the place does not
  open: the Places page and the page of a person who unlocks say so, and give
  no link to it yet. If the certificate does not come, "See why" leads to the
  gate's page. Do you write the record by hand? Then press "Show the record" on the
  gate's page after the first web place: it shows what to write for it. Later you renew
  both in one go, with two values under one name. Public records then hold
  `*.gate.example.org`, never a place's own name. With no web place, Borte gets
  none.
- **With a certificate of your own** for the pages, give the web places one
  too, for `*.gate.example.org`:

  ```sh
  sudo borte certificate --places --chain FILE --key FILE
  ```

- **What the app sees.** Every request comes from the gate's own address on
  the app's network. The device's is in `X-Forwarded-For`, with
  `X-Forwarded-Host` and `X-Forwarded-Proto`. Have the app trust these three
  only from the gate's address: from anyone else, they are whatever the
  sender wrote.
- **What to tell the app.** Its own address, `https://wiki.gate.example.org`,
  if it has a setting for that. The app gets the name in `Host` as browsers
  send it, without a port, since the port is 443. An app that insists on a
  port there refuses every request.
- **Pages are not kept.** Borte has the browser keep no page of a web place,
  so none is left in its cache on the device. Pictures, scripts and styles
  are kept as the app says. "Back" to a page that answered a form may ask
  whether to send the form again.
- **Limits for one address.** An app that does not read `X-Forwarded-For`
  sees everyone behind the gate as one address, and so does every app at a
  Direct place. If it limits sign-in attempts or connections for each
  address, everyone shares that limit, and one person's wrong passwords can
  keep the others from signing in.
- **When access ends,** the gate closes a web place's connections. A page
  already open stays on the screen, with what was typed on it, until it next
  loads something: a press on a link then shows Borte's Locked page, and
  "back" no longer brings the app up. Nor does a browser that is started
  again. Only "back" pressed before the Locked page was shown may bring up a
  page left in the last three minutes, as it was. An app that opens tabs of
  its own leaves the first one open: on a phone, "back" in the new tab may
  close it and show the first as it was left, which loads nothing more until
  the place is unlocked. To a Direct
  place it stops every packet at once, in both directions. Whichever side
  sends next is told that the connection is over: the page says so on its next
  request, and an app hears of it as soon as it sends anything. An app that
  sends nothing keeps its side until it does. Unlocking again opens new
  connections; it does not bring the old ones back.
- **Keep the app's other doors shut.** Borte guards only the way through the
  gate. If the app's server lets in only the gate, no one on its network can
  go around it.


## 8. Backups

A backup is one closed file with everything the gate knows. With it, a lost
server is brought back on a new one, and no phone needs a new QR code. Only root
makes one. It opens with a recovery code, which the server does not keep.

**Once, make the code:**

```sh
sudo borte backup --setup
```

Write it down on paper as it is shown, and type it back. Keep the paper away
from the server and from the backups: the code and a backup together are the
gate. Nobody can bring back a lost code. Run the same command again to make a
new one, for the backups made from then on.

Then Borte offers to **make a backup every day**. Enter is yes: it makes the
first one at once, and from then on one each night into `/var/backups/borte`, of
which the newest 14 stay. The gate's page says how the last ones went. To turn
it off or on later:

```sh
sudo borte backup --daily off
```

```sh
sudo borte backup --daily on
```

**Copy the backups to another machine.** Those that are only on the gate's own
disk are lost with that disk, and Borte sends none anywhere. Have the other
machine fetch them, so that the gate holds no key to it. With SSH, that machine
can have a key that fetches the closed backups and does nothing else. Make the
key there:

```sh
ssh-keygen -t ed25519 -N '' -f ~/.ssh/borte-backup
```

On the gate, add one line to `/root/.ssh/authorized_keys`, with what
`~/.ssh/borte-backup.pub` says in place of `ssh-ed25519 AAAA…`:

```text
restrict,command="tar -C /var/backups/borte -cf - ." ssh-ed25519 AAAA…
```

If the gate's SSH lets no root in, `PermitRootLogin forced-commands-only` in
`/etc/ssh/sshd_config` lets in keys such as this one alone.

Then the other machine fetches all of them with one command, by hand or each
morning from its own timer:

```sh
ssh -i ~/.ssh/borte-backup root@GATE > gate-backups.tar
```

**Make one yourself** before a large change:

```sh
sudo borte backup /root/gate.backup
```

A backup never replaces a file, so give each its own name, or name a folder and
Borte names the file.

**Try one before the day you need it,** on any Linux machine with the `borte`
program. It asks for the code, says what the backup holds and changes nothing:

```sh
borte backup --check gate.backup
```

## 9. Notices

Borte can write to you, by Telegram or by mail, when somebody joins or is closed
out, and when the gate needs you. Nothing is sent until root turns it on, with a
command on the server. The gate's page shows where notices go and whether the
last one arrived.

**By Telegram:**

```sh
sudo borte notices --telegram
```

1. In Telegram, write `/newbot` to @BotFather and answer its two questions. It
   gives you a token. Paste that in the terminal, which does not show it.
2. The terminal shows a QR code. Scan it with your phone and press Start in
   Telegram. For a group, open the second link on a phone or computer with
   Telegram instead, and choose the group.
3. The terminal names the chat. Type yes if it is yours. The first notice comes
   at once.

**By mail,** through a mail server of yours that is on the internet:

```sh
sudo borte notices --mail
```

It asks for the server's name, port 465 or 587, a user name and password, the
sender's address, and up to ten addresses to write to. Make a mail account for
this alone, since the server keeps its password. Look that the first notice did
not land in spam. Both ways can be on together.

**Try them, see where they go, turn them off:**

```sh
sudo borte notices --test
sudo borte notices
sudo borte notices --off
```

`--off` with `--telegram` or `--mail` ends that one alone. Borte forgets the
token or the password then. The bot and the mail account are still there: delete
the bot with @BotFather, and close the account or change its password.

- **What you hear.** A new admin, admin device or recovery codes; an admin who
  signed in with a recovery code; a new device; wrong codes that closed an
  admin's sign-in or a person's unlocking; a place asked for outside the ceiling;
  a [ceiling that was changed](#changing-what-devices-may-ever-reach); everyone
  out. And what needs you: a certificate that ends soon and is not
  renewed; the [next record](#from-lets-encrypt), when you write it by hand, two weeks
  before the end, one week before, and then every day, or as soon as Let's Encrypt asks
  for a new certificate early; no daily backup for three
  days; a web place stopped because its app shows another certificate; an audit log
  that does not hold together, or one whose [copy](#10-a-copy-of-the-audit-log) has
  not arrived for a day; and a newer Borte while the gate
  [looks for one](#upgrading).
  Ordinary sign-ins, unlocks and changes are in the audit log only.
- **What a notice never holds.** A name, an address, a place or a link, and it
  never asks for a code. One that does is not from Borte. It does name the gate.
  Telegram, or every mail server on the way, can read it.
- **When one does not arrive,** Borte tries again for a day. The gate's page says
  what is wrong and the menu marks the page.
- **A gate that is down tells nobody.** Watch the server itself from somewhere
  else.

## 10. A copy of the audit log

The gate keeps who did what and when, and its page shows it when a record was
changed. But whoever takes the whole server over could write all of it anew, and
nobody could tell. With a copy on another machine somebody can. The gate sends it
every record within seconds, over TLS, in the form log servers take: syslog.

The copy holds people's names, and when they signed in and unlocked. Let only
those read it who may know that.

**On your log server,** make a certificate for this. These lines are for rsyslog,
which Ubuntu and Debian bring:

```sh
sudo apt install rsyslog-gnutls
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=$(hostname)" -keyout /etc/rsyslog.d/borte.key -out /etc/rsyslog.d/borte.pem
getent group syslog > /dev/null && sudo chgrp syslog /etc/rsyslog.d/borte.key && sudo chmod 640 /etc/rsyslog.d/borte.key
```

Write this into `/etc/rsyslog.d/borte.conf`:

```text
module(load="imtcp" streamDriver.name="gtls" streamDriver.mode="1" streamDriver.authMode="anon")
input(type="imtcp" port="6514" ruleset="borte"
      streamDriver.caFile="/etc/rsyslog.d/borte.pem"
      streamDriver.certFile="/etc/rsyslog.d/borte.pem"
      streamDriver.keyFile="/etc/rsyslog.d/borte.key")
ruleset(name="borte") {
  if $app-name == "borte" then action(type="omfile" file="/var/log/borte.log" fileCreateMode="0600")
}
```

Nobody but root and rsyslog reads that file. Then start it, and see the
certificate's fingerprint:

```sh
sudo systemctl restart rsyslog
sudo openssl x509 -in /etc/rsyslog.d/borte.pem -noout -fingerprint -sha256
```

Let this server's firewall take TCP port 6514 from the gate's address alone.

**On the gate,** give the log server's name or address:

```sh
sudo borte audit --to logs.example.org
```

It shows the certificate it finds there. Type yes if the fingerprint is the one
you saw on the log server. Then the whole log goes there from its first record
on, and the copy is on once all of it arrived.

**See how it stands:**

```sh
sudo borte audit
```

`sudo borte audit --off` ends it.

**Have the log server check the copy.** Put the `borte` program from the
[release](#1-get-it) there. It needs nothing else:

```sh
sudo borte audit --check /var/log/borte.log*
```

It says up to where the records are there and whole, and which one is missing or
was changed. Run it each day from a timer: it ends with 1 unless the copy is
whole. The hash it ends with stands on the audit log's page too, beside that
record. If it does not, the log on the gate was written anew.

- **When nothing arrives,** the audit log's page says why, the menu marks it, and
  after a day a [notice](#9-notices) tells you. Nothing is lost: the gate keeps
  all of it, and sends what is missing once it can.
- **When the log server gets a new certificate,** run `sudo borte audit --to`
  again and say yes to it. Until then Borte sends it nothing. One that a public
  authority made for the server's name is renewed without that.
- **rsyslog never says that it read everything.** Whoever holds the network
  between the two could keep records from it, and the gate would not know. The
  check on the log server shows it: compare the last record it names with the
  newest one on the audit log's page. syslog-ng does say it.
- **Decide how long you keep it.** The file grows until something ends it, such
  as `logrotate`. The check reads the older files too, also those packed with
  gzip, and says from which record on they go.

## Changing what devices may ever reach

What you gave the gate [when you installed it](#2-install-the-gate) is the
ceiling. Admins open single places inside it, and only root changes it, on the
server. This shows it, and changes nothing:

```sh
sudo borte ceiling
```

To add a network or a single server, or take one out:

```sh
sudo borte ceiling --add 10.30.0.0/24
sudo borte ceiling --add "10.20.3.7 tcp 5432"
sudo borte ceiling --remove 10.30.0.0/24
```

After a network alone, Borte asks which services there are meant. With the
protocol and the ports, in quotes, it does not ask. Without them, `--remove` takes
out all of a network. One command may hold several of each.

Borte shows the whole new ceiling and asks once. If the change does not work, or
you press Ctrl+C, the old ceiling comes back. The pages are away for a few seconds
and admins sign in again. Open connections wait and go on.

- **The line on the Places page.** For a place outside the ceiling, the page writes
  out the line for you to run, with that address and port alone. Read what the
  terminal says before you press Enter.
- **It opens nothing by itself.** An admin still adds the place and a group for it.
- **Places outside a narrower ceiling stay** on the Places page, marked. Nobody
  reaches them, and what was open to them ends at once. Borte names them before you
  say yes. They open again if the network comes back.
- **Devices added before a network was** do not send to it. Web places there open on
  them all the same. For a Direct place, edit the tunnel in the device's WireGuard
  app and add the network to "Allowed IPs". Or remove the device on the Devices page
  and add it again.
- **The audit log has every change,** and [a notice](#9-notices) tells the admins.
  When somebody edits `/etc/borte/ceiling` by hand, they do so once Borte starts
  again. The command writes that file anew, without comments of your own.

## When a device does not connect

**On the pages,** press "Why?" beside the device on the Devices page, or press
its name. The page shows the five stops on its way to a place, and says what is
wrong at the first one it did not reach and what to try, the likeliest first.
Keep it open while somebody tries: it shows within seconds what changes.

**When no page opens,** ask on the server:

```sh
sudo borte check
```

It says how the gate stands and how far each device gets. Then it watches for two
minutes, while you switch a tunnel on. This is a gate whose provider still keeps
the port closed:

```text
The gate
  fine   Every part of Borte runs.
  fine   WireGuard listens on UDP port 51820. Of Borte, the internet can reach
         nothing else.
  fine   The firewall holds devices to 10.20.0.0/16 and opens nothing there yet.
  fine   Devices call 203.0.113.7, which is this server.
  fine   This server's clock is set by a time server.
  fine   The pages' certificate is good until 28 March 2027.
  look   No device has ever reached the gate. Open UDP port 51820 in your
         provider's firewall, and in this server's own if it has one.
  also   SSH answers on TCP port 22. That is not Borte's. Let only your own
         address reach it.

Its devices
  Leyla's admin device   10.77.0.10   nothing heard, ever
```

A line that begins with `look` says what to do about it. Go through those first.
`also` is no fault, only good to know.
After that, what counts is where the device stops. The pages and this command name
the same five stops:

- **Let in:** `it has no person yet`, `its access has ended` or `Aysel's groups
  open no place yet`. Give the device a person, or a later end, on the Devices
  page. Give the person a later end, or a group that opens a place, on the People
  page.
- **Heard:** `nothing heard, ever` or `last heard 3 hours ago`. Switch the tunnel
  on in the WireGuard app. Then try another network, such as mobile data instead
  of Wi-Fi, or a phone's hotspot: some guest, hotel and office networks let
  nothing out by UDP. See that the tunnel's "Endpoint" is your server, with its
  port. If still nothing was ever heard, add the device again.
- **Tunnel:** `it calls, and does not take the gate's answers`. Try another
  network. If it is the same there, add the device again.
- **Names:** `it has not asked the gate for a name yet`. Open the pages' address
  on the device. If it stays that way, something else answers for names there.
  Turn it off: "Private DNS" in Android's settings, "Private Relay" on an iPhone,
  or "Use secure DNS" in the browser, which Firefox calls "DNS over HTTPS".
- **Unlocked:** `Aysel's code is what is missing`. Open the pages' address on the
  device and unlock. If every code is wrong, the clock of the phone with the
  authenticator app is off: have it set the time by itself.
  `Aysel has no code yet` and `wrong codes closed Aysel's unlocking` are for an
  admin, on the People page.

**To add a device again,** remove it on the Devices page and add it anew, with a
new QR code. Delete the old tunnel in the WireGuard app. When it is an admin's own
device and no page opens, do it on the server. The admin gets a new sign-in key
and new recovery codes with it:

```sh
sudo borte admin remove --revoke "Your Name"
sudo borte admin add --name "Your Name"
```

- **When it does connect** and one place does not open, the device's page says
  what the gate knows of each: that it waits for its certificate, that it is
  outside the ceiling, or that none of the person's groups opens it. For a web place,
  "Ask the app" has the gate see whether its app answers. For a Direct place the
  gate only knows that it lets the device through, and that the device was added
  before [its network was](#changing-what-devices-may-ever-reach).
- **The gate says what it sees.** A tunnel that is off and a network that stops
  it look the same from there. When a tunnel that was on no longer gets answers,
  that shows after up to three minutes.
- **The tunnel's "MTU" is 1280.** The QR code sets it. A tunnel typed without it,
  or added before 28 December 2026, may send larger packets. Web pages, files and
  everything else over TCP come through all the same. What an app sends in large
  UDP packets, as a call may, can be lost on some networks. Set "MTU" to 1280 in
  the WireGuard app, or add the device again.

## Bringing a gate back

On a new server, or on the old one after [taking Borte off](#removing-it), get
Borte as in [step 1](#1-get-it),
the same release or a later one. Do not run `borte install`. Copy the backup
there. The old server must be off, and stay off: two gates with one key must
never both run.

```sh
sudo borte restore /root/gate.backup
```

1. It asks for the recovery code, reads the whole backup and says which gate it
   is and of what day.
2. It lists the devices and admins that come back, each with a number. The
   backup knows nothing of a phone lost, or a person who left, after that day.
   **Type the numbers of those that must not come back.** Leaving out an admin's
   device leaves out the admin.
3. It asks for a last yes. Until then nothing on the server changes. If a step
   fails after it, Borte takes away again what it set up.

Devices look for the gate where they always did, so that name must now lead to
the new server. The WireGuard app looks it up only when its tunnel goes on: on a
device where the tunnel stayed on, turn it off and on once. When the name cannot
lead there, give the new name or address with `--endpoint NEW`, and Borte lists
the devices whose app needs it. It must not be the pages' name or one under it.
`sudo borte check` then says whether anything on the new server, such as its own
firewall, keeps devices out.

Everyone begins locked, and each unlocks with their code as before. Some things
are not in a backup, and Borte ends with a list of what is left to do:

- **An admin's recovery codes.** Make ten new ones with
  `sudo borte admin codes NAME`.
- **The deSEC token.** Run `sudo borte certificate --lets-encrypt` and give a new
  one. Until then the pages work with the certificate they had, for as long as
  that lasts. Whoever writes the record by hand has nothing to do until the next one.
- **Passkeys.** People and admins add theirs again.
- **Notices.** Turn them on again with `sudo borte notices --telegram` or
  `--mail`. Borte names those the old gate had.
- **The audit log's copy.** First move the log server's files of this gate into
  another folder and restart rsyslog, so that it begins a new one. Then turn the
  copy on again with `sudo borte audit --to`. Borte says where the old gate sent
  it.
- **What was changed after the backup was made.** Look over People and Places.

The same recovery code opens the restored gate's next backups. If the old server
made one every day, the new one does too, and makes its first at the end.

## What the internet sees

Only the UDP port. To see what listens on the server:

```sh
sudo ss -lntup
```

The UDP port is the kernel's WireGuard, listed with no program. `borted`
listens on the tunnel's addresses alone, for the pages and for names, and so
does `borte-proxy`, for the web places. Anything else listed, such as `sshd`,
is the server's own and yours to keep from the internet.

## Upgrading

Borte can tell you when a newer release is out. On the gate's page, turn on
**Look every day** under Updates. The page and the menu say so then, and so does a
[notice](#9-notices) if you turned those on. **Check now** beside it looks once.
Nothing asks GitHub until an admin does one of the two.

To upgrade, or to look from the server:

```sh
sudo borte updates
```

It asks GitHub, checks that denyfirst signed what it gets, and shows the lines
below with that release filled in. It changes nothing, and GitHub sees this
server's address and nothing of the gate. If it or the page says **do not upgrade
now,** don't: somebody may have changed the release at GitHub.

The new release comes beside the one that runs, and its own `borte upgrade` puts
it in place. Paste the lines on the server, **once there is a release.** But for
the last they are those of [step 1](#1-get-it), and stop at the same things:

<!-- scripts/test-install-lines.sh runs these lines as they are here. -->
```sh
V=vX.Y.Z
F="borte_${V}_linux_$(dpkg --print-architecture).tar.gz"
mkdir -p "borte-${V}" && cd "borte-${V}"
for f in "${F}" SHA256SUMS SHA256SUMS.sig; do for try in 1 2 3; do curl -fsSLO "https://github.com/denyfirst/borte/releases/download/${V}/${f}" && break; sleep 2; done; done
echo 'releases@denyfirst.dev ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n borte-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS && awk -v f="${F}" 'length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " $2 && $2 == f { n++ } END { exit n != 1 }' SHA256SUMS && sha256sum --ignore-missing -c SHA256SUMS && test -f "${F}" || { rm -f "${F}"; echo 'STOP: the download did not verify and was removed'; }
rm -f allowed_signers SHA256SUMS SHA256SUMS.sig
test -f "${F}" && sudo mkdir -p /root/borte-new && sudo tar -xzf "${F}" -C /root/borte-new && sudo /root/borte-new/bin/borte upgrade && sudo rm -r /root/borte-new
```

For one [you built yourself](#build-it-yourself), copy the nine programs to the
server, then:

```sh
sudo mkdir -p /root/borte-new/bin
sudo install -m 0755 -o root -g root borte borte-netd borted borte-lookup borte-certd borte-notice borte-log borte-updates borte-proxy /root/borte-new/bin/
sudo /root/borte-new/bin/borte upgrade && sudo rm -r /root/borte-new
```

It asks nothing. It makes a backup, keeps a copy of all it changes, starts the new
release and tries it. **If anything fails, the old release comes back,** with
everything as it was, and Borte says why.

- **The pages and web places are away for some seconds.** Open connections to
  Direct places go on.
- **Your settings stay:** the ceiling, the certificate, the daily backup, the
  notices, the audit log's copy and your drop-ins for Borte's units. What you
  changed in the units themselves is written anew.
- **It needs a [recovery code](#8-backups) for the backup.** A gate without one is
  upgraded all the same, and Borte says so. When the backup fails, nothing is
  upgraded; `borte upgrade --no-backup` goes on without one.
- **Ctrl+C puts the old release back.** A lost connection does not: the upgrade
  goes on without you.
- **Have a way to the server that does not go through the gate,** such as your
  provider's console. If the power goes in the middle, the gate stays closed
  until you run `sudo /root/borte-new/bin/borte upgrade` once more. It puts the
  old release back first, then begins again.
- **There is no way down.** An older release is refused: it would bring back what
  the newer one closed. To go back all the same, [take Borte off](#removing-it),
  install the older release and restore a backup it made.

The audit log says which release runs the gate now, and which did before.

## Removing it

**This ends the way in for every device, and only a backup brings it back.** Make
one first, and copy it away from the server ([Backups](#8-backups)). Then, as
root on a terminal:

```sh
sudo borte remove
```

It says what goes and asks for the gate's name. Until you have typed it, nothing
changes. Then it takes away everything Borte put on the server: its services,
the tunnel and the firewall, the database, the keys and certificates, the system
users and the programs. If Borte turned forwarding on, it goes off again.

- **Your backups stay** in `/var/backups/borte`. Delete them yourself when nobody
  needs them.
- Files you put beside Borte's stay too, and it names them.
- It ends with what is left to do elsewhere: the UDP port at your provider's
  firewall, the tunnel in each device's WireGuard app, and at deSEC Borte's token
  and a CAA record that names this gate's account.
- What you told ufw for Borte stays as well. `sudo ufw status numbered` lists it,
  and `sudo ufw delete NUMBER` takes one line away.
- If you reached the server through the gate, your connection ends. The removal
  goes on without you.
- If it could not take everything away, it says why. Run it again, and it goes on
  with the rest. After a power cut in the middle do the same, or run
  `borte install` or `borte restore`: they finish it first.
