# Installing Borte

Borte is not released yet. Install it to try it, on a server with nothing
sensitive behind it.

## What you need

- **A Linux server with systemd,** reached from the internet at a fixed
  address or name. Borte is tested on Ubuntu 24.04 on x86-64. It needs the
  kernel's WireGuard module, which Ubuntu has.
- **One UDP port open to the internet,** 51820 unless you choose another.
  Open nothing else for Borte at your provider's firewall. How you reach the
  server's shell is yours to keep narrow, for example your provider's
  console, or SSH allowed only from your own address.
- **A computer with Go 1.27.4** to build Borte.
- **A name for the pages,** in a domain you control, such as
  `gate.example.org`. Devices find it through Borte inside the tunnel, so it
  needs no address record on the internet.
- **For a certificate browsers trust,** a free account at
  [deSEC](https://desec.io) with a zone of yours there. Borte gets the
  certificate from Let's Encrypt and proves the name with one DNS record
  that it writes at deSEC.
- **For the first admin,** a phone or computer with the WireGuard app and an
  authenticator app.

## 1. Build it

On the computer with Go:

```sh
git clone https://github.com/denyfirst/borte
cd borte
for p in borte borte-netd borted borte-lookup borte-certd; do
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o out/$p ./cmd/$p
done
```

For an ARM server, use `GOARCH=arm64`. Copy the five programs in `out` to
the server, then put them in place as root:

```sh
sudo install -m 0755 -o root -g root borte borte-netd borted borte-lookup borte-certd /usr/local/bin/
```

## 2. Install the gate

```sh
sudo borte install --endpoint SERVER --name gate.example.org \
  --allow "10.20.0.0/16 tcp 22,443"
```

- `SERVER` is the address or name devices reach the server at.
- `--name` is the pages' name.
- Each `--allow` is a network and the ports on it that devices may ever
  reach: the ceiling. Admins choose places inside it on the pages; nothing
  outside it can be reached, whatever the pages say. Give one `--allow` for
  each network, for example `--allow "10.20.0.0/16 udp 53"` too.
- `--port` changes the UDP port, and `--block` the devices' addresses,
  which Borte otherwise picks clear of every network the server is on.

It ends with what it set up and the next steps. Keep that text.

## 3. The pages' certificate

### From Let's Encrypt

1. **Point the challenge record at deSEC,** if the name's zone is not at
   deSEC. At your DNS host, add this record once, pointing at a name in
   your zone at deSEC:

   ```
   _acme-challenge.gate.example.org.  CNAME  _acme-challenge.gate.your-zone.dedyn.io.
   ```

   When the name's zone is at deSEC, skip this step.
2. **Allow Let's Encrypt in a CAA record,** if the domain has one, at the
   name or at any domain above it. Add these at the name:

   ```
   gate.example.org.  CAA  0 issue "letsencrypt.org; validationmethods=dns-01"
   gate.example.org.  CAA  0 issuewild ";"
   ```

   The records closest to the name are the only ones a CA reads, so the
   second keeps any CA from giving a wildcard under it. Once Borte has its
   certificate, the gate's page offers a narrower `issue` record that names
   Borte's own Let's Encrypt account; put that in the first one's place.
3. **Make a deSEC token** that can write that one record and nothing else.
   In deSEC's token management, make a token, give it the default policy,
   which may not write, and one more policy for the record's name and type
   `TXT`, which may. Leave "can manage tokens" off. You may also limit it to
   the server's own address. The record's name is
   `_acme-challenge.gate.example.org`, or the name the CNAME points to.
4. **Try the DNS step** with Let's Encrypt's staging service:

   ```sh
   sudo borte certificate --lets-encrypt --staging
   ```

   Read Let's Encrypt's subscriber agreement and type `yes`, then type the
   token. It is not shown as you type, and from the server it goes to deSEC
   alone. Browsers do not trust a staging certificate.
5. **Get the real one:**

   ```sh
   sudo borte certificate --lets-encrypt
   ```

   Say yes to the agreement again, and press Enter to keep the token. Borte
   renews the certificate on its own, when Let's Encrypt suggests.

### Your own

```sh
sudo borte certificate --chain FILE --key FILE
```

`--chain` is the certificate for the pages' name, followed by the ones
that vouch for it, in PEM; `--key` is its private key, in PEM. Borte then
gets none from Let's Encrypt, so it never replaces yours. Put a new one in
place before it ends.

## 4. The first admin

```sh
sudo borte admin add --name "Your Name"
```

1. Your authenticator app scans the sign-in key shown, and you type the
   code it shows.
2. The WireGuard app scans the device's QR code. It is shown once.
3. Write down the recovery codes. They are shown once, and a code works
   once.

Turn the tunnel on in the WireGuard app.

## 5. Open the pages

With the tunnel on, open `https://gate.example.org` and sign in with the
code from your authenticator app. The gate's page shows the certificate
and when Borte renews it.

## 6. Devices

Add people, places and devices on the pages. A device can also be enrolled
in front of you, or by the public key its owner sends:

```sh
sudo borte device add
sudo borte device add --public-key KEY
```

## What the internet sees

Only the UDP port. To see what listens on the server:

```sh
sudo ss -lntup
```

The UDP port is the kernel's WireGuard, listed with no program. `borted`
listens on the tunnel's addresses alone, for the pages and for names.
Anything else listed, such as `sshd`, is the server's own and yours to
keep from the internet.

## Removing it

Borte has no command to remove it yet. On a test server, delete the server.
