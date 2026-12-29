# Verifying a release

**Nothing has been released yet.** This is how every Borte release can be
checked, by anybody.

Two questions are worth asking about a program you are about to run as root:

- **Did it come from the maintainer?** The signature answers that.
- **Does it come from the source you can read?** Building it again answers
  that, or the workflow in this repository that builds every release again in
  public.

Downloading over HTTPS answers neither. It says the file came from GitHub, and
GitHub is not the party you need to trust.

## Check the signature

Every release carries `SHA256SUMS`, the SHA-256 of each of its files, and
`SHA256SUMS.sig`, a signature over that list. `ssh-keygen` checks it, and comes
with OpenSSH. Run these lines on a Linux machine. `V` is the release and `F`
the archive you want, `amd64` or `arm64`:

<!-- scripts/test-install-lines.sh runs these lines as they are here. -->
```sh
V=vX.Y.Z
F="borte_${V}_linux_amd64.tar.gz"
for f in "${F}" SHA256SUMS SHA256SUMS.sig; do curl -fsSLO "https://github.com/denyfirst/borte/releases/download/${V}/${f}"; done
echo 'releases@denyfirst.dev ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n borte-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS && awk -v f="${F}" 'length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " $2 && $2 == f { n++ } END { exit n != 1 }' SHA256SUMS && sha256sum --ignore-missing -c SHA256SUMS && test -f "${F}" && echo 'It is the release.' || echo 'STOP: it did not verify'
```

A good one prints this, then the archive's name with `OK`, then `It is the
release.`:

```
Good "borte-release@denyfirst.dev" signature for releases@denyfirst.dev with ED25519 key SHA256:ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y
```

Anything else means stop.

- **The key is written out,** not fetched. A key fetched from GitHub comes from
  the same place as the release, and whoever could replace one could replace
  the other.
- **It signs for Borte alone.** One key signs for every Denyfirst product, and
  `borte-release@denyfirst.dev` says which one a list is for. Another
  product's list is refused.
- **It is not in GitHub,** and it is not the key that signs commits. Whoever
  took over the GitHub account could not sign a release.

## Build it again

Every release holds `BUILD`: the commit, the Go toolchain, and the SHA-256 of
the script that built it. Run that same script on the same source:

```sh
git clone https://github.com/denyfirst/borte
cd borte
git checkout "${V}"
bash scripts/build.sh "${V}" dist
sha256sum dist/*
```

Both hashes should be the ones in `SHA256SUMS`. Write the release exactly as
it is named: it is linked into the programs. Use `scripts/build.sh` and no
command copied from elsewhere, for its flags decide the bytes.

If a hash differs, compare `go version` and `sha256sum scripts/build.sh` with
`BUILD` first. If those agree and the hashes do not, please report it as
[SECURITY.md](../SECURITY.md) says.

The *Reproduce* workflow does this after every release, and its result is
public.

## Ask a program what it is

```sh
borte --version
```

Each of Borte's eight programs answers with its release. One that says
`development` was built some other way.

## What this does not cover

It says that the files are what the source makes, and that the maintainer
released them. It does not say that the source is right.
[THREAT-MODEL.md](THREAT-MODEL.md) says what Borte protects and what it does
not.
