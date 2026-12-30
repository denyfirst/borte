package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/denyfirst/borte/internal/updates"
	"github.com/denyfirst/borte/internal/version"
)

// Where denyfirst publishes Borte, and what the guide says of upgrading.
const (
	releasesPage = "https://github.com/denyfirst/borte/releases"
	upgradeGuide = "https://github.com/denyfirst/borte/blob/main/docs/INSTALL.md#upgrading"
)

// noRelease stands for a release in upgradeLines.
const noRelease = "vX.Y.Z"

// upgradeLines are the lines of docs/INSTALL.md's "Upgrading", which hold the
// release to denyfirst's signature once more. TestTheLinesAreTheGuides holds
// them to be the same, and scripts/test-install-lines.sh runs those.
const upgradeLines = `V=` + noRelease + `
F="borte_${V}_linux_$(dpkg --print-architecture).tar.gz"
mkdir -p "borte-${V}" && cd "borte-${V}"
for f in "${F}" SHA256SUMS SHA256SUMS.sig; do for try in 1 2 3; do curl -fsSLO "https://github.com/denyfirst/borte/releases/download/${V}/${f}" && break; sleep 2; done; done
echo 'releases@denyfirst.dev ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n borte-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS && awk -v f="${F}" 'length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " $2 && $2 == f { n++ } END { exit n != 1 }' SHA256SUMS && sha256sum --ignore-missing -c SHA256SUMS && test -f "${F}" || { rm -f "${F}"; echo 'STOP: the download did not verify and was removed'; }
rm -f allowed_signers SHA256SUMS SHA256SUMS.sig
test -f "${F}" && sudo mkdir -p /root/borte-new && sudo tar -xzf "${F}" -C /root/borte-new && sudo /root/borte-new/bin/borte upgrade && sudo rm -r /root/borte-new
`

// sayNewest says what a, borte-updates' answer, means for a gate that runs
// release runs, with the lines that upgrade it when a newer one is out. What
// needs root's eye is an error.
func sayNewest(w io.Writer, runs string, a updates.Answer) error {
	switch {
	case a.Result == updates.NotSigned:
		return errors.New("denyfirst did not sign what GitHub gave. Do not upgrade now: somebody may have changed the release there")
	case a.Result != updates.Found && a.Result != updates.NoRelease:
		return fmt.Errorf("it is not known whether a newer Borte is out: %s. This page says it too: %s", a.Result, releasesPage)
	case version.Final(runs) && a.Release != runs && !version.Older(runs, a.Release):
		names := "GitHub names " + a.Release + " as the newest Borte"
		if a.Result == updates.NoRelease {
			names = "GitHub has no release of Borte"
		}
		return fmt.Errorf("%s, and this gate runs %s. Either that one was taken back, or somebody keeps the newest from this gate. See the releases: %s", names, runs, releasesPage)
	case a.Result == updates.NoRelease:
		fmt.Fprintf(w, "denyfirst has released no Borte yet. This gate runs one %s.\n", called(runs))
	case a.Release == runs:
		fmt.Fprintf(w, "This gate runs %s, the newest release.\n", runs)
	case version.Older(a.Release, runs): // a candidate, which denyfirst alone tries
		fmt.Fprintf(w, "This gate runs %s, and the newest release is %s, an older one.\n", runs, a.Release)
	case !version.Older(runs, a.Release):
		fmt.Fprint(w, paragraph("The newest release is "+a.Release+", signed by denyfirst. This gate runs one "+called(runs)+": only you know whether that is older.")+
			"What is new: "+releasesPage+"/tag/"+a.Release+"\nHow to take it: "+upgradeGuide+"\n")
	default:
		fmt.Fprint(w, "Borte "+a.Release+" is out, signed by denyfirst. This gate runs "+runs+".\n"+
			"What is new: "+releasesPage+"/tag/"+a.Release+"\n\n"+
			paragraph("Paste these lines on this server to upgrade. They check the signature once more, and Borte makes a backup first. "+
				"The pages and web places are away for some seconds. If anything fails, "+runs+" comes back.")+
			"\n"+strings.Replace(upgradeLines, noRelease, a.Release, 1))
	}
	return nil
}

// called is what a Borte is that is no release.
func called(runs string) string {
	if runs == version.Development {
		return "built from source"
	}
	return "called " + runs
}
