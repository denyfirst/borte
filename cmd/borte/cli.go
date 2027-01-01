package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/devices"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/pages"
)

const usage = `borte sets up a Borte gate and its devices. Run it as root on the gate.

  borte install
      Sets up the gate: asks at most three questions, shows what it will do,
      does it, looks at the server, and goes on to the first admin.
  borte install --endpoint HOST --name NAME --allow "NETWORK tcp|udp PORTS"
                [--allow ...] [--port 51820] [--block NETWORK]
                [--netd PATH] [--borted PATH] [--lookup PATH] [--certd PATH]
                [--notice PATH] [--log PATH] [--updates PATH] [--proxy PATH]
      Asks nothing. HOST is the name or address devices reach the gate at
      from the internet. NAME is the pages' name inside the tunnel, such as
      gate.example.org. Each --allow is a network and ports devices may
      ever reach (the ceiling). What is left out of these three is asked.

  borte certificate --lets-encrypt [--staging]
      Gets the pages' certificate from Let's Encrypt, and keeps it renewed.
      Borte looks at your DNS, you read Let's Encrypt's subscriber agreement
      and say yes here, and you make a deSEC token in a browser that can
      write only the challenge record. Borte says what to press and what is
      missing. With --staging, the certificate comes from Let's Encrypt's
      staging service, to try the way there: browsers do not trust it.
  borte certificate --chain FILE --key FILE
      Gives the pages a certificate of your own. --chain is the certificate
      for the pages' name followed by the ones that vouch for it, in PEM;
      --key is its private key, in PEM. Borte then gets none from Let's
      Encrypt, so it never replaces yours.
  borte certificate --places --chain FILE --key FILE
      Gives the web places a wildcard of your own, for *.NAME. Borte then
      gets none for them from Let's Encrypt; the pages' certificate is
      renewed as before. --lets-encrypt has Borte get both again.

  borte device add
      Enrols a device in front of you: its QR code is shown once, here.
  borte device add --public-key KEY
      Enrols a device by the public key its owner sent; no secret moves.
  borte device list
      Shows the enrolled devices.
  borte device revoke ADDRESS
      Removes a device: its tunnel, its access and its open connections.

  borte admin add [--name NAME]
      Adds an admin, with a new admin device in front of you. Their
      authenticator app scans their sign-in key here, and proves it with a
      code; then the device's QR code and their recovery codes are shown
      once, here.
  borte admin add [--name NAME] --public-key KEY
      Adds an admin whose admin device sent its public key; no device
      secret moves. The sign-in key and recovery codes are still shown here.
  borte admin list
      Shows the admins.
  borte admin remove NAME [--revoke]
      Removes an admin. Their device leaves the admin-device set and stays
      enrolled; with --revoke it is revoked too.
  borte admin codes NAME
      Gives an admin ten new recovery codes, shown once, here. None of
      their earlier ones works any more.

  borte ceiling
      Shows the ceiling: what devices may ever reach. Admins open single
      places inside it, on the pages, and only root changes it.
  borte ceiling [--add LINE]... [--remove LINE]...
      Puts a network into it or takes one out. LINE is a network or a single
      server, such as 10.30.0.0/24, or one with its ports, such as
      "10.20.3.7 tcp 5432". You see the whole of it first and say yes. The
      pages are away for some seconds; if anything fails, the old one comes
      back.

  borte check
      Says how the gate stands and how far each device gets, for the day no
      page opens. Then it watches for two minutes while somebody switches a
      tunnel on. It changes nothing.

  borte backup --setup
      Makes the recovery code that opens this gate's backups. It is shown
      once, here, and you type it back; the gate does not keep it. Then it
      offers to make a backup every day.
  borte backup FILE
      Makes a backup now, in a new file. For a folder, Borte names the file.
      Copy it to another machine: this gate cannot open its own backups.
  borte backup --daily on|off
      Has Borte make a backup every day, into ` + daily.Dir + `, and
      keep the newest 14, or no longer.
  borte backup --check FILE
      Opens a backup with its recovery code and says what it holds. It
      changes nothing, needs no root, and works on any Linux machine.

  borte notices --telegram
  borte notices --mail
      Tells you on Telegram, or through your own mail server, when somebody
      joins or is closed out, and when the gate needs you. You type a bot's
      token or a mail account here. It is on once its first message arrived.
  borte notices
      Shows where notices go.
  borte notices --test
      Sends a test there now.
  borte notices --off [--telegram | --mail]
      Turns notices off, or the ones that go that way.

  borte audit --to HOST[:PORT]
      Sends a copy of the audit log to your log server, as syslog over TLS,
      port 6514 unless you name another. You see its certificate here and say
      yes to it. It is on once the whole log arrived there.
  borte audit
      Says where the copy goes and how far it is.
  borte audit --off
      Ends it.
  borte audit --check FILE...
      Reads a copy of the audit log, a log server's files or what the page's
      "Download" gave, and says whether every record is there as it was
      written. It ends with 1 if not. It changes nothing, needs no root, and
      works on any Linux machine.

  borte restore FILE [--endpoint HOST]
      Brings a gate back from its backup, on a server without Borte. It asks
      for the recovery code, and which devices and admins were lost since and
      must not come back. HOST is the gate's new name or address, if devices
      cannot reach it at the old one. It takes install's flags for the
      programs too.

  borte updates
      Asks GitHub for the newest release, and shows the lines that upgrade
      this gate if it is a newer one. GitHub sees this server's address and
      nothing of the gate. It changes nothing.
  borte upgrade [--no-backup]
      Puts the release this borte is from in place of the one on the gate:
      unpack the new release beside it, and run its own borte upgrade. It
      makes a backup, keeps a copy and tries the new release; if anything
      fails, the old one comes back. The pages are away for some seconds.

  borte remove
      Takes the gate off this server with everything it holds, and Borte's
      programs. It asks for the gate's name first. Backups stay.

  borte --version
      Shows which release this is. Every Borte program answers it.
`

// The commands.
const (
	cmdInstall     = "install"
	cmdCertificate = "certificate"
	cmdAdd         = "device add"
	cmdList        = "device list"
	cmdRevoke      = "device revoke"
	cmdAdminAdd    = "admin add"
	cmdAdminList   = "admin list"
	cmdAdminRemove = "admin remove"
	cmdAdminCodes  = "admin codes"
	cmdBackup      = "backup"
	cmdBackupCode  = "backup --setup"
	cmdBackupCheck = "backup --check"
	cmdBackupDaily = "backup --daily"
	cmdNotices     = "notices"
	cmdAudit       = "audit"
	cmdAuditCheck  = "audit --check"
	cmdRestore     = "restore"
	cmdRemove      = "remove"
	cmdUpgrade     = "upgrade"
	cmdCheck       = "check"
	cmdUpdates     = "updates"
	cmdCeiling     = "ceiling"
)

// command is one parsed command line.
type command struct {
	name string

	// install
	endpoint  string
	pagesName string
	port      int
	portGiven bool // by its flag, so a taken one is refused and not changed
	allow     []ceiling.Rule
	block     netip.Prefix // zero: chosen at random
	netd      string
	borted    string
	lookup    string
	certd     string
	notice    string
	log       string
	updates   string
	proxy     string

	// certificate
	chain, key  string
	letsEncrypt bool
	staging     bool
	places      bool

	// device add --public-key
	publicKey [32]byte
	remote    bool

	// device revoke
	addr netip.Addr

	// admin add and admin remove
	adminName string
	revoke    bool

	// backup, and backup --check
	file string

	// audit --check
	files []string

	// audit --to, with port; "" for the other two
	host string

	// backup --daily: on, off, or run, as its timer has it
	daily string

	// notices: the one way they go that is meant, or 0; and what to do, as
	// audit --off has it too
	channel  notice.Channel
	off, try bool

	// upgrade --no-backup
	noBackup bool

	// ceiling: each a line of it, or with no protocol all of its network's
	add, remove []ceiling.Rule
}

var errUsage = errors.New("usage")

// wrongValue is how package flag says that it refused a flag's value.
var wrongValue = regexp.MustCompile(`(?s)^invalid value (".*") for flag -([a-z-]+): (.*)$`)

// mistyped is what root reads instead of the command they mistyped: why, and how
// that one is typed. All of usage would push the reason off the screen.
func mistyped(err error, args []string) string {
	why := strings.TrimPrefix(err.Error(), errUsage.Error()+": ")
	if m := wrongValue.FindStringSubmatch(why); m != nil {
		why = "--" + m[2] + " " + m[1] + ": " + m[3]
	}
	out := ""
	if err != errUsage {
		out = "borte: " + why + "\n\n"
	}
	own := ""
	if len(args) != 0 {
		own = usageOf(args[0])
	}
	if own == "" {
		return out + usage
	}
	return out + own + "\nEvery command: borte --help\n"
}

// usageOf is what usage says of one command, or "" when there is none by name.
func usageOf(name string) string {
	var own strings.Builder
	in := false
	for line := range strings.Lines(usage) {
		if typed, is := strings.CutPrefix(line, "  borte "); is {
			in = strings.Fields(typed)[0] == name
		}
		if in && strings.TrimSpace(line) != "" {
			own.WriteString(line)
		}
	}
	return own.String()
}

// parse reads the command line. Everything is checked here, before
// anything on the host is touched.
func parse(args []string) (command, error) {
	if len(args) == 0 {
		return command{}, errUsage
	}
	switch {
	case args[0] == "install":
		return parseInstall(args[1:])
	case args[0] == "certificate":
		return parseCertificate(args[1:])
	case args[0] == "device" && len(args) > 1 && args[1] == "add":
		return parseAdd(args[2:])
	case args[0] == "device" && len(args) == 3 && args[1] == "revoke":
		a, err := netip.ParseAddr(args[2])
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return command{}, fmt.Errorf("%w: %q is not a device's address", errUsage, args[2])
		}
		return command{name: cmdRevoke, addr: a}, nil
	case len(args) == 2 && args[0] == "device" && args[1] == "list":
		return command{name: cmdList}, nil
	case args[0] == "admin" && len(args) > 1 && args[1] == "add":
		return parseAdminAdd(args[2:])
	case len(args) == 2 && args[0] == "admin" && args[1] == "list":
		return command{name: cmdAdminList}, nil
	case args[0] == "admin" && len(args) > 1 && args[1] == "remove":
		return parseAdminRemove(args[2:])
	case args[0] == "admin" && len(args) > 1 && args[1] == "codes":
		return parseAdminName(cmdAdminCodes, args[2:], func(*command, string) bool { return false })
	case args[0] == "backup":
		return parseBackup(args[1:])
	case args[0] == "notices":
		return parseNotices(args[1:])
	case args[0] == "audit":
		return parseAudit(args[1:])
	case args[0] == "restore":
		return parseRestore(args[1:])
	case args[0] == "ceiling":
		return parseCeiling(args[1:])
	case len(args) == 1 && args[0] == "remove":
		return command{name: cmdRemove}, nil
	case len(args) == 1 && args[0] == "check":
		return command{name: cmdCheck}, nil
	case len(args) == 1 && args[0] == "updates":
		return command{name: cmdUpdates}, nil
	case args[0] == "upgrade" && (len(args) == 1 || len(args) == 2 && args[1] == "--no-backup"):
		return command{name: cmdUpgrade, noBackup: len(args) == 2}, nil
	}
	return command{}, errUsage
}

// What --daily takes. dailyRun is for the daily backup's own unit.
const (
	dailyOn  = "on"
	dailyOff = "off"
	dailyRun = "run"
)

// parseBackup reads --setup alone, --daily alone, or one file with or
// without --check.
func parseBackup(args []string) (command, error) {
	c := command{name: cmdBackup}
	daily := false
	var setup, check bool
	fs := flag.NewFlagSet("borte backup", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	fs.BoolVar(&setup, "setup", false, "make the recovery code that opens this gate's backups")
	fs.BoolVar(&check, "check", false, "open a backup with its recovery code and say what it holds")
	fs.Func("daily", "make a backup every day: on or off", func(s string) error { c.daily, daily = s, true; return nil })
	if err := fs.Parse(args); err != nil {
		return command{}, flagError(err)
	}
	switch {
	case daily && (setup || check || fs.NArg() != 0):
		return command{}, fmt.Errorf("%w: --daily goes alone: Borte names each day's file itself", errUsage)
	case daily:
		if c.daily != dailyOn && c.daily != dailyOff && c.daily != dailyRun {
			return command{}, fmt.Errorf("%w: --daily takes on or off", errUsage)
		}
		c.name = cmdBackupDaily
		return c, nil
	case setup && (check || fs.NArg() != 0):
		return command{}, fmt.Errorf("%w: --setup goes alone: it makes the recovery code, and no backup", errUsage)
	case setup:
		c.name = cmdBackupCode
		return c, nil
	case fs.NArg() == 0 || fs.Arg(0) == "":
		return command{}, fmt.Errorf("%w: give the backup's file, such as /root/gate.backup", errUsage)
	case fs.NArg() > 1:
		return command{}, fmt.Errorf("%w: one file at a time: unexpected argument %q", errUsage, fs.Arg(1))
	case check:
		c.name = cmdBackupCheck
	}
	c.file = fs.Arg(0)
	return c, nil
}

// parseNotices reads which way notices go, and whether to turn it on or off;
// or --test alone; or nothing, to show where they go.
func parseNotices(args []string) (command, error) {
	c := command{name: cmdNotices}
	var telegram, mail bool
	fs := flag.NewFlagSet("borte notices", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	fs.BoolVar(&telegram, "telegram", false, "by Telegram")
	fs.BoolVar(&mail, "mail", false, "by mail")
	fs.BoolVar(&c.try, "test", false, "send a test now")
	fs.BoolVar(&c.off, "off", false, "turn them off")
	// What was given may be a secret, so no answer repeats it.
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return command{}, errUsage
	case err != nil || fs.NArg() != 0:
		return command{}, fmt.Errorf("%w: borte notices takes --telegram, --mail, --test and --off. It asks for the token or the password itself", errUsage)
	case c.try && (telegram || mail || c.off):
		return command{}, fmt.Errorf("%w: --test goes alone: it tries every way that is on", errUsage)
	case telegram && mail:
		return command{}, fmt.Errorf("%w: --telegram and --mail go one at a time", errUsage)
	case telegram:
		c.channel = notice.Telegram
	case mail:
		c.channel = notice.Mail
	}
	return c, nil
}

// parseAudit reads --check and the files it is about; or --to and a log
// server; or --off; or nothing, to say how the copy stands.
func parseAudit(args []string) (command, error) {
	c := command{name: cmdAudit}
	var check, to bool
	fs := flag.NewFlagSet("borte audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	fs.BoolVar(&check, "check", false, "say whether a copy of the audit log is whole")
	fs.BoolVar(&c.off, "off", false, "end the copy")
	fs.Func("to", "the log server the copy goes to", func(s string) (err error) {
		to = true
		c.host, c.port, err = logHost(s)
		return err
	})
	if err := fs.Parse(args); err != nil {
		return command{}, flagError(err)
	}
	c.files = fs.Args()
	switch {
	case check && (to || c.off) || to && c.off:
		return command{}, fmt.Errorf("%w: --to, --off and --check go one at a time", errUsage)
	case check && (len(c.files) == 0 || slices.Contains(c.files, "")):
		return command{}, fmt.Errorf("%w: give the copy's files, such as borte.log", errUsage)
	case check:
		c.name = cmdAuditCheck
	case len(c.files) != 0:
		return command{}, fmt.Errorf("%w: unexpected argument %q: borte audit takes --to HOST, --off, or --check and the files of a copy", errUsage, c.files[0])
	}
	return c, nil
}

// logHost reads a log server's name or address, with or without a port.
func logHost(text string) (host string, port int, err error) {
	host, port = strings.ToLower(text), logserver.Port
	if at, err := netip.ParseAddrPort(host); err == nil {
		host, port = at.Addr().String(), int(at.Port())
	} else if name, p, ok := strings.Cut(host, ":"); ok && !strings.Contains(p, ":") {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			n = 0
		}
		host, port = name, int(n) // #nosec G115 -- ParseUint with bit size 16 bounds it.
	}
	host = strings.TrimSuffix(host, ".") // as a sentence's end, or a full name's
	if a, err := netip.ParseAddr(host); err == nil && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified() && !a.IsMulticast() {
		host = a.String()
	} else if !hostname.Valid(host) {
		return "", 0, fmt.Errorf("%q is not a log server: give its name or its address, such as logs.example.org", text)
	}
	if port == 0 {
		return "", 0, fmt.Errorf("%q does not name a port", text)
	}
	return host, port, nil
}

// parseRestore reads a backup's file, a new name or address for the gate, and
// where the programs are, in any order.
func parseRestore(args []string) (command, error) {
	c := command{name: cmdRestore}
	fs := flag.NewFlagSet("borte restore", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	fs.StringVar(&c.endpoint, "endpoint", "", "the new name or address devices reach the gate at")
	programFlags(fs, &c)
	for {
		if err := fs.Parse(args); err != nil {
			return command{}, flagError(err)
		}
		if fs.NArg() == 0 {
			break
		}
		if c.file != "" {
			return command{}, fmt.Errorf("%w: one file at a time: unexpected argument %q", errUsage, fs.Arg(0))
		}
		c.file, args = fs.Arg(0), fs.Args()[1:]
	}
	if c.file == "" {
		return command{}, fmt.Errorf("%w: give the backup's file, such as /root/gate.backup", errUsage)
	}
	if c.endpoint != "" && !install.PlainEndpoint(c.endpoint) {
		return command{}, fmt.Errorf("%w: --endpoint must be a DNS name or a public IP address, without a port", errUsage)
	}
	if err := checkPrograms(c); err != nil {
		return command{}, err
	}
	return c, nil
}

// programFlags are where Borte's own programs are.
func programFlags(fs *flag.FlagSet, c *command) {
	fs.StringVar(&c.netd, "netd", "/usr/local/bin/borte-netd", "where borte-netd is installed")
	fs.StringVar(&c.borted, "borted", "/usr/local/bin/borted", "where borted is installed")
	fs.StringVar(&c.lookup, "lookup", "/usr/local/bin/borte-lookup", "where borte-lookup is installed")
	fs.StringVar(&c.certd, "certd", "/usr/local/bin/borte-certd", "where borte-certd is installed")
	fs.StringVar(&c.notice, "notice", "/usr/local/bin/borte-notice", "where borte-notice is installed")
	fs.StringVar(&c.log, "log", "/usr/local/bin/borte-log", "where borte-log is installed")
	fs.StringVar(&c.updates, "updates", "/usr/local/bin/borte-updates", "where borte-updates is installed")
	fs.StringVar(&c.proxy, "proxy", "/usr/local/bin/borte-proxy", "where borte-proxy is installed")
}

// checkPrograms holds each program to a file of its own.
func checkPrograms(c command) error {
	programs := []struct{ flag, path string }{{"--netd", c.netd}, {"--borted", c.borted}, {"--lookup", c.lookup},
		{"--certd", c.certd}, {"--notice", c.notice}, {"--log", c.log}, {"--updates", c.updates}, {"--proxy", c.proxy}}
	for i, p := range programs {
		if !install.PlainPath(p.path) {
			return fmt.Errorf("%w: %s must be an absolute path of letters, digits and -._/", errUsage, p.flag)
		}
		for _, other := range programs[:i] {
			if p.path == other.path {
				return fmt.Errorf("%w: %s and %s are two programs: they cannot be one file", errUsage, p.flag, other.flag)
			}
		}
	}
	return nil
}

func parseInstall(args []string) (command, error) {
	c := command{name: cmdInstall}
	fs := flag.NewFlagSet("borte install", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	var block string
	fs.StringVar(&c.endpoint, "endpoint", "", "the name or address devices reach the gate at")
	fs.StringVar(&c.pagesName, "name", "", "the pages' name inside the tunnel, such as gate.example.org")
	fs.IntVar(&c.port, "port", 51820, "the one UDP port the internet sees")
	fs.Func("allow", `a network and ports devices may ever reach: "10.20.0.0/16 tcp 22,443" (repeat for more)`, func(v string) error {
		r, err := install.ParseAllow(v)
		if err != nil {
			return errors.New(strings.TrimPrefix(err.Error(), install.ErrAnswers.Error()+": "))
		}
		c.allow = append(c.allow, r)
		return nil
	})
	fs.StringVar(&block, "block", "", "devices' addresses, a /24 or larger (default: a random free /24)")
	programFlags(fs, &c)
	if err := fs.Parse(args); err != nil {
		return command{}, flagError(err)
	}
	if fs.NArg() != 0 {
		return command{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	fs.Visit(func(f *flag.Flag) { c.portGiven = c.portGiven || f.Name == "port" })
	if c.pagesName != "" && !pages.ValidName(c.pagesName) {
		return command{}, fmt.Errorf("%w: --name must be a DNS name in small letters with at least one dot, such as gate.example.org", errUsage)
	}
	if c.endpoint != "" && !install.PlainEndpoint(c.endpoint) {
		return command{}, fmt.Errorf("%w: --endpoint must be a DNS name or a public IP address, without a port", errUsage)
	}
	if why := underPages(c.endpoint, c.pagesName); why != "" {
		return command{}, fmt.Errorf("%w: --name cannot be %s. %s", errUsage, c.pagesName, why)
	}
	if c.port < 1 || c.port > 65535 {
		return command{}, fmt.Errorf("%w: --port must be 1 to 65535", errUsage)
	}
	if err := checkPrograms(c); err != nil {
		return command{}, err
	}
	if block != "" {
		p, err := netip.ParsePrefix(block)
		if err != nil || p.Masked() != p {
			return command{}, fmt.Errorf("%w: --block must be a network such as 10.77.0.0/24", errUsage)
		}
		c.block = p
	}
	if len(c.missing()) != 0 {
		return c, nil // install asks for the rest
	}
	if err := c.fits(); err != nil {
		return command{}, fmt.Errorf("%w: %v", errUsage, err)
	}
	return c, nil
}

// fits says why install could not set the gate up like that, or nil. Plan
// checks what was not checked yet (port, endpoint, block, the ceiling) with the
// UIDs and resolvers it needs; a dry run here refuses early what it would
// refuse. A block chosen later stands in as one chosen clear of the ceiling,
// and the resolvers are read from the host at install.
func (c command) fits() error {
	dry := c.block
	if !dry.IsValid() {
		nets := make([]netip.Prefix, len(c.allow))
		for i, r := range c.allow {
			nets[i] = r.Network
		}
		var err error
		if dry, err = install.RandomBlock(nets); err != nil {
			return err
		}
	}
	if _, err := install.Plan(install.Answers{Endpoint: c.endpoint, Name: c.pagesName, Port: c.port, Ceiling: c.allow,
		Block: dry, BortedUID: 1, ProxyUID: 2, CertdUID: 3, NoticeUID: 4, UpdatesUID: 5, Binary: c.netd, Borted: c.borted, Kill: "/usr/bin/kill", Sysctl: "/usr/sbin/sysctl",
		Lookup: c.lookup, Certd: c.certd, Notice: c.notice, Log: c.log, Updates: c.updates, Proxy: c.proxy, Borte: "/usr/local/bin/borte", Directory: install.LetsEncrypt, Upstreams: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")},
		Installed: time.Now()}); err != nil {
		return errors.New(strings.TrimPrefix(err.Error(), "install: "))
	}
	return nil
}

// parseCertificate reads where the certificate comes from: Let's Encrypt,
// or the two files' paths, whose contents are checked when they are read.
// The DNS token is never taken here: it is typed, with no echo.
func parseCertificate(args []string) (command, error) {
	c := command{name: cmdCertificate}
	fs := flag.NewFlagSet("borte certificate", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	fs.StringVar(&c.chain, "chain", "", "the certificate for the pages' name and its chain, in PEM")
	fs.StringVar(&c.key, "key", "", "the certificate's private key, in PEM")
	fs.BoolVar(&c.letsEncrypt, "lets-encrypt", false, "get the certificate from Let's Encrypt, and keep it renewed")
	fs.BoolVar(&c.staging, "staging", false, "from Let's Encrypt's staging service, whose certificates browsers do not trust")
	fs.BoolVar(&c.places, "places", false, "for the web places' wildcard, not the pages")
	if err := fs.Parse(args); err != nil {
		return command{}, flagError(err)
	}
	if fs.NArg() != 0 {
		return command{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	switch {
	case c.letsEncrypt && (c.chain != "" || c.key != ""):
		return command{}, fmt.Errorf("%w: --lets-encrypt gets a certificate from Let's Encrypt, and --chain with --key gives one of your own: choose one", errUsage)
	case c.staging && !c.letsEncrypt:
		return command{}, fmt.Errorf("%w: --staging goes with --lets-encrypt", errUsage)
	case c.places && c.letsEncrypt:
		return command{}, fmt.Errorf("%w: --places goes with --chain and --key; --lets-encrypt alone has Borte get both certificates", errUsage)
	case c.letsEncrypt:
		return c, nil
	case c.places && c.chain == "" && c.key == "":
		return command{}, fmt.Errorf("%w: --places gives the web places a wildcard of your own: give --chain and --key", errUsage)
	case c.chain == "" && c.key == "":
		return command{}, fmt.Errorf("%w: give --lets-encrypt, or --chain and --key for a certificate of your own", errUsage)
	case c.chain == "" || c.key == "":
		return command{}, fmt.Errorf("%w: both --chain and --key are needed", errUsage)
	}
	if c.chain == c.key {
		return command{}, fmt.Errorf("%w: --chain and --key are two files: the key is kept apart from the certificate", errUsage)
	}
	return c, nil
}

func parseAdd(args []string) (command, error) {
	c := command{name: cmdAdd}
	fs := flag.NewFlagSet("borte device add", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	var key string
	fs.StringVar(&key, "public-key", "", "the device's public key, from its WireGuard app")
	if err := fs.Parse(args); err != nil {
		return command{}, flagError(err)
	}
	if fs.NArg() != 0 {
		return command{}, fmt.Errorf("%w: unexpected argument", errUsage)
	}
	if key != "" {
		k, err := devices.ParseKey(key)
		if err != nil {
			return command{}, fmt.Errorf("%w: %v", errUsage, err)
		}
		c.publicKey, c.remote = k, true
	}
	return c, nil
}

// parseAdminAdd reads the admin's name, if given here, and the device's
// public key, if they sent one.
func parseAdminAdd(args []string) (command, error) {
	c := command{name: cmdAdminAdd}
	fs := flag.NewFlagSet("borte admin add", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	var key string
	named := false
	fs.Func("name", "the admin's name", func(v string) error {
		c.adminName, named = v, true
		return nil
	})
	fs.StringVar(&key, "public-key", "", "the admin device's public key, from its WireGuard app")
	if err := fs.Parse(args); err != nil {
		return command{}, flagError(err)
	}
	if fs.NArg() != 0 {
		return command{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	if named && !admins.ValidName(c.adminName) {
		return command{}, fmt.Errorf("%w: --name: %v", errUsage, admins.ErrName)
	}
	if key != "" {
		k, err := devices.ParseKey(key)
		if err != nil {
			return command{}, fmt.Errorf("%w: %v", errUsage, err)
		}
		c.publicKey, c.remote = k, true
	}
	return c, nil
}

// parseAdminRemove reads one name and --revoke, in either order. A name
// that starts with a dash comes after --.
func parseAdminRemove(args []string) (command, error) {
	return parseAdminName(cmdAdminRemove, args, func(c *command, flag string) bool {
		c.revoke = c.revoke || flag == "--revoke" || flag == "-revoke"
		return flag == "--revoke" || flag == "-revoke"
	})
}

// parseAdminName reads one admin's name for the command name, and the flags
// that take reports it took.
func parseAdminName(name string, args []string, take func(c *command, flag string) bool) (command, error) {
	c := command{name: name}
	named, flags := false, true
	for _, a := range args {
		switch {
		case flags && a == "--":
			flags = false
		case flags && take(&c, a):
		case flags && strings.HasPrefix(a, "-"):
			return command{}, fmt.Errorf("%w: unknown flag %q", errUsage, a)
		case named:
			return command{}, fmt.Errorf("%w: one admin at a time: unexpected argument %q", errUsage, a)
		default:
			c.adminName, named = a, true
		}
	}
	if !named {
		return command{}, fmt.Errorf("%w: the admin's name is needed. See them: borte admin list", errUsage)
	}
	if !admins.ValidName(c.adminName) {
		return command{}, fmt.Errorf("%w: %v", errUsage, admins.ErrName)
	}
	return c, nil
}

// flagError turns the flag package's error into one line for the person:
// -h asks only for the usage text.
func flagError(err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return errUsage
	}
	return fmt.Errorf("%w: %v", errUsage, err)
}
