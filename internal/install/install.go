// Package install turns root's answers at install into the exact files
// Borte's services run from: the system users, the ceiling, the systemd
// units with their sandboxes and sockets, and the kernel settings.
//
// Plan is pure: it returns each file's path, owner, mode and content, so the
// whole installation can be read and tested before anything is written.
// Applying it is the root CLI's job.
package install

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/inside"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/lookup"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/wgconf"
)

// Answers is what root decides at install.
type Answers struct {
	Endpoint   string         // the gateway's public name or address, for devices' configurations
	Name       string         // the pages' name, such as gate.example.org
	Port       int            // the one UDP port
	Ceiling    []ceiling.Rule // what devices may ever reach
	Block      netip.Prefix   // devices' addresses, chosen by ChooseBlock
	BortedUID  uint32         // from the system users Plan creates
	ProxyUID   uint32         //
	Binary     string         // where borte-netd is installed
	Borted     string         // where borted is installed
	Kill       string         // where kill is, for systemd to have borted read its certificate again
	Sysctl     string         // where sysctl is, to turn forwarding on once the firewall is in place
	Lookup     string         // where borte-lookup is installed
	Certd      string         // where borte-certd is installed
	CertdUID   uint32         // from the system users Plan creates
	Notice     string         // where borte-notice is installed
	NoticeUID  uint32         // from the system users Plan creates
	Log        string         // where borte-log is installed
	Updates    string         // where borte-updates is installed
	UpdatesUID uint32         // from the system users Plan creates
	Proxy      string         // where borte-proxy is installed
	Borte      string         // where borte, root's own program, is installed
	Directory  string         // the CA's ACME directory, LetsEncrypt in every installation
	Installed  time.Time      // now: the settings keep it for the gate's page
	// Upstreams are the host's resolvers, from /etc/resolv.conf, which
	// borte-lookup asks in order.
	Upstreams []netip.AddrPort
	// ForwardOnlyTunnel is set when the host forwarded nothing before Borte:
	// borte-netd then drops forwarding that does not involve the tunnel, so
	// Borte turning forwarding on does not make the host a router.
	ForwardOnlyTunnel bool
}

// File is one file to write.
type File struct {
	Path    string
	Owner   string // user name, resolved when applying
	Group   string
	Mode    uint32
	Content string
}

// Fixed paths.
const (
	SysusersPath = "/etc/sysusers.d/borte.conf"
	CeilingPath  = ceiling.Path
	SettingsPath = "/etc/borte/install.json"
	NetdStateDir = "/var/lib/borte-netd"
	BortedDir    = "/var/lib/borted"
	CertdDir     = "/var/lib/borte-certd"
	BackupDir    = "/var/lib/borte-backup" // root's alone: what its backups are made with
	ModulesPath  = "/etc/modules-load.d/borte.conf"
	UnitDir      = "/etc/systemd/system"
	MainSocket   = "/run/borte-netd/main.sock"
	QuestionSock = "/run/borte-netd/question.sock"
)

// borted's listeners: systemd binds them and passes them by these names,
// each on its own tunnel address at HTTPSPort.
const (
	AdminListener = "admin"
	PagesListener = "pages"
	HTTPSPort     = 443
)

// borted's resolver: systemd binds its two sockets on the pages address at
// DNSPort and passes them by these names. They take two socket units,
// because a unit gives every socket it holds the same name.
const (
	DNSDatagram = "dns-udp"
	DNSStream   = "dns-tcp"
	DNSPort     = 53
)

// borte-lookup's one listener: systemd makes it at LookupSocket and passes
// it by this name.
const (
	LookupListener = "lookup"
	LookupSocket   = "/run/borte-lookup/lookup.sock"
)

// borte-certd's two listeners: systemd makes each at its path and passes
// it by its name. borted orders the pages' certificate on the first,
// borte-proxy the web places' on the second.
const (
	CertdListener       = "certd"
	CertdSocket         = "/run/borte-certd/certd.sock"
	CertdPlacesListener = "places"
	CertdPlacesSocket   = "/run/borte-certd/places.sock"
)

// TokenCredential is the name under which systemd hands borte-certd the
// DNS token root gave, decrypted for it alone. systemd finds it by this
// name at TokenPath; until root gives one there is no such file, and
// borte-certd starts without a token.
const (
	TokenCredential = "borte-certd.desec-token"
	TokenPath       = "/etc/credstore.encrypted/" + TokenCredential
)

// borte-certd's units. Only its two sockets are enabled: borte-certd runs
// when borted or root first asks, and contacts nothing until then.
const (
	CertdSocketUnit       = "borte-certd.socket"
	CertdPlacesSocketUnit = "borte-certd-places.socket"
	CertdUnit             = "borte-certd.service"
)

// borte-notice's two listeners: systemd makes each at its path and passes it
// by its name. borted tells what happened on the first. On the second root's
// command asks alone, for only root turns notices on.
const (
	NoticeListener     = "notice"
	NoticeSocket       = "/run/borte-notice/notice.sock"
	NoticeRootListener = "root"
	NoticeRootSocket   = "/run/borte-notice/root.sock"
)

// borte-notice's units. An installation writes them, and none runs until
// root's command turns a channel on: a gate without notices has no such
// process and no such socket.
const (
	NoticeSocketUnit     = "borte-notice.socket"
	NoticeRootSocketUnit = "borte-notice-root.socket"
	NoticeUnit           = "borte-notice.service"
)

// NoticeSockets are borte-notice's socket units, on and off together:
// borte-notice takes no start with one of them missing.
var NoticeSockets = []string{NoticeSocketUnit, NoticeRootSocketUnit}

// TelegramCredential and MailCredential are the names under which systemd
// hands borte-notice each channel's settings, the bot's token and the mail
// password among them, decrypted for it alone. A channel that is off has no
// such file.
const (
	TelegramCredential = "borte-notice.telegram"
	MailCredential     = "borte-notice.mail"
	TelegramPath       = "/etc/credstore.encrypted/" + TelegramCredential
	MailPath           = "/etc/credstore.encrypted/" + MailCredential
)

// borte-log's one listener: systemd makes it at LogSocket and passes it by
// this name.
const (
	LogListener = "log"
	LogSocket   = "/run/borte-log/log.sock"
)

// borte-log's units. An installation writes them, and neither runs until
// root's command names a log server for the audit log's copy: a gate without
// one has no such process and no such socket.
const (
	LogSocketUnit = "borte-log.socket"
	LogUnit       = "borte-log.service"
)

// borte-log takes the log server from this variable. LogDropIn, which root's
// command writes, sets it and lets borte-log reach that address: without the
// file it knows of no server and reaches none.
const (
	LogServerVariable = "BORTE_LOG_SERVER"
	LogDropIn         = UnitDir + "/" + LogUnit + ".d/server.conf"
)

// borte-updates' one listener: systemd makes it at UpdatesSocket and passes it
// by this name. borted asks on it for the gate's page, and root's command for
// root.
const (
	UpdatesListener = "updates"
	UpdatesSocket   = "/run/borte-updates/updates.sock"
)

// borte-updates' units. The socket is there from the start, so that an admin
// may look for a newer release on the gate's page. Nothing runs, and nobody
// hears of the gate, until one does.
const (
	UpdatesSocketUnit = "borte-updates.socket"
	UpdatesUnit       = "borte-updates.service"
)

// CertdSockets are borte-certd's socket units. Root's commands turn both on
// and off together: borte-certd takes no start with one of them missing.
var CertdSockets = []string{CertdSocketUnit, CertdPlacesSocketUnit}

// LetsEncrypt is Let's Encrypt's ACME directory, the CA every installation
// orders from. LetsEncryptStaging is its staging service, whose
// certificates no browser trusts: root chooses it to try the DNS step
// without using up a production limit.
const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// borte-certd takes the CA's directory from this variable, which its unit
// sets. A drop-in at StagingDropIn sets it again, to the staging service.
const (
	DirectoryVariable = "BORTE_CERTD_DIRECTORY"
	StagingDropIn     = UnitDir + "/" + CertdUnit + ".d/staging.conf"
)

// borted's root socket: systemd makes it at RootSocket, root's alone, and
// passes it by this name. Root's command line asks borted over it.
const (
	RootListener = "root"
	RootSocket   = "/run/borted/root.sock"
)

// SealCredential is where systemd keeps borted's sealing key, encrypted
// and bound to the host's TPM2 when it has one. systemd decrypts it for
// borted alone, under the name seal.Credential.
const SealCredential = "/etc/credstore.encrypted/borted.seal"

// SettingsCredential is the name under which systemd hands borted a copy of
// the settings file at each start: what a new device's configuration needs,
// such as the gateway's endpoint and the networks a device routes.
const SettingsCredential = "settings"

// Units are the unit names, in the order systemctl enables them.
var Units = []string{"borte-netd-main.socket", "borte-netd-question.socket", "borte-netd.service", "borte-forwarding.service",
	"borted-admin.socket", "borted-pages.socket", "borted-dns-udp.socket", "borted-dns-tcp.socket",
	"borted-root.socket", "borte-lookup.socket", LookupUnit, CertdSocketUnit, CertdPlacesSocketUnit,
	ProxyHTTPSUnit, ProxyHTTPUnit, ProxyBortedUnit, ProxyUnit, UpdatesSocketUnit, BortedUnit}

// The daily backup's units. An installation writes them, and neither runs
// until root's command enables the timer.
const (
	BackupUnit  = "borte-backup.service"
	BackupTimer = "borte-backup.timer"
)

// Optional are the units an installation writes and leaves off: root's
// commands enable them. Started are the services no command ever enables:
// their sockets start four of them, and a timer the fifth.
var (
	Optional = append([]string{BackupTimer, LogSocketUnit}, NoticeSockets...)
	Started  = []string{CertdUnit, NoticeUnit, LogUnit, UpdatesUnit, BackupUnit}
)

// LookupUnit is borte-lookup's service.
const LookupUnit = "borte-lookup.service"

// BortedUnit is borted's service, which root's commands reload.
const BortedUnit = "borted.service"

// borte-proxy's listeners: systemd binds the web places' address at
// HTTPSPort and at HTTPPort, which only leads to HTTPS, and makes the
// socket borted asks on at ProxySocket. It passes them by these names.
const (
	ProxyHTTPSListener  = "https"
	ProxyHTTPListener   = "http"
	ProxyBortedListener = "borted"
	HTTPPort            = 80
	ProxySocket         = "/run/borte-proxy/borted.sock"
)

// ProxyDir is borte-proxy's directory, which holds the web places' wildcard
// and its key, and ProxyUnit its service, which root's commands reload. The
// other three are its sockets' units, one for each listener's name.
const (
	ProxyDir        = "/var/lib/borte-proxy"
	ProxyUnit       = "borte-proxy.service"
	ProxyHTTPSUnit  = "borte-proxy-https.socket"
	ProxyHTTPUnit   = "borte-proxy-http.socket"
	ProxyBortedUnit = "borte-proxy-borted.socket"
)

// ErrAnswers is returned for answers Plan refuses.
var ErrAnswers = errors.New("install: an answer cannot be used")

// Settings is what the root CLI keeps for later commands: enough to write a
// device's configuration and to check the pages' certificate, and when
// Borte was installed, for the gate's page. It holds no secret.
type Settings struct {
	Endpoint   string         `json:"endpoint"`
	Name       string         `json:"name"`
	Port       int            `json:"port"`
	Block      netip.Prefix   `json:"block"`
	Pages      netip.Addr     `json:"pages"`
	Admin      netip.Addr     `json:"admin"`
	Places     netip.Addr     `json:"places"`
	AllowedIPs []netip.Prefix `json:"allowed_ips"`
	Installed  time.Time      `json:"installed"` // in UTC, to the second
}

// Gateway returns the gateway's three tunnel addresses: the block's
// first three hosts, for the pages, the admin page and the web places.
func Gateway(block netip.Prefix) (pages, admin, places netip.Addr) {
	a := block.Addr().Next()
	return a, a.Next(), a.Next().Next()
}

// DeviceAddr reports whether a may be a device's address in block: inside
// it, not its first address, not one of the gateway's three and, for IPv4,
// not its last. borte-netd's engine holds the same rule.
func DeviceAddr(block netip.Prefix, a netip.Addr) bool {
	if !block.Contains(a) || a == block.Addr() {
		return false
	}
	pages, admin, places := Gateway(block)
	if a == pages || a == admin || a == places {
		return false
	}
	return !a.Is4() || a != last4(block)
}

// DeviceAddrs yields every address a device may take in block, lowest
// first.
func DeviceAddrs(block netip.Prefix) iter.Seq[netip.Addr] {
	return func(yield func(netip.Addr) bool) {
		for a := block.Addr(); block.Contains(a); a = a.Next() {
			if DeviceAddr(block, a) && !yield(a) {
				return
			}
		}
	}
}

func last4(block netip.Prefix) netip.Addr {
	b := block.Addr().As4()
	host := 32 - block.Bits()
	for i := 3; i >= 0 && host > 0; i-- {
		n := min(host, 8)
		b[i] |= byte(1<<n - 1)
		host -= n
	}
	return netip.AddrFrom4(b)
}

// Peer is the gateway's name or address and its port, as a device's
// configuration takes it: an IPv6 address in brackets.
func (s Settings) Peer() string { return net.JoinHostPort(s.Endpoint, strconv.Itoa(s.Port)) }

// Plan returns every file the installation writes, in writing order.
func Plan(a Answers) ([]File, error) {
	if a.Port < 1 || a.Port > 65535 || !apart(a.BortedUID, a.ProxyUID, a.CertdUID, a.NoticeUID, a.UpdatesUID) ||
		!a.Block.IsValid() || a.Block.Masked() != a.Block || a.Block.Bits() > a.Block.Addr().BitLen()-3 || ceiling.Refused(a.Block) ||
		!plainPrograms(a.Binary, a.Borted, a.Lookup, a.Certd, a.Notice, a.Log, a.Updates, a.Proxy, a.Borte) || !plainPath(a.Sysctl) || !plainPath(a.Kill) ||
		!plainEndpointHost(a.Endpoint) || len(a.Ceiling) == 0 || !pages.ValidName(a.Name) || !validUpstreams(a.Upstreams, a.Block) ||
		!plainDirectory(a.Directory) || a.Installed.IsZero() {
		return nil, ErrAnswers
	}
	limit, err := ceilingText(a.Ceiling)
	if err != nil {
		return nil, err
	}
	c, err := ceiling.Parse([]byte(limit))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAnswers, err)
	}
	if c.Overlaps(a.Block) {
		return nil, fmt.Errorf("%w: the tunnel block is inside the ceiling", ErrAnswers)
	}
	pagesAddr, admin, places := Gateway(a.Block)
	routes := allowedIPs(a.Block, a.Ceiling)
	if len(routes) > wgconf.MaxAllowedIPs {
		return nil, fmt.Errorf("%w: more networks than one device configuration routes (%d)", ErrAnswers, wgconf.MaxAllowedIPs)
	}
	settings, err := SettingsFile(Settings{
		Endpoint: a.Endpoint, Name: a.Name, Port: a.Port, Block: a.Block, Pages: pagesAddr, Admin: admin, Places: places,
		AllowedIPs: routes, Installed: a.Installed.UTC().Truncate(time.Second),
	})
	if err != nil {
		return nil, err
	}
	return []File{
		SysusersFile(),
		{CeilingPath, "root", "borte-netd", 0o640, limit},
		{ModulesPath, "root", "root", 0o644, "# Borte's tunnel.\nwireguard\n"},
		{UnitDir + "/" + Units[0], "root", "root", 0o644, socketUnit("borted's socket", MainSocket, "main", "borted")},
		{UnitDir + "/" + Units[1], "root", "root", 0o644, socketUnit("borte-proxy's socket", QuestionSock, "question", "borte-proxy")},
		{UnitDir + "/" + Units[2], "root", "root", 0o644, serviceUnit(a, pagesAddr, admin, places)},
		{UnitDir + "/" + Units[3], "root", "root", 0o644, forwardingUnit(a)},
		{UnitDir + "/" + Units[4], "root", "root", 0o644,
			listenerUnit("Borte pages: the listener of the admin page", "ListenStream", AdminListener, netip.AddrPortFrom(admin, HTTPSPort), a.Block, BortedUnit)},
		{UnitDir + "/" + Units[5], "root", "root", 0o644,
			listenerUnit("Borte pages: the listener of the pages", "ListenStream", PagesListener, netip.AddrPortFrom(pagesAddr, HTTPSPort), a.Block, BortedUnit)},
		{UnitDir + "/" + Units[6], "root", "root", 0o644,
			listenerUnit("Borte pages: the listener of the resolver over UDP", "ListenDatagram", DNSDatagram, netip.AddrPortFrom(pagesAddr, DNSPort), a.Block, BortedUnit)},
		{UnitDir + "/" + Units[7], "root", "root", 0o644,
			listenerUnit("Borte pages: the listener of the resolver over TCP", "ListenStream", DNSStream, netip.AddrPortFrom(pagesAddr, DNSPort), a.Block, BortedUnit)},
		{UnitDir + "/" + Units[8], "root", "root", 0o644, rootSocketUnit()},
		{UnitDir + "/" + Units[9], "root", "root", 0o644, lookupSocketUnit()},
		{UnitDir + "/" + Units[10], "root", "root", 0o644, lookupUnit(a)},
		{UnitDir + "/" + Units[11], "root", "root", 0o644,
			askSocketUnit("Borte certificates: borted's socket", CertdSocket, CertdListener, "borted", CertdUnit)},
		{UnitDir + "/" + Units[12], "root", "root", 0o644,
			askSocketUnit("Borte certificates: borte-proxy's socket", CertdPlacesSocket, CertdPlacesListener, "borte-proxy", CertdUnit)},
		{UnitDir + "/" + CertdUnit, "root", "root", 0o644, certdUnit(a)},
		{UnitDir + "/" + ProxyHTTPSUnit, "root", "root", 0o644,
			listenerUnit("Borte web places: the listener over HTTPS", "ListenStream", ProxyHTTPSListener, netip.AddrPortFrom(places, HTTPSPort), a.Block, ProxyUnit)},
		{UnitDir + "/" + ProxyHTTPUnit, "root", "root", 0o644,
			listenerUnit("Borte web places: the listener that leads to HTTPS", "ListenStream", ProxyHTTPListener, netip.AddrPortFrom(places, HTTPPort), a.Block, ProxyUnit)},
		{UnitDir + "/" + ProxyBortedUnit, "root", "root", 0o644, proxySocketUnit()},
		{UnitDir + "/" + ProxyUnit, "root", "root", 0o644, proxyUnit(a, places)},
		{UnitDir + "/" + BortedUnit, "root", "root", 0o644, bortedUnit(a, pagesAddr, admin, places)},
		{UnitDir + "/" + NoticeSocketUnit, "root", "root", 0o644,
			askSocketUnit("Borte notices: borted's socket", NoticeSocket, NoticeListener, "borted", NoticeUnit)},
		{UnitDir + "/" + NoticeRootSocketUnit, "root", "root", 0o644,
			askSocketUnit("Borte notices: root's socket", NoticeRootSocket, NoticeRootListener, "root", NoticeUnit)},
		{UnitDir + "/" + NoticeUnit, "root", "root", 0o644, noticeUnit(a)},
		{UnitDir + "/" + LogSocketUnit, "root", "root", 0o644,
			askSocketUnit("Borte audit log's copy: borted's socket", LogSocket, LogListener, "borted", LogUnit)},
		{UnitDir + "/" + LogUnit, "root", "root", 0o644, logUnit(a)},
		{UnitDir + "/" + UpdatesSocketUnit, "root", "root", 0o644,
			askSocketUnit("Borte updates: borted's and root's socket", UpdatesSocket, UpdatesListener, "borted", UpdatesUnit)},
		{UnitDir + "/" + UpdatesUnit, "root", "root", 0o644, updatesUnit(a)},
		{UnitDir + "/" + BackupUnit, "root", "root", 0o644, backupUnit(a)},
		{UnitDir + "/" + BackupTimer, "root", "root", 0o644, backupTimer},
		// Last: the settings file marks a finished installation.
		settings,
	}, nil
}

// SettingsFile is the settings as Plan writes them, the last file.
func SettingsFile(s Settings) (File, error) {
	b, err := json.MarshalIndent(s, "", "  ")
	return File{SettingsPath, "root", "root", 0o644, string(b) + "\n"}, err
}

// Programs are Borte's own, by name, and DocDir is where a release's archive
// puts its licences. The archive goes into /usr/local.
var Programs = []string{"borte", "borte-certd", "borte-log", "borte-lookup", "borte-netd", "borte-notice", "borte-proxy", "borte-updates", "borted"}

const DocDir = "/usr/local/share/doc/borte"

// UnfinishedPath is there while Borte is being set up or taken off, and says
// what the server was like before: a command cut off in the middle, as by a
// power cut, is gone on with from it.
const UnfinishedPath = "/etc/borte/unfinished.json"

// UpgradeDir is there while the gate is upgraded, or after that was cut off:
// root's alone, with a copy of all the upgrade changes.
const UpgradeDir = "/var/lib/borte-upgrade"

// Brought are the paths of Borte's own on a server, but for its programs:
// Plan's files, what root's commands add to them, and the programs'
// directories. A server without Borte has none of them.
func Brought() (files, dirs []string) {
	files = []string{SysusersPath, CeilingPath, ModulesPath, StagingDropIn, LogDropIn, SealCredential, TokenPath, TelegramPath, MailPath, SettingsPath}
	for _, u := range slices.Concat(Units, Optional, Started) {
		files = append(files, UnitDir+"/"+u)
	}
	return files, []string{NetdStateDir, BortedDir, ProxyDir, CertdDir, BackupDir, UpgradeDir}
}

// forwardingUnit turns forwarding on at every boot only once borte-netd
// is ready, so its firewall, and with ForwardOnlyTunnel its drop of every
// other forwarded packet, is in place first. A sysctl.d file would turn it
// on early in boot, before the firewall, for every interface. It runs as a
// passing user of its own, not root, with CAP_NET_ADMIN alone: the kernel
// takes the forwarding setting only from a holder of that capability.
func forwardingUnit(a Answers) string {
	setting := "net.ipv4.ip_forward=1"
	if a.Block.Addr().Is6() {
		setting = "net.ipv6.conf.all.forwarding=1"
	}
	return `[Unit]
Description=Borte: forward devices' packets once borte-netd's firewall is in place
Requires=borte-netd.service
After=borte-netd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=` + a.Sysctl + ` -q -w ` + setting + `
DynamicUser=yes
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
`
}

// sysusers creates Borte's six users: none has a shell, a password or a home
// outside its state directory. borte-notice and borte-updates keep nothing and
// have none.
const sysusers = `# Borte's system users. None has a shell or a password.
u borte-netd - "Borte network helper" /var/lib/borte-netd /usr/sbin/nologin
u borted - "Borte pages" /var/lib/borted /usr/sbin/nologin
u borte-proxy - "Borte web places" /var/lib/borte-proxy /usr/sbin/nologin
u borte-certd - "Borte certificates" /var/lib/borte-certd /usr/sbin/nologin
u borte-notice - "Borte notices" - /usr/sbin/nologin
u borte-updates - "Borte updates" - /usr/sbin/nologin
`

func ceilingText(rules []ceiling.Rule) (string, error) {
	var b strings.Builder
	b.WriteString("# Borte ceiling: what devices may ever reach. Only root may change it.\n")
	b.WriteString("borte-ceiling v1\n")
	for _, r := range rules {
		if r.Proto != ceiling.TCP && r.Proto != ceiling.UDP || len(r.Ports) == 0 {
			return "", ErrAnswers
		}
		ports := make([]string, len(r.Ports))
		for i, p := range r.Ports {
			ports[i] = p.String()
		}
		fmt.Fprintf(&b, "allow %s %s %s\n", r.Network, r.Proto, strings.Join(ports, ","))
	}
	return b.String(), nil
}

// allowedIPs is what a device routes into the tunnel: the block, and every
// network of the ceiling once, in the ceiling's order.
func allowedIPs(block netip.Prefix, rules []ceiling.Rule) []netip.Prefix {
	out := []netip.Prefix{block}
	for _, r := range rules {
		if r.Network.Addr().Is4() == block.Addr().Is4() && !slices.Contains(out, r.Network) {
			out = append(out, r.Network)
		}
	}
	return out
}

func socketUnit(what, path, name, group string) string {
	return `[Unit]
Description=Borte network helper: ` + what + `

[Socket]
ListenSequentialPacket=` + path + `
FileDescriptorName=` + name + `
SocketUser=root
SocketGroup=` + group + `
SocketMode=0660
DirectoryMode=0755
RemoveOnStop=yes
Service=borte-netd.service

[Install]
WantedBy=sockets.target
`
}

// serviceUnit runs borte-netd as its own user with CAP_NET_ADMIN and
// nothing else, in a sandbox that leaves it its state directory, the
// ceiling to read, and netlink.
func serviceUnit(a Answers, pagesAddr, admin, places netip.Addr) string {
	args := []string{
		a.Binary,
		"-port", strconv.Itoa(a.Port),
		"-block", a.Block.String(),
		"-pages", pagesAddr.String(), "-admin", admin.String(), "-places", places.String(),
		"-borted-uid", strconv.FormatUint(uint64(a.BortedUID), 10),
		"-proxy-uid", strconv.FormatUint(uint64(a.ProxyUID), 10),
		"-certd-uid", strconv.FormatUint(uint64(a.CertdUID), 10),
		"-notice-uid", strconv.FormatUint(uint64(a.NoticeUID), 10),
		"-updates-uid", strconv.FormatUint(uint64(a.UpdatesUID), 10),
	}
	for _, u := range a.Upstreams {
		args = append(args, "-resolver", u.String())
	}
	args = append(args, "-state-dir", NetdStateDir)
	if a.ForwardOnlyTunnel {
		args = append(args, "-forward-only-tunnel")
	}
	return `[Unit]
Description=Borte network helper
Requires=borte-netd-main.socket borte-netd-question.socket
After=network-online.target borte-netd-main.socket borte-netd-question.socket
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
User=borte-netd
Group=borte-netd
ExecStart=` + strings.Join(args, " ") + `
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
StateDirectory=borte-netd
StateDirectoryMode=0700
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX AF_NETLINK
IPAddressDeny=any
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`
}

// listenerUnit binds one of borted's or borte-proxy's listeners on its
// tunnel address before that address exists (FreeBind), and admits devices'
// addresses only, for a datagram socket both ways. systemd holds the
// socket's address list apart from the service's, so the list is set here,
// on the socket. listen is ListenStream or ListenDatagram.
func listenerUnit(what, listen, name string, at netip.AddrPort, block netip.Prefix, service string) string {
	return `[Unit]
Description=` + what + `

[Socket]
` + listen + `=` + at.String() + `
FileDescriptorName=` + name + `
FreeBind=yes
IPAddressAllow=` + block.String() + `
IPAddressDeny=any
Service=` + service + `

[Install]
WantedBy=sockets.target
`
}

// rootSocketUnit makes borted's root socket: root's alone, in a directory
// only root may enter. borted admits UID 0 alone on it as well.
func rootSocketUnit() string {
	return `[Unit]
Description=Borte pages: root's socket

[Socket]
ListenSequentialPacket=` + RootSocket + `
FileDescriptorName=` + RootListener + `
SocketUser=root
SocketGroup=root
SocketMode=0600
DirectoryMode=0700
RemoveOnStop=yes
Service=` + BortedUnit + `

[Install]
WantedBy=sockets.target
`
}

// lookupSocketUnit makes borte-lookup's socket: root's, and only borted's
// group may connect to it. borte-lookup admits borted's UID alone.
func lookupSocketUnit() string {
	return `[Unit]
Description=Borte lookup: borted's socket

[Socket]
ListenSequentialPacket=` + LookupSocket + `
FileDescriptorName=` + LookupListener + `
SocketUser=root
SocketGroup=borted
SocketMode=0660
DirectoryMode=0755
RemoveOnStop=yes
Service=` + LookupUnit + `

[Install]
WantedBy=sockets.target
`
}

// lookupUnit runs borte-lookup as a user systemd makes for it alone, with
// no capability, no file and no secret, able to reach the host's resolvers
// and nothing else. It has no user namespace of its own, so the UID it
// reads from a connection is borted's real one.
func lookupUnit(a Answers) string {
	args := []string{a.Lookup, "-borted-uid", strconv.FormatUint(uint64(a.BortedUID), 10)}
	var addrs []netip.Addr
	for _, u := range a.Upstreams {
		args = append(args, "-upstream", u.String())
		addrs = append(addrs, u.Addr())
	}
	return `[Unit]
Description=Borte lookup: passes devices' DNS queries to the host's resolvers
Requires=borte-lookup.socket
After=borte-lookup.socket

[Service]
Type=notify
NotifyAccess=main
DynamicUser=yes
ExecStart=` + strings.Join(args, " ") + `
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=` + families(addrs) + `
IPAddressAllow=` + strings.Join(resolvers(a), " ") + `
IPAddressDeny=any
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`
}

// families is the socket families a service that connects to addrs needs:
// Unix sockets, and each address family among addrs once.
func families(addrs []netip.Addr) string {
	out := []string{"AF_UNIX"}
	for _, a := range addrs {
		family := "AF_INET"
		if a.Is6() {
			family = "AF_INET6"
		}
		if !slices.Contains(out, family) {
			out = append(out, family)
		}
	}
	return strings.Join(out, " ")
}

// validUpstreams holds the resolvers to what borte-lookup takes: one to
// three plain addresses, each named once, and none in the devices' block,
// where a device could stand in for a resolver.
func validUpstreams(ups []netip.AddrPort, block netip.Prefix) bool {
	if len(ups) == 0 || len(ups) > lookup.MaxUpstreams {
		return false
	}
	for i, u := range ups {
		if !lookup.ValidUpstream(u) || block.Contains(u.Addr()) || slices.Contains(ups[:i], u) {
			return false
		}
	}
	return true
}

// askSocketUnit makes one of the sockets borte-certd, borte-notice, borte-log
// and borte-updates answer on: root's, and only group may connect to it. The
// service admits that user's UID alone on it, and borte-updates root's too.
func askSocketUnit(what, path, name, group, service string) string {
	mode := "0660"
	if group == "root" {
		mode = "0600"
	}
	return `[Unit]
Description=` + what + `

[Socket]
ListenSequentialPacket=` + path + `
FileDescriptorName=` + name + `
SocketUser=root
SocketGroup=` + group + `
SocketMode=` + mode + `
DirectoryMode=0755
RemoveOnStop=yes
Service=` + service + `

[Install]
WantedBy=sockets.target
`
}

// certdUnit runs borte-certd as its own user with no capability. It
// starts when borted or root first asks, and only once borte-netd is ready,
// so the output chain that holds its UID is in the kernel first. It has no
// user namespace of its own, so the UID it reads from a connection is
// borted's or borte-proxy's real one. It reaches the internet, as borte-notice
// and borte-updates do and no other of Borte's, and systemd fences it apart from
// borte-netd: it may reach no network inside, no address of the tunnel and
// none of the ceiling's, but the host's resolvers. The DNS token is loaded by
// name, so a gate with none yet starts it all the same. The CA's directory is
// a variable of the unit, so the staging drop-in can set it again.
func certdUnit(a Answers) string {
	args := []string{a.Certd,
		"-borted-uid", strconv.FormatUint(uint64(a.BortedUID), 10),
		"-proxy-uid", strconv.FormatUint(uint64(a.ProxyUID), 10),
		"-name", a.Name,
		"-directory", "${" + DirectoryVariable + "}",
	}
	for _, u := range a.Upstreams {
		args = append(args, "-resolver", u.String())
	}
	args = append(args, "-state-dir", CertdDir)
	return `[Unit]
Description=Borte certificates: orders the gate's certificates from the CA
Requires=` + strings.Join(CertdSockets, " ") + ` borte-netd.service
After=` + strings.Join(CertdSockets, " ") + ` borte-netd.service network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
User=borte-certd
Group=borte-certd
Environment=` + DirectoryVariable + `=` + a.Directory + `
ExecStart=` + strings.Join(args, " ") + `
LoadCredentialEncrypted=` + TokenCredential + `
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
StateDirectory=borte-certd
StateDirectoryMode=0700
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressAllow=` + strings.Join(resolvers(a), " ") + `
IPAddressDeny=` + strings.Join(deniedNetworks(a), " ") + `
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
Restart=on-failure
RestartSec=2
`
}

// Staging is the drop-in at StagingDropIn that has borte-certd order from
// Let's Encrypt's staging service. Root's command writes it for --staging
// and removes it otherwise.
func Staging() string {
	return `# Written by: borte certificate --lets-encrypt --staging
# borte-certd orders from Let's Encrypt's staging service, whose
# certificates no browser trusts. The command without --staging removes
# this file, and borte-certd orders from Let's Encrypt again.
[Service]
Environment=` + DirectoryVariable + `=` + LetsEncryptStaging + `
`
}

// noticeUnit runs borte-notice, which sends Borte's notices, as its own user
// with no capability, in borte-certd's sandbox and behind its fence. It starts
// when borted or root first asks, and only once borte-netd holds its UID. It
// keeps nothing, so it may write nowhere. Each channel's settings are loaded
// by name, and one that is off has none.
//
// systemd starts it as often as it has to: each change of root's is a start,
// and after five in ten seconds systemd would leave it off, sockets and all,
// until somebody looked. RestartSec keeps one that fails from spinning.
func noticeUnit(a Answers) string {
	return `[Unit]
Description=Borte notices: sends them by Telegram or mail
StartLimitIntervalSec=0
Requires=` + strings.Join(NoticeSockets, " ") + ` borte-netd.service
After=` + strings.Join(NoticeSockets, " ") + ` borte-netd.service network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
User=borte-notice
Group=borte-notice
ExecStart=` + a.Notice + ` -borted-uid ` + strconv.FormatUint(uint64(a.BortedUID), 10) + ` -name ` + a.Name + `
LoadCredentialEncrypted=` + TelegramCredential + `
LoadCredentialEncrypted=` + MailCredential + `
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressAllow=` + strings.Join(resolvers(a), " ") + `
IPAddressDeny=` + strings.Join(deniedNetworks(a), " ") + `
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
Restart=on-failure
RestartSec=2
`
}

// updatesUnit runs borte-updates, which asks GitHub for the newest release, as
// its own user with no capability, in borte-notice's sandbox and behind its
// fence. It holds no secret, so none is loaded. It starts when borted or root
// asks, and ends by itself when nobody does; systemd starts it as often as it
// has to.
func updatesUnit(a Answers) string {
	return `[Unit]
Description=Borte updates: asks GitHub for the newest release
StartLimitIntervalSec=0
Requires=` + UpdatesSocketUnit + ` borte-netd.service
After=` + UpdatesSocketUnit + ` borte-netd.service network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
User=borte-updates
Group=borte-updates
ExecStart=` + a.Updates + ` -borted-uid ` + strconv.FormatUint(uint64(a.BortedUID), 10) + `
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressAllow=` + strings.Join(resolvers(a), " ") + `
IPAddressDeny=` + strings.Join(deniedNetworks(a), " ") + `
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
Restart=on-failure
RestartSec=2
`
}

// logUnit runs borte-log, which sends the audit log's copy, as borte-lookup
// runs: a user systemd makes for it alone, no capability, no file and no
// secret. It starts when borted has something to send. By itself it has no
// network at all: LogDropIn names the one address it may reach, and the server
// there.
//
// As borte-notice it may start as often as it has to, but not without a server:
// then it ends with 2, and trying again would not help.
func logUnit(a Answers) string {
	return `[Unit]
Description=Borte audit log's copy: sends it to the organisation's log server
StartLimitIntervalSec=0
Requires=` + LogSocketUnit + `
After=` + LogSocketUnit + ` network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
DynamicUser=yes
ExecStart=` + a.Log + ` -borted-uid ` + strconv.FormatUint(uint64(a.BortedUID), 10) + ` -name ` + a.Name + `
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
Restart=on-failure
RestartSec=2
RestartPreventExitStatus=2
`
}

// LogTo is the drop-in at LogDropIn that has borte-log send to s, and to no
// other address.
func LogTo(s logserver.Server) (File, error) {
	if !s.Valid() {
		return File{}, logserver.ErrServer
	}
	family := "AF_INET"
	if s.At.Addr().Is6() {
		family = "AF_INET6"
	}
	return File{LogDropIn, "root", "root", 0o644, `# Written by: borte audit --to
# borte-log sends the audit log's copy there, and may reach no other address.
# borte audit --off removes this file.
[Service]
Environment=` + LogServerVariable + `=` + s.String() + `
RestrictAddressFamilies=` + family + `
IPAddressAllow=` + s.At.Addr().String() + `
`}, nil
}

// resolvers are the addresses of the host's resolvers, each once.
func resolvers(a Answers) (out []string) {
	for _, u := range a.Upstreams {
		if s := u.Addr().String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// deniedNetworks is every network borte-certd, borte-notice and borte-updates
// may not reach: the networks inside, the tunnel's block, and the ceiling's, each
// IPv4 one in its NAT64 form too, each named once. systemd lets an allowed
// address through even when a denied network holds it, so the resolvers stay
// reachable.
func deniedNetworks(a Answers) []string {
	nets := inside.Networks()
	for _, p := range append([]netip.Prefix{a.Block}, ceilingNetworks(a.Ceiling)...) {
		nets = append(nets, p, inside.NAT64(p))
	}
	var out []string
	for _, p := range nets {
		if s := p.String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func ceilingNetworks(rules []ceiling.Rule) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Network)
	}
	return out
}

// plainDirectory holds the CA's directory to an HTTPS address that a
// unit's command line takes without quoting or expanding: letters, digits
// and -._~:/[] only, so no space, '%', '$', quote or backslash.
func plainDirectory(s string) bool {
	if !issuer.ValidAddress(s) || !strings.HasPrefix(s, "https://") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~:/[]", r)) {
			return false
		}
	}
	return true
}

// proxySocketUnit makes the socket borted asks borte-proxy on: root's, and
// only borted's group may connect to it. borte-proxy admits borted's UID
// alone on it, and borted takes only a socket root made.
func proxySocketUnit() string {
	return `[Unit]
Description=Borte web places: borted's socket

[Socket]
ListenSequentialPacket=` + ProxySocket + `
FileDescriptorName=` + ProxyBortedListener + `
SocketUser=root
SocketGroup=borted
SocketMode=0660
DirectoryMode=0755
RemoveOnStop=yes
Service=` + ProxyUnit + `

[Install]
WantedBy=sockets.target
`
}

// proxyUnit runs borte-proxy as its own user with no capability. It starts
// only once borte-netd is ready, so the output rule that holds its UID to
// the web places' apps is in the kernel before it can connect anywhere,
// and it stops with borte-netd. systemd fences it apart from borte-netd: it
// may reach nothing but the networks of the ceiling as install wrote it,
// where alone an app can be. Devices' connections come through its listeners'
// sockets, which have an address list of their own. It has no user
// namespace of its own, so the UID it reads from a connection is borted's
// real one. It does not pull borte-certd in, so whether that runs stays
// root's choice. Reloading has it read its certificate again.
func proxyUnit(a Answers, places netip.Addr) string {
	args := []string{a.Proxy,
		"-borted-uid", strconv.FormatUint(uint64(a.BortedUID), 10),
		"-name", a.Name,
		"-places", places.String(),
		"-borted", ProxySocket,
		"-netd", QuestionSock,
		"-certd", CertdPlacesSocket,
		"-state-dir", ProxyDir,
	}
	sockets := strings.Join([]string{ProxyHTTPSUnit, ProxyHTTPUnit, ProxyBortedUnit}, " ")
	// An app is reached over TCP, so a network open for UDP alone holds none.
	var allow []string
	var addrs []netip.Addr
	for _, r := range a.Ceiling {
		if s := r.Network.String(); r.Proto == ceiling.TCP && !slices.Contains(allow, s) {
			allow, addrs = append(allow, s), append(addrs, r.Network.Addr())
		}
	}
	fence := "IPAddressDeny=any"
	if len(allow) > 0 {
		fence = "IPAddressAllow=" + strings.Join(allow, " ") + "\n" + fence
	}
	return `[Unit]
Description=Borte web places
Requires=` + sockets + ` borte-netd.service
After=` + sockets + ` borte-netd.service ` + CertdPlacesSocketUnit + `

[Service]
Type=notify
NotifyAccess=main
User=borte-proxy
Group=borte-proxy
ExecStart=` + strings.Join(args, " ") + `
ExecReload=` + a.Kill + ` -HUP $MAINPID
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
StateDirectory=borte-proxy
StateDirectoryMode=0700
UMask=0077
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=` + families(addrs) + `
` + fence + `
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`
}

// bortedUnit runs borted as its own user with no capability, in a user
// namespace of its own and with no network of its own: the five sockets
// systemd passes are its only way in, borte-netd's main socket its only
// way to the kernel, borte-lookup's socket its only way to the host's
// resolvers, and borte-proxy's its only way to the web places.
// borte-certd's socket is its way to a new certificate; borted
// does not pull it in, so whether borte-certd runs stays root's choice.
// Reloading has it read its certificate again. At each
// start systemd hands it a copy of the ceiling and of the settings, which
// it reads but cannot change.
func bortedUnit(a Answers, pagesAddr, admin, places netip.Addr) string {
	args := []string{
		a.Borted,
		"-name", a.Name,
		"-admin", admin.String(), "-pages", pagesAddr.String(), "-places", places.String(),
		"-block", a.Block.String(),
		"-state-dir", BortedDir,
		"-netd", MainSocket,
		"-lookup", LookupSocket,
		"-root", RootSocket,
		"-certd", CertdSocket,
		"-proxy", ProxySocket,
	}
	return `[Unit]
Description=Borte pages
Requires=borted-admin.socket borted-pages.socket borted-dns-udp.socket borted-dns-tcp.socket borted-root.socket
Wants=borte-netd-main.socket borte-lookup.socket ` + ProxyBortedUnit + `
After=borted-admin.socket borted-pages.socket borted-dns-udp.socket borted-dns-tcp.socket borted-root.socket borte-netd-main.socket borte-netd.service borte-lookup.socket ` + CertdSocketUnit + ` ` + ProxyBortedUnit + `

[Service]
Type=notify
NotifyAccess=main
User=borted
Group=borted
ExecStart=` + strings.Join(args, " ") + `
ExecReload=` + a.Kill + ` -HUP $MAINPID
LoadCredentialEncrypted=` + seal.Credential + ":" + SealCredential + `
LoadCredential=` + ceiling.Credential + ":" + ceiling.Path + `
LoadCredential=` + SettingsCredential + ":" + SettingsPath + `
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
StateDirectory=borted
StateDirectoryMode=0700
UMask=0077
PrivateUsers=yes
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`
}

// backupUnit makes the day's backup. It runs as root, since what a backup
// holds belongs to four other users, and keeps of root's power the reading
// alone: it has no network, sees the whole system read-only but daily.Dir,
// and asks borted for its store on root's socket, by the UID it has.
// systemd opens the key that seals sign-in keys for it, as for borted, so it
// needs neither the TPM2 nor the host's own key.
func backupUnit(a Answers) string {
	return `[Unit]
Description=Borte backup: the day's own, closed with root's recovery code
After=` + BortedUnit + `

[Service]
Type=oneshot
ExecStart=` + a.Borte + ` backup --daily run
LoadCredentialEncrypted=` + seal.Credential + ":" + SealCredential + `
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
TimeoutStartSec=1h
PrivateNetwork=yes
ProtectSystem=strict
ReadWritePaths=-` + daily.Dir + `
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
`
}

// backupTimer starts backupUnit once a day, between three and four at night
// by the server's clock, each server at a time of its own. One missed while
// the server was off is made when it is on again.
const backupTimer = `[Unit]
Description=Borte backup: once a day

[Timer]
OnCalendar=*-*-* 03:00:00
RandomizedDelaySec=1h
FixedRandomDelay=yes
Persistent=yes

[Install]
WantedBy=timers.target
`

// plainPrograms holds Borte's programs to plain paths, no two to one file:
// each runs as a user of its own.
func plainPrograms(paths ...string) bool {
	for i, p := range paths {
		if !plainPath(p) || slices.Contains(paths[:i], p) {
			return false
		}
	}
	return true
}

// apart holds Borte's users to UIDs of their own, none of them root's.
func apart(uids ...uint32) bool {
	for i, u := range uids {
		if u == 0 || slices.Contains(uids[:i], u) {
			return false
		}
	}
	return true
}

// plainPath is an absolute, clean path of letters, digits and -._/ only,
// safe to write into a unit's command line without quoting.
func plainPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || strings.Contains(p, "/./") || strings.Contains(p, "/../") ||
		strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..") || len(p) > 255 {
		return false
	}
	return !strings.ContainsFunc(p, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._/", r))
	})
}

// plainEndpointHost is a DNS name or an IP literal, as a device's
// configuration takes it.
func plainEndpointHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == "" && !a.Is4In6() && a.IsGlobalUnicast()
	}
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.ContainsFunc(l, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
			}) {
			return false
		}
	}
	return true
}

// ChooseBlock picks a random /24 for devices inside 10.0.0.0/8, then
// 100.64.0.0/10, that overlaps none of avoid (the host's own networks and
// the ceiling). A random block makes a clash with a device's home network
// unlikely.
func ChooseBlock(random io.Reader, avoid []netip.Prefix) (netip.Prefix, error) {
	for _, space := range []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10")} {
		for range 256 {
			var r [4]byte
			if _, err := io.ReadFull(random, r[:]); err != nil {
				return netip.Prefix{}, err
			}
			base := space.Addr().As4()
			span := uint32(1) << (24 - space.Bits()) // /24s in the space
			n := binary.BigEndian.Uint32(r[:]) % span
			v := binary.BigEndian.Uint32(base[:]) | n<<8
			var addr [4]byte
			binary.BigEndian.PutUint32(addr[:], v)
			candidate := netip.PrefixFrom(netip.AddrFrom4(addr), 24)
			if !slices.ContainsFunc(avoid, candidate.Overlaps) && !ceiling.Refused(candidate) {
				return candidate, nil
			}
		}
	}
	return netip.Prefix{}, errors.New("install: no free /24 for devices in 10.0.0.0/8 or 100.64.0.0/10")
}

// RandomBlock is ChooseBlock with the system's randomness.
func RandomBlock(avoid []netip.Prefix) (netip.Prefix, error) { return ChooseBlock(rand.Reader, avoid) }
