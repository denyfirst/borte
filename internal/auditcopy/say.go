package auditcopy

import (
	"fmt"
	"strings"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/logserver"
)

// says is what root's terminal and the audit log's page say of a call that
// failed, by how it ended. HOST stands for the log server.
var says = map[logserver.Result]string{
	0: "borte-log, which sends the copy, does not answer. See why on this server with journalctl -u borte-log.",
	logserver.Closed: "HOST used to end TLS, and now closes the connection without it. Somebody on the way could do that too, so Borte does not take " +
		"these records to have arrived. If the log server was changed, root begins anew with sudo borte audit --to HOST.",
	logserver.Unreachable: "HOST does not answer.",
	logserver.NoTLS:       "HOST answers, but not with TLS 1.2 or newer. See that it takes syslog over TLS on that port.",
	logserver.Another: "HOST shows another certificate than the one root said yes to, so Borte sends it nothing. " +
		"If the server got a new one, root looks at it and says yes with sudo borte audit --to HOST.",
	logserver.Ended: "The certificate of HOST has ended, or is not good yet, by this server's clock, so Borte sends it nothing.",
	logserver.NoRoots: "This server's list of public authorities cannot be read, so Borte cannot check the certificate of HOST and sends it nothing. " +
		"The package ca-certificates brings the list.",
	logserver.WantsOurs: "The connection ended before HOST had read everything. It asks for a certificate of the gate's own, which Borte has none of: " +
		"if it needs one, let it take this gate without.",
	logserver.Answers: "HOST answers, which no log server does. See that the port is the one where it takes syslog over TLS.",
	logserver.Broke:   "The connection ended before HOST had read everything.",
	logserver.NoEnd:   "HOST did not end the connection in time, so nobody knows whether it read everything.",
}

// Wrong says why the last call to c's log server failed, and what helps. It is
// "" for a copy that does not fail.
func (c *Copy) Wrong() string {
	if c.Failing == 0 {
		return ""
	}
	return strings.ReplaceAll(says[c.Why], "HOST", c.At().Host())
}

// Waiting says what becomes of the records that have not arrived, in a log
// that goes up to last. It is "" for a copy that does not fail.
func (c *Copy) Waiting(last uint64) string {
	if c.Failing == 0 {
		return ""
	}
	n, once := last-min(c.Sent, last), ""
	if c.Why == logserver.Unreachable {
		once = ", and go once it does"
	}
	what := ""
	switch {
	case n == 1 && once != "":
		what = "Nothing is lost: 1 record waits here, and goes once it does. "
	case n == 1:
		what = "Nothing is lost: 1 record waits here. "
	case n > 1:
		what = fmt.Sprintf("Nothing is lost: %s records wait here%s. ", audit.Thousands(n), once)
	}
	return what + "Borte tries again every 15 minutes."
}
