package main

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"github.com/denyfirst/borte/internal/caa"
	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/issuer"
)

// Pages of deSEC's that root is sent to.
const (
	tokensPage  = "https://desec.io/tokens"
	domainsPage = "https://desec.io/domains"
)

// certGuide leads root to the pages' certificate: what to write in the DNS, and
// how to make the token (docs/adr/0021). Every value it shows is this gate's
// own, there to be copied: it never shows an example that could be taken for
// one.
type certGuide struct {
	w       io.Writer
	name    string // the pages' name
	account string // borte-certd's account at the CA, or "" while it has none
	ask     func(outsideAsked) (outsideAnswer, error)
	line    func() (string, error)              // what root types
	hidden  func(prompt string) (string, error) // the same, and nothing of it shows

	// hand is that root writes the records by hand: at first as they chose
	// before, and then as they choose now. It holds only while the DNS is not
	// at deSEC.
	hand bool

	look issuer.Look  // what DNS said last
	from []netip.Addr // where deSEC sees this server, if it is known
}

func (g *certGuide) say(mark, text string) { fmt.Fprint(g.w, marked(g.w, mark, text)) }

// under is text below a mark.
func (g *certGuide) under(text string) { fmt.Fprint(g.w, wrapped(beneath, text)) }

// beneath lines up with a mark's text.
const beneath = "         "

// values shows what to copy, each beside what it is.
func (g *certGuide) values(first string, rows ...[2]string) {
	width := 0
	for _, r := range rows {
		width = max(width, len(r[0]))
	}
	for _, r := range rows {
		fmt.Fprintf(g.w, "%s%-*s   %s\n", first, width, r[0], painted(g.w, strong, r[1]))
	}
}

// again waits for Enter.
func (g *certGuide) again(prompt string) (string, error) {
	fmt.Fprint(g.w, indented+question(g.w, prompt)+" ")
	typed, err := g.line()
	return strings.TrimSpace(typed), err
}

const (
	lookAgain = "Enter: look again.   Ctrl+C: stop; nothing changes."
	lookOrGo  = "Enter: look again.   go: go on all the same.   Ctrl+C: stop; nothing changes."
	askAgain  = "Enter: ask deSEC again.   Ctrl+C: stop; Borte keeps no token."
)

// dns goes on until Borte can write its record and nothing keeps Let's Encrypt
// out, or root stops.
func (g *certGuide) dns() error {
	told := false // root was told to change something
	if err := g.reach(&told); err != nil {
		return err
	}
	if err := g.letIn(&told); err != nil {
		return err
	}
	needs := g.name + " needs no record either: devices learn where it is through the tunnel."
	if !told {
		needs = "You write nothing yourself. " + needs
	} else {
		needs = strings.Replace(needs, "no record either", "no record of its own", 1)
	}
	fmt.Fprint(g.w, wrapped(indented, needs))
	return nil
}

// see asks DNS until it answers.
func (g *certGuide) see(told *bool) error {
	for {
		a, err := g.ask(outsideAsked{Do: askLook, Name: g.name})
		if err != nil {
			return err
		}
		switch a.Why {
		case "":
			g.look, g.from = *a.Look, a.From
			return nil
		case whyNobodys:
			g.say(look, "No name server on the internet knows the domain of "+g.name+". Let's Encrypt gives certificates only for a domain somebody has registered.")
			g.under("With a name of your own network alone, give the pages a certificate of your own: " + uncut("sudo borte certificate --chain FILE --key FILE"))
		case whyCircle:
			g.say(look, "The CNAME records from "+g.own()+" or "+g.name+" go round in a circle, or through more than eight. Take the wrong one away.")
		default:
			g.say(look, "DNS did not answer: the resolvers of this server, or the name servers of the domain.")
		}
		*told = true
		if _, err := g.again(lookAgain); err != nil {
			return err
		}
	}
}

// own is where a CA looks for the challenge record.
func (g *certGuide) own() string { return "_acme-challenge." + g.name }

// reach goes on until the challenge record's place is in a domain at deSEC, or
// root chooses to write the record by hand.
func (g *certGuide) reach(told *bool) error {
	domain := "" // root's at deSEC
	for {
		if err := g.see(told); err != nil {
			return err
		}
		at := g.look.Record
		switch {
		case at.AtDeSEC && at.Name != at.Zone && at.Name == g.own():
			g.say(fine, "The DNS of "+at.Zone+" is at deSEC, where Borte can write the one record it needs.")
			g.hand = false
			return nil
		case at.AtDeSEC && at.Name != at.Zone:
			g.say(fine, g.own()+" leads to "+at.Name+" at deSEC, where Borte can write.")
			g.hand = false
			return nil
		case at.AtDeSEC && at.Name == g.own():
			g.say(look, at.Name+" is a domain of its own at deSEC. A token there cannot be narrowed to a whole domain, only to a name inside one.")
			g.under("Delete that domain at " + domainsPage + ". Nothing but certificates uses it.")
		case domain != "" && at.Name == g.own():
			g.say(look, "That record is not there yet. With some DNS hosts it takes a few minutes.")
			if g.atCloudflare() {
				g.under("Cloudflare hides it while its Proxy status is not DNS only, or while Flatten is on.")
			}
		case domain != "":
			g.say(look, "That record still leads to "+at.Name+". With some DNS hosts a change takes a few minutes.")
		default:
			if at.Zone != "" && !at.AtDeSEC {
				if err := g.way(at); err != nil {
					return err
				}
				if g.hand {
					*told = true
					return nil
				}
			}
			var err error
			if domain, err = g.elsewhere(at); err != nil {
				return err
			}
			g.leads(at, domain)
		}
		*told = true
		if _, err := g.again(lookAgain); err != nil {
			return err
		}
	}
}

// elsewhere says what a record leading to deSEC is for, and asks for a domain
// of root's there.
func (g *certGuide) elsewhere(at issuer.Place) (string, error) {
	home := g.look.Home.Zone
	switch {
	case at.Name == g.own():
		g.say(also, "One record in the DNS of "+home+" leads to a domain of yours at deSEC, where Borte can write. Nothing else of "+home+" moves.")
	case at.AtDeSEC:
		g.say(look, g.own()+" leads to "+at.Name+", which is a whole domain. A token at deSEC cannot be narrowed to that, only to a name inside it.")
	default:
		g.say(look, g.own()+" leads to "+at.Name+", which is not at deSEC, so Borte cannot write its record there. It can write it in a domain of yours at deSEC.")
	}
	g.under("An account there and such a domain cost nothing. Its name ends in .dedyn.io: open " + domainsPage + " and press +.")
	for {
		typed, err := g.again("Your domain at deSEC:")
		if err != nil {
			return "", err
		}
		domain := strings.ToLower(strings.TrimSuffix(typed, "."))
		if _, inside := hostname.Under(g.own(), domain); !hostname.ValidRecord(domain) || inside {
			g.say(look, "That is not a domain to lead to. It is one you have at deSEC, and not the one the gate's name is in.")
			continue
		}
		a, err := g.ask(outsideAsked{Do: askDomain, Name: domain})
		switch {
		case err != nil:
			return "", err
		case a.Why != "":
			g.say(look, "DNS did not answer. Give it once more.")
		case !a.Has:
			g.say(look, domain+" is not at deSEC, or not yet: a new one takes a minute.")
		default:
			return domain, nil
		}
	}
}

// leads shows the CNAME record root has to write once.
func (g *certGuide) leads(at issuer.Place, domain string) {
	home := g.look.Home.Zone
	sub, _ := hostname.Under(g.own(), home)
	to := sub + "." + domain
	if !hostname.ValidRecord(to) {
		to = "_acme-challenge." + domain
	}
	fmt.Fprintln(g.w)
	if at.Name == g.own() {
		g.under("Add this record where the DNS of " + home + " is kept. It stays there:")
	} else {
		g.under("Change this record where the DNS of " + home + " is kept. It stays there:")
	}
	rows := [][2]string{{"Type", "CNAME"}, {"Name", sub}, {"Value", to + "."}}
	if g.atCloudflare() {
		rows = append(rows, [2]string{"Proxy status", "DNS only"})
	}
	g.values(beneath+"   ", rows...)
}

// servers names the name servers of the gate's domain between before and after,
// or is "" when DNS named none that can be shown.
func (g *certGuide) servers(before, after string) string {
	if len(g.look.Servers) == 0 {
		return ""
	}
	return before + strings.Join(g.look.Servers, " and ") + after
}

// atCloudflare reports whether the gate's domain is at Cloudflare, which answers
// for a CNAME record with addresses of its own unless root turns that off.
func (g *certGuide) atCloudflare() bool {
	return slices.ContainsFunc(g.look.Servers, func(s string) bool { return strings.HasSuffix(s, ".ns.cloudflare.com") })
}

// letIn goes on until the CAA records let Let's Encrypt in, or root goes on all
// the same.
func (g *certGuide) letIn(told *bool) error {
	for tries := 0; ; tries++ {
		plain := caa.Allows(g.look.CAA, caa.Asker{Account: g.account})
		if plain && caa.Allows(g.look.CAA, caa.Asker{Account: g.account, Wildcard: true}) {
			g.say(fine, "Nothing there keeps Let's Encrypt out.")
			return nil
		}
		*told = true
		prompt := lookAgain
		if tries == 0 {
			g.keepsOut(plain)
		} else {
			// Borte may read a zone wrong that shows this server something else.
			g.say(look, "It is as before. A change takes a minute at deSEC, and with some DNS hosts longer.")
			prompt = lookOrGo
		}
		for {
			typed, err := g.again(prompt)
			if err != nil {
				return err
			}
			if tries > 0 && strings.EqualFold(typed, "go") {
				return nil
			}
			if typed == "" {
				break
			}
		}
		if err := g.see(told); err != nil {
			return err
		}
	}
}

// keepsOut says which CAA records keep Let's Encrypt out, and what to write.
func (g *certGuide) keepsOut(plain bool) {
	at := g.look.Rules
	bound := ""
	for _, r := range g.look.CAA {
		if a := r.Account(); a != "" && a != g.account && caa.Allows([]caa.Record{r}, caa.Asker{Account: a}) {
			bound = a
		}
	}
	switch {
	case bound != "" && g.account == "":
		g.say(look, "A CAA record at "+at.Name+" lets in one account at Let's Encrypt alone. This gate has none yet, so that one is another's: an earlier gate's, perhaps.")
	case bound != "":
		g.say(look, "A CAA record at "+at.Name+" lets in one account at Let's Encrypt alone, and it is not this gate's.")
	case plain:
		g.say(look, "The CAA records at "+at.Name+" keep Let's Encrypt from the names under "+g.name+", which web places need.")
	default:
		g.say(look, "The CAA records at "+at.Name+" do not let Let's Encrypt in.")
	}
	_, above := hostname.Under(g.name, at.Name)
	if above && at.Name != g.name {
		// The closest record counts alone, so the domain's own can stay.
		g.where("Add a record of the gate's own. It counts there instead of that one, which stays as it is.", g.look.Home)
		g.now("Its value:", caa.Mend(nil))
		return
	}
	many := len(g.look.CAA) > 1
	g.where(map[bool]string{false: "Change that record.", true: "Change those records."}[many], at)
	g.now(map[bool]string{false: "Its value now:", true: "Their values now:"}[many], g.look.CAA)
	fresh := caa.Mend(g.look.CAA)
	g.now(map[bool]string{false: "Its new value:", true: "Their new values:"}[len(fresh) > 1], fresh)
}

// where says where a CAA record is to be written.
func (g *certGuide) where(what string, at issuer.Place) {
	sub, _ := hostname.Under(at.Name, at.Zone)
	if at.AtDeSEC {
		g.under(what + " At " + domainsPage + ", open " + at.Zone + ":")
		if sub == "" {
			sub = "(leave it empty)"
		}
		g.values(beneath+"   ", [2]string{"Type", "CAA"}, [2]string{"Subname", sub})
		return
	}
	kept := ""
	if at.Zone == g.look.Home.Zone {
		kept = g.servers(", at ", "")
	}
	g.under(what + " Where the DNS of " + at.Zone + " is kept" + kept + ":")
	if sub == "" {
		sub = at.Zone + " itself, which some write @"
	}
	g.values(beneath+"   ", [2]string{"Type", "CAA"}, [2]string{"Name", sub})
}

func (g *certGuide) now(what string, records []caa.Record) {
	fmt.Fprint(g.w, beneath+what+"\n")
	for _, r := range records {
		fmt.Fprint(g.w, beneath+"   "+painted(g.w, strong, r.String())+"\n")
	}
}

// tokenName is what root calls the token at deSEC, so it is found again.
func tokenName(name string) string { return "borte " + name }

// kept asks deSEC about the token Borte keeps already, and reports whether it
// still does.
func (g *certGuide) kept(id, token string) (bool, error) {
	for {
		a, err := g.ask(outsideAsked{Do: askToken, Name: g.look.Record.Name, Token: token, ID: id})
		switch {
		case err != nil:
			return false, err
		case a.Why == "":
			g.say(fine, "The token Borte keeps may write that one record and nothing else.")
			return true, nil
		case a.Why == whyBusy || a.Why == whyDown:
			g.say(look, silent(a.Why))
			if _, err := g.again("Enter: ask deSEC again.   Ctrl+C: stop; nothing changes."); err != nil {
				return false, err
			}
			continue
		case a.Why == whyRefused:
			g.say(look, "deSEC does not take the token Borte keeps any more. A new one takes its place.")
		case a.Why == whyNoZone:
			g.say(look, "The token Borte keeps is of an account at deSEC without this domain. A new one takes its place.")
		default:
			g.say(look, "The token Borte keeps may do more than write that one record, or cannot write it. A new one takes its place. Delete the old one at "+tokensPage)
		}
		fmt.Fprintln(g.w)
		return false, nil
	}
}

func silent(why outsideWhy) string {
	if why == whyBusy {
		return "deSEC asks to wait. Try again in a minute."
	}
	return "deSEC does not answer, or not as it should."
}

// token has root make the token and narrow it, and returns its ID and secret
// once deSEC says that it is as it has to be.
func (g *certGuide) token() (id, token string, err error) {
	fmt.Fprint(g.w, indented+painted(g.w, strong, "Make it.")+" Open "+painted(g.w, strong, tokensPage)+" in your browser and press + there.\n")
	rows := [][2]string{{"Token name", tokenName(g.name)}}
	for _, a := range g.from {
		what := ""
		if len(rows) == 1 {
			what = "Allowed client subnets"
		}
		rows = append(rows, [2]string{what, subnet(a)})
	}
	g.values(indented+"   ", rows...)
	if len(g.from) > 0 {
		fmt.Fprint(g.w, wrapped(indented, `"Allowed client subnets" stands under "Advanced settings". With it, the token works from this server alone.`))
	}
	fmt.Fprint(g.w, indented+"Press Save. The page shows the token's secret value, this once.\n")
	token, zone, err := g.secret()
	if err != nil {
		return "", "", err
	}
	g.say(fine, "deSEC knows it. Borte does not keep it yet: so far it may write everything.")

	sub, _ := hostname.Under(g.look.Record.Name, zone)
	fmt.Fprint(g.w, "\n"+indented+painted(g.w, strong, "Narrow it.")+" Close that window, and press the shield beside the new token.\n"+
		indented+"Press +, fill in nothing, and press Save. Now it may write nothing.\n"+
		indented+"Press + again, fill in these four, and press Save:\n")
	g.values(indented+"   ", policyRows(zone, sub)...)
	id, err = g.narrowed(token, zone, sub)
	return id, token, err
}

// policyRows is the one policy the token needs, as deSEC's page asks for it.
func policyRows(zone, sub string) [][2]string {
	return [][2]string{{"Domain", zone}, {"Subname", sub}, {"Record Set Type", "TXT"}, {"Can write", "on"}}
}

// subnet is what root gives as the token's network. A server may take another
// IPv6 address of its own network at any time, and the token has to work then
// too.
func subnet(a netip.Addr) string {
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// secret reads the token's secret value until deSEC knows it and it cannot give
// itself power. It returns the domain that holds the record too.
func (g *certGuide) secret() (token, zone string, err error) {
	for {
		typed, err := g.hidden("Paste the secret value here (it stays hidden):")
		if err != nil {
			return "", "", err
		}
		typed = strings.TrimSpace(typed)
		switch _, page := desec.IDIn(typed); {
		case typed == "":
			continue
		case page || strings.Contains(typed, "://"):
			g.say(look, "That is a page's address, not the secret value. The secret is the line of letters and digits deSEC showed after Save. If it is gone, delete that token and make another.")
			continue
		case !desec.ValidToken(typed):
			g.say(look, "That is not a secret value: it is one line of letters and digits, with no space in it.")
			continue
		}
		for {
			a, err := g.ask(outsideAsked{Do: askToken, Name: g.look.Record.Name, Token: typed})
			if err != nil {
				return "", "", err
			}
			if a.Why == "" {
				return typed, a.Zone, nil
			}
			if a.Why == whyRefused {
				g.say(look, "deSEC does not take it. Is it the whole secret value, and nothing else?"+g.elsewhereFrom())
				break
			}
			if a.Why == whyNoZone {
				g.say(look, "The account at deSEC that token is of does not have the domain of "+g.look.Record.Name+". Make the token in the account that has it.")
				break
			}
			switch a.Why {
			case whyPower:
				g.say(look, `"Can manage tokens" is on for this token, so it could give itself any power. Turn it off beside the token, under "Show advanced settings", and press Save there.`)
			default:
				g.say(look, silent(a.Why))
			}
			if _, err := g.again(askAgain); err != nil {
				return "", "", err
			}
		}
	}
}

// elsewhereFrom says from where deSEC has to take the token, as far as Borte
// knows: deSEC says no more than that it does not take it.
func (g *certGuide) elsewhereFrom() string {
	if len(g.from) == 0 {
		return ` If "Allowed client subnets" is filled in, the address this server reaches the internet from has to stand there.`
	}
	var all []string
	for _, a := range g.from {
		all = append(all, subnet(a))
	}
	return ` And look at "Allowed client subnets": this server is ` + strings.Join(all, " and ")
}

// narrowed reads the address of the page the token's policies are on, and goes
// on until deSEC says that they are as they have to be. It returns the token's
// ID.
func (g *certGuide) narrowed(token, zone, sub string) (string, error) {
	for {
		typed, err := g.hidden("Paste the address of that page, from the browser's address bar:")
		if err != nil {
			return "", err
		}
		typed = strings.TrimSpace(typed)
		id, ok := desec.IDIn(typed)
		switch {
		case typed == "":
			continue
		case typed == token:
			g.say(look, "That is the secret value. Now it is the page's address, which begins with "+tokensPage+"/")
			continue
		case !ok:
			g.say(look, "That is not the page's address. Press the shield beside "+uncut(tokenName(g.name))+": the address then begins with "+tokensPage+"/ and ends in /policies")
			continue
		}
		for {
			a, err := g.ask(outsideAsked{Do: askToken, Name: g.look.Record.Name, Token: token, ID: id})
			if err != nil {
				return "", err
			}
			if a.Why == "" {
				return id, nil
			}
			if a.Why == whyOtherID {
				g.say(look, "That page is another token's. Press the shield beside "+uncut(tokenName(g.name))+".")
				break
			}
			switch a.Why {
			case whyPolicies:
				g.wrong(*a.Fault, zone, sub)
			case whyRefused:
				g.say(look, "deSEC does not take the token any more."+g.elsewhereFrom())
			case whyPower:
				g.say(look, `"Can manage tokens" is on for this token now. Turn it off beside the token.`)
			case whyNoZone:
				g.say(look, "The token's account does not have "+zone+" any more.")
			default:
				g.say(look, silent(a.Why))
			}
			if _, err := g.again(askAgain); err != nil {
				return "", err
			}
		}
	}
}

// wrong says what about the policies is not as it has to be, and what to do.
func (g *certGuide) wrong(f desec.Fault, zone, sub string) {
	want := policyRows(zone, sub)[:3]
	has := [3]*string{f.Policy.Domain, f.Policy.Subname, f.Policy.Type}
	switch f.Kind {
	case desec.FaultNoDefault:
		g.say(look, "It may still write every record. The policy with nothing filled in is missing: press +, fill in nothing, and press Save.")
	case desec.FaultDefaultWrites:
		g.say(look, `It may still write every record. Turn "Can write" off in the line called Default policy, and press Save beside it.`)
	case desec.FaultNoPolicy:
		g.say(look, "It may write nothing yet. Press +, fill in these four, and press Save:")
		g.values(beneath+"   ", policyRows(zone, sub)...)
	case desec.FaultOff:
		g.say(look, `It may not write the record yet. Turn "Can write" on in the line with the Subname `+sub+", and press Save beside it.")
	case desec.FaultOther:
		var all, off []string
		for i, row := range want {
			shown := "empty"
			if has[i] != nil && *has[i] != "" {
				shown = *has[i]
			}
			all = append(all, row[0]+" "+shown)
			if has[i] == nil || *has[i] != row[1] {
				off = append(off, "The "+row[0]+" there is "+shown+", and has to be "+row[1]+".")
			}
		}
		if f.Beside {
			g.say(look, "It may write more than that one record. Delete this line there: "+strings.Join(all, ", ")+".")
			return
		}
		g.say(look, "It may write another record than the one Borte needs. "+strings.Join(off, " "))
		g.under("Delete that line, and add it again: press +.")
	}
}

// stageSaid is what root reads as a stage of the order begins, or "" for one
// that takes a moment.
func stageSaid(s issuer.Stage) string {
	switch s {
	case issuer.StageVisible:
		return "the record is written; then five minutes for deSEC's copies of it"
	case issuer.StageCheck:
		return "Let's Encrypt looks"
	case issuer.StageFinish:
		return "Let's Encrypt has seen it, and the record is gone again"
	}
	return ""
}
