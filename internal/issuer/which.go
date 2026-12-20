package issuer

// Which names one of the gate's two certificates. The numbers are part of
// borte-certd's wire form: never reuse or change one.
type Which uint8

const (
	// Pages is the certificate for the pages' name alone. borted holds its
	// key.
	Pages Which = 1
	// Places is the web places' certificate: the wildcard under the pages'
	// name alone, *.gate.company.example. borte-proxy holds its key. The
	// wildcard does not cover the pages' name, so neither key can stand in
	// for the other.
	Places Which = 2
)

// Valid reports whether w is one of the two.
func (w Which) Valid() bool { return w == Pages || w == Places }

// String names the certificate in plain words, for logs.
func (w Which) String() string {
	switch w {
	case Pages:
		return "the pages' certificate"
	case Places:
		return "the web places' certificate"
	}
	return "an unknown certificate"
}

// Holds returns the one name w holds at a gate whose pages are at name, or
// "" when w is neither certificate.
func (w Which) Holds(name string) string {
	switch w {
	case Pages:
		return name
	case Places:
		return "*." + name
	}
	return ""
}
