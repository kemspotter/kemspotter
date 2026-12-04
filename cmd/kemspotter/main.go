// Kemspotter reports whether an endpoint's cryptography survives the transition
// that the 2 December 2026 NSA/CISA/ONCD advisory asks operators to make, and
// how much retroactively-decryptable traffic it is accruing in the meantime.
//
// It checks one server, runs a survey of many, or serves a web page that
// checks public sites. The work is done by the packages under internal/.
package main

import "github.com/kemspotter/kemspotter/internal/cli"

func main() {
	cli.Main()
}
