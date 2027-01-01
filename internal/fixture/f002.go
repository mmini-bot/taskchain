package fixture

// buildF002 builds f002-v42-enquiry: an empty bundle.
func buildF002(b *Builder) {
	b.addDir("keys")
	b.putBundle("readers/R/1/bundle", nil, nil)
	b.putTrust("readers/R/1/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "R", step: "1", report: "R-1.json", exit: 0})

	b.setReadme(`f002-v42-enquiry

Blueprint: bp 4.2 enquiry with no records (DESIGN.md 8.2 f002).

History: empty. The bundle holds no records; trust evidence is empty.
Report: no items, no errors, authority "checked", exit 0.

Readers/steps:
  R/1  check readers/R/1/bundle -t readers/R/1/trust  (exit 0)
`)
}
