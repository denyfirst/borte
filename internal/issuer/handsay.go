package issuer

// This file says what a person has to write, and how far it has come, for root's
// terminal and the gate's page in the same words.

// ToWrite are the records the CA asks for. It asks for none when it remembers
// the last one.
func ToWrite(records []Hand) []Hand {
	var out []Hand
	for _, r := range records {
		if r.Seen != SeenNeedless {
			out = append(out, r)
		}
	}
	return out
}

// WhatToWrite says what to do with records, which stand under one name, and
// what there is to know of them besides where they go; after may be "".
func WhatToWrite(records []Hand) (what, after string) {
	write := ToWrite(records)
	old, some := false, false // another value stands there, or one of these
	for _, r := range write {
		old = old || r.Seen == SeenOther
		some = some || r.Seen == SeenSome || r.Seen == SeenAll
	}
	switch two := len(write) > 1; {
	case two && some:
		return "Write these two records", "One of them is there already. Both have the same name."
	case two && old:
		return "Write these two records", "They take the place of what stands there. Both have the same name."
	case two:
		return "Add these two records", "Both have the same name."
	case some:
		return "Write this record", ""
	case old:
		return "Change this record", "Only its value is new."
	}
	return "Add this record", ""
}

// NotYet says how far records have come that are not all there.
func NotYet(records []Hand) string {
	const hosts = " With some DNS hosts a change takes a few minutes, with a few up to an hour."
	write := ToWrite(records)
	old, some, missing := false, false, 0
	for _, r := range write {
		old = old || r.Seen == SeenOther
		some = some || r.Seen == SeenSome
		if r.Seen != SeenAll {
			missing++
		}
	}
	switch {
	case some:
		return "Some of the name servers have it, and others not yet. That takes a few minutes."
	case len(write) > 1 && missing == 1:
		return "One of the two values is there, and the other not yet. Both have to stand there, each as a record of its own." + hosts
	case old:
		return "Another value stands there." + hosts
	case missing > 1:
		return "They are not there yet." + hosts
	}
	return "It is not there yet." + hosts
}
