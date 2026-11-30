package report

import "unicode/utf8"

// utf8Valid is a named wrapper so the PDF code reads as intent, not detail.
func utf8Valid(s string) bool { return utf8.ValidString(s) }
