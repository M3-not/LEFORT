package report

import "strconv"

// itoa is used by the report renderers; keeping it here avoids repeating
// strconv.Itoa at every call site.
func itoa(n int) string { return strconv.Itoa(n) }
