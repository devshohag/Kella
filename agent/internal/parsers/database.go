package parsers

import "regexp"

var postgresAuthFailure = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} [A-Za-z0-9+:-]+ \[\d+\] (?:28P01|28000) FATAL:\s`)

// PostgreSQLAuthFailure reads SQLSTATE from the configured log prefix. The message body is discarded.
func PostgreSQLAuthFailure(line string) bool { return postgresAuthFailure.MatchString(line) }
