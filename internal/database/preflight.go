package database

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"io"
	"os"
	"regexp"
	"strings"
)

const scanLimit = 50 << 20
const sqlGap = `(\s|/\*(?s:.*?)\*/|--[^\n]*\n)`

var postgresDirectives = regexp.MustCompile(`(?i)(from|to)` + sqlGap + `+program|lo_(import|export)` + sqlGap + `*\(|alter` + sqlGap + `+system` + sqlGap + `+(set|reset)`)
var clientDirectives = regexp.MustCompile(`(?im)(^|[^\\])(\\\\)*\\(!|(o|out|gx?|w|write)\s[^\\\n]*\||copy[ \t][^\n]*program|(setenv|e|edit|ef|ev|i|ir|include|include_relative)(\s|$)|[^\s\\]+[ \t][^\\\n]*\x60)`)

// BlockedUpload is the early, bounded scan. The in-container scan always runs
// on the complete input and expands pg_dump archives with pg_restore.
func BlockedUpload(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	r := bufio.NewReader(file)
	header, _ := r.Peek(6)
	switch {
	case bytes.HasPrefix(header, []byte("BZh")):
		r = bufio.NewReader(bzip2.NewReader(r))
	case bytes.HasPrefix(header, []byte("PK\x03\x04")):
		z, err := zip.OpenReader(path)
		if err != nil {
			return false
		}
		defer z.Close()
		if len(z.File) != 1 {
			return false
		}
		member, err := z.File[0].Open()
		if err != nil {
			return false
		}
		defer member.Close()
		r = bufio.NewReader(member)
	case bytes.HasPrefix(header, []byte("\xfd7zXZ\x00")):
		return false
	}
	header, _ = r.Peek(2)
	if string(header) == "\x1f\x8b" {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return false
		}
		defer gz.Close()
		r = bufio.NewReader(gz)
	}
	header, _ = r.Peek(5)
	if string(header) == "PGDMP" {
		return false
	}
	// pg_dump emits data rows verbatim between COPY FROM stdin and the terminator.
	scan := bufio.NewScanner(io.LimitReader(r, scanLimit))
	scan.Buffer(make([]byte, 65536), scanLimit)
	var sql strings.Builder
	var lex dumpContext
	data := false
	for scan.Scan() {
		line := scan.Text()
		if data {
			data = line != `\.`
			continue
		}
		data = lex.copyHeader(line)
		sql.WriteString(line)
		sql.WriteByte('\n')
	}
	return clientDirectives.MatchString(sql.String()) || postgresDirectives.MatchString(sql.String())
}

// Only skip data for an unambiguous pg_dump COPY header at top level.
// After ambiguous client syntax, keep scanning every line as SQL.
var dumpToken = regexp.MustCompile(`--|/\*|['"]|\$(?:[A-Za-z_\x80-\x{10ffff}][\w\x80-\x{10ffff}]*)?\$|::|:[\w'"]|\\|[a-zA-Z_\x80-\x{10ffff}][\w$\x80-\x{10ffff}]*`)
var dumpMeta = regexp.MustCompile(`^(connect|c|restrict|unrestrict)([ \t]|$)`)
var commentToken = regexp.MustCompile(`/\*|\*/`)

type dumpContext struct {
	quote  string
	depth  int
	unsure bool
}

func (d *dumpContext) copyHeader(line string) bool {
	original := line
	if d.unsure {
		return false
	}
	header := d.quote == "" && d.depth == 0 && strings.HasPrefix(line, "COPY ") && strings.HasSuffix(line, " FROM stdin;")
	copies := 0
	for line != "" {
		if d.depth > 0 {
			loc := commentToken.FindStringIndex(line)
			if loc == nil {
				return false
			}
			if line[loc[0]] == '/' {
				d.depth++
			} else {
				d.depth--
			}
			line = line[loc[1]:]
			continue
		}
		if d.quote != "" {
			before, rest, ok := strings.Cut(line, d.quote)
			if !ok {
				return false
			}
			if d.quote == "'" && (len(before)-len(strings.TrimRight(before, "\\")))%2 == 1 {
				d.unsure = true
				return false
			}
			d.quote = ""
			line = rest
			continue
		}
		loc := dumpToken.FindStringIndex(line)
		if loc == nil {
			break
		}
		tok := line[loc[0]:loc[1]]
		line = line[loc[1]:]
		switch {
		case tok == "--":
			return false
		case tok == "/*":
			d.depth++
			header = false
		case tok == "'" || tok == "\"" || tok[0] == '$':
			d.quote = tok
		case tok[0] == ':' && tok != "::":
			d.unsure = true
			return false
		case tok == "\\":
			if strings.HasPrefix(line, ":") || strings.HasPrefix(line, ";") {
				line = line[1:]
				continue
			}
			d.unsure = len(original) != len(line)+1 || !dumpMeta.MatchString(line) || strings.Contains(line, "\\")
			return false
		case strings.EqualFold(tok, "copy"):
			copies++
		}
	}
	if copies == 0 {
		return false
	}
	d.unsure = !header || copies != 1 || d.depth != 0 || d.quote != ""
	return !d.unsure
}
