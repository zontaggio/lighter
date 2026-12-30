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
	data := false
	for scan.Scan() {
		line := scan.Text()
		if data {
			data = line != `\.`
			continue
		}
		data = strings.HasPrefix(line, "COPY ") && strings.HasSuffix(line, " FROM stdin;")
		sql.WriteString(line)
		sql.WriteByte('\n')
	}
	return clientDirectives.MatchString(sql.String()) || postgresDirectives.MatchString(sql.String())
}
