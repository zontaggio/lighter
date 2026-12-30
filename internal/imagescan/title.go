package imagescan

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	changePrefix = regexp.MustCompile(`^(?:(?:\[[^\]]*\]\s*[-:]|-)\s+)+`)
	issuePrefix  = regexp.MustCompile(`(?i)^(?:(?:issue summary|summary|description|vulnerability)\s*:\s*)+`)
	bugNumber    = regexp.MustCompile(`(?i)\s*\[Orabug:[^\]]*\]`)
	references   = regexp.MustCompile(`(?i)(?:\s*\[CVE-\d{4}-\d+\])+\s*([.…]?)$`)
	markdownLink = regexp.MustCompile(`!?\[([^\]]*)\]\([^\s)]*\)`)
	linkInParens = regexp.MustCompile(`(?i)\(\s*(?:https?|ftp)://[^\s()]*\s*\)`)
	linkText     = regexp.MustCompile(`(?i)(?:https?|ftp)://\S+|\bwww\.\S+`)
	emphasis     = regexp.MustCompile(`(^|\W)(?:\*\*([^*]+)\*\*|~~([^~]+)~~|__([^_]*\s[^_]*)__)(\W|$)`)
	inlineCode   = regexp.MustCompile("`([^\\s`](?:[^`]*[^\\s`])?)`")
	heading      = regexp.MustCompile(`^(?:#{1,6}|>)\s+`)
	sentenceEnd  = regexp.MustCompile(`[.!?] \p{Lu}`)
)

func changelog(s string) bool {
	s = strings.TrimSpace(s)
	return strings.HasPrefix(s, "[") || strings.HasPrefix(s, "- ") || strings.Contains(s, "Orabug") || strings.Contains(s, "Resolves:")
}

func tidyTitle(s string) string {
	s = strings.TrimSpace(s)
	if changePrefix.MatchString(s) {
		s, _, _ = strings.Cut(changePrefix.ReplaceAllString(s, ""), " - ")
	}
	s = bugNumber.ReplaceAllString(s, "")
	s = references.ReplaceAllString(s, "$1")
	s = strings.Join(strings.Fields(s), " ")
	if issuePrefix.MatchString(s) {
		r := []rune(issuePrefix.ReplaceAllString(s, ""))
		if len(r) > 0 {
			r[0] = unicode.ToUpper(r[0])
		}
		return string(r)
	}
	return s
}

func sentence(s string) string {
	s = clean(strings.Join(strings.Fields(s), " "), 2000)
	s = markdownLink.ReplaceAllString(s, "$1")
	s = linkInParens.ReplaceAllString(s, "")
	s = linkText.ReplaceAllStringFunc(s, func(link string) string { return link[len(strings.TrimRight(link, ".,;:)")):] })
	s = emphasis.ReplaceAllString(s, "$1$2$3$4$5")
	s = inlineCode.ReplaceAllString(s, "$1")
	s = tidyTitle(heading.ReplaceAllString(s, ""))
	for _, end := range sentenceEnd.FindAllStringIndex(s, -1) {
		prefix := s[:end[0]+1]
		if len(prefix) >= 4 {
			abbr := strings.ToLower(prefix[len(prefix)-4:])
			if abbr == "e.g." || abbr == "i.e." {
				continue
			}
		}
		s = prefix
		break
	}
	chars := []rune(s)
	if len(chars) > 120 {
		s = string(chars[:119])
		if i := strings.LastIndexByte(s, ' '); i > 0 {
			s = s[:i]
		}
		s = strings.TrimRight(s, " ,;:.-") + "…"
	}
	return s
}

func fallbackTitle(pkg, version, severity string) string {
	prefix := strings.Join(strings.Fields(clean(strings.TrimSpace(pkg+" "+version), 80)), " ")
	if prefix != "" {
		prefix += ": "
	}
	severity = strings.TrimSpace(clean(severity, 16))
	if severity == "" {
		severity = "unknown"
	}
	return prefix + severity + " vulnerability"
}

func reportTitle(row Fields, pkg, version, sev string) string {
	own, _ := row["desc"].(string)
	related, _ := row["rdesc"].(string)
	title := sentence(own)
	if title == "" || changelog(own) {
		if alt := sentence(related); alt != "" {
			title = alt
		}
	}
	if len(strings.Fields(title)) < 4 {
		return fallbackTitle(pkg, version, sev)
	}
	return title
}

func storedTitle(f Fields) string {
	title := clean(f["title"], 120)
	if !changelog(title) {
		if clean := tidyTitle(title); clean != "" {
			return clean
		}
	}
	return fallbackTitle(clean(f["package"], 214), clean(f["version"], 128), clean(f["severity"], 16))
}
