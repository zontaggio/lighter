package remote

import (
	"regexp"
	"strings"

	"github.com/zontaggio/lighter/internal/store"
)

// Quote makes one shell word of the text, as escapeshellarg does.
func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

var (
	mkdir        = regexp.MustCompile(`(?s)^(sudo mkdir -p ([^\s;&|<>]+))(\s*(?:(?:&&|;).*)?)$`)
	singleScript = regexp.MustCompile(`^\s*sudo (?:ba)?sh -c '(?:[^']|'\\'')*'\s*$`)
	negation     = regexp.MustCompile(`^(\s*(?:!\s+)+)`)
	condition    = regexp.MustCompile(`^(\s*if\s+(?:!\s+)*)`)
	keyword      = regexp.MustCompile(`^(cd|command|declare|echo|export|local|readonly|return|true|if|fi|for|done|while|until|case|esac|select|then|else|elif|break|continue|do)(\s|;|$)`)
)

func addOwnership(line, user string) string {
	m := mkdir.FindStringSubmatch(line)
	if m == nil {
		return line
	}
	path := strings.Trim(m[2], "'")
	if !strings.HasPrefix(path+"/", "/data/coolify/") && !strings.HasPrefix(path+"/", "/tmp/coolify/") || strings.Contains(path+"/", "/../") {
		return line
	}
	return m[1] + " && find " + m[2] + " -user root -exec chown -h " + user + ":" + user + " {} + && chmod o-rwx " + m[2] + m[3]
}

// sudoAfterPipes puts sudo after each pipe outside quotes.
func sudoAfterPipes(line string) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote == 0 && strings.HasPrefix(line[i:], " | ") {
			b.WriteString(" | ")
			if !strings.HasPrefix(line[i+3:], "sudo ") {
				b.WriteString("sudo ")
			}
			i += 2
			continue
		}
		b.WriteByte(c)
		switch {
		case c == '\\' && quote != '\'' && i+1 < len(line):
			i++
			b.WriteByte(line[i])
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case c == quote:
			quote = 0
		}
	}
	return b.String()
}

// Sudo changes the lines of a script for an SSH user that is not root (parseCommandsByLineForSudo).
func Sudo(lines []string, user string) []string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = sudoLine(line, user)
	}
	return out
}

func sudoLine(line, user string) string {
	switch trimmed := strings.TrimSpace(line); {
	case strings.HasPrefix(trimmed, "#"):
	case negation.MatchString(line):
		line = negation.ReplaceAllString(line, "${1}sudo ")
	case keyword.MatchString(trimmed):
		if strings.HasPrefix(trimmed, "if") {
			line = condition.ReplaceAllString(line, "${1}sudo ")
		}
	default:
		line = "sudo " + line
	}
	line = addOwnership(line, user)
	if singleScript.MatchString(line) {
		return line
	}
	has := func(s string) bool { return strings.Contains(line, s) }
	complex := has(" | sh") || has(" | bash") || has(" sh -c ") || has(" | ") && (has("||") || has("&&"))
	if rest, ok := strings.CutPrefix(line, "sudo "); ok && complex {
		return "sudo bash -c " + Quote(rest)
	}
	line = strings.ReplaceAll(line, "$(", "$(sudo ")
	if !complex {
		line = strings.ReplaceAll(line, "||", "|| sudo")
		line = strings.ReplaceAll(line, "&&", "&& sudo")
		line = sudoAfterPipes(line)
	}
	return line
}

// SudoCommand is the simpler rule for the single commands of a deployment (parseLineForSudo).
func SudoCommand(command, user string) string {
	if strings.HasPrefix(command, "docker exec") {
		return strings.ReplaceAll(command, "docker exec", "sudo docker exec")
	}
	if !strings.HasPrefix(command, "cd") && !strings.HasPrefix(command, "command") {
		command = "sudo " + command
	}
	command = addOwnership(command, user)
	if singleScript.MatchString(command) {
		return command
	}
	command = strings.NewReplacer("$(", "$(sudo ", "`", "`sudo ").Replace(command)
	command = strings.ReplaceAll(command, "||", "|| sudo ")
	command = strings.ReplaceAll(command, "&&", "&& sudo ")
	return sudoAfterPipes(command)
}

// DockerConfig expands HOME in the SSH shell before sudo changes it. The SSH user's
// registry credentials should not switch the daemon selected for deployments.
func DockerConfig(s *store.Row) string {
	if user := s.Str("user"); user != "" && user != "root" {
		return `DOCKER_CONTEXT=default DOCKER_CONFIG="$(find "$HOME/.docker/config.json" -maxdepth 0 -exec dirname {} \; 2>/dev/null)" `
	}
	return ""
}
