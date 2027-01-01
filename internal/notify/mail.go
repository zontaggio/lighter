package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

type message struct{ subject, text, html string }

func mailText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
func mailHTML(body string) string {
	return "Hello,\n" + body + "\n\n<hr />\n\n\nThank you,<br>\nLighter\n\n"
}
func email(subject, text string) message {
	return message{subject, "Hello,\n\n" + text + "\n\nThank you,\nLighter", mailHTML("<p>" + strings.ReplaceAll(mailText(text), "\n\n", "</p>\n<p>") + "</p>")}
}

// Mail sends transactional mail using the instance provider. data contains url, team, code and minutes as appropriate.
func Mail(a *app.App, to, event string, data map[string]string) error {
	link := data["url"]
	minutes := data["minutes"]
	var m message
	switch event {
	case "help":
		m = email("[HELP]: "+data["subject"], data["from"]+"\n\n"+data["description"])
	case "reset_password":
		if minutes == "" {
			minutes = "60"
		}
		m = email("Lighter: Reset Password", "A password reset has been requested for this email address.\n\nClick [here]("+link+") to reset your password.\n\nThis link will expire in "+minutes+" minutes.")
	case "email_change_verification":
		if minutes == "" {
			minutes = "10"
		}
		m = email("Lighter: Verify Your New Email Address", "You have requested to change your email address to: "+to+"\n\nPlease use the following verification code to confirm this change:\n\nVerification Code: "+data["code"]+"\n\nThis code is valid for "+minutes+" minutes.\n\nIf you did not request this change, please ignore this email and your email address will remain unchanged.")
	case "invitation_link", "magic_link":
		team := strings.Join(strings.Fields(data["team"]), " ")
		m = email("Lighter: Invitation for "+team, "You have been invited to \""+team+"\" on \"Lighter\".\n\nPlease [click here]("+link+") to accept the invitation.\n\nIf you have any questions, please contact the team owner.\n\nIf it was not you who requested this invitation, please ignore this email.")
		m.html = strings.Replace(m.html, mailText("\""+team+"\" on \"Lighter\""), "&quot;"+html.EscapeString(team)+"&quot; on &quot;Lighter&quot;", 1)
		m.html = strings.Replace(m.html, "team owner.</p>", "team owner.<br><br></p>", 1)
	case "email_verification":
		m = email("Lighter: Verify your email.", "Verify your email [here]("+link+").")
	case "storage_failure":
		m = email("Lighter: Backup Storage Connection Error", "Could not connect to backup storage "+data["name"]+". Check the endpoint and credentials [here]("+link+").")
	case "test":
		m = email("Lighter: Test Email", "If you are seeing this, it means that your Email settings are correct.")
	default:
		return errors.New("unknown transactional email")
	}
	if u, err := url.Parse(link); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		for _, label := range []string{"here", "click here"} {
			escaped := html.EscapeString(link)
			needle := "[" + label + "](" + mailText(link) + ")"
			if offset := strings.LastIndex(m.html, needle); offset >= 0 {
				m.html = m.html[:offset] + "<a href=\"" + escaped + "\">" + label + "</a>" + m.html[offset+len(needle):]
			}
		}
	}
	return sendMail(context.Background(), a, a.Settings(), []string{to}, m, false)
}

var errBlockedSMTP = errors.New("SMTP host rejected")
var errSMTPAuth = errors.New("SMTP authentication failed")
var errSMTPTemporary = errors.New("SMTP temporarily unavailable")

func retryMail(ctx context.Context, send func() error) error {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := send()
		if err == nil || attempt >= 5 {
			return err
		}
		var reply *textproto.Error
		if errors.As(err, &reply) && (reply.Code == 530 || reply.Code == 535) {
			return errSMTPAuth
		}
		var code status
		httpFailure := errors.As(err, &code)
		if !errors.Is(err, errSMTPTemporary) && !(httpFailure && (code == 429 || code >= 500)) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt) * 10 * time.Second):
		}
	}
}

func sendMail(ctx context.Context, a *app.App, s *store.Row, to []string, m message, alert bool) error {
	send := func() error {
		err := sendOnce(ctx, a, s, to, m, alert)
		var reply *textproto.Error
		var network net.Error
		if errors.As(err, &reply) && reply.Code >= 400 && reply.Code < 500 || errors.As(err, &network) {
			return errSMTPTemporary
		}
		return err
	}
	if alert {
		return retryMail(ctx, send)
	}
	return send()
}
func sendOnce(ctx context.Context, a *app.App, s *store.Row, to []string, m message, alert bool) error {
	instance := s.T.Name == "instance_settings"
	from := s.Str("smtp_from_address")
	name := s.Str("smtp_from_name")
	if s.Bool("resend_enabled") {
		if !s.Blank("resend_from_address") {
			from = s.Str("resend_from_address")
		}
		if !s.Blank("resend_from_name") {
			name = s.Str("resend_from_name")
		}
	}
	if instance && alert {
		if !s.Blank("notification_from_address") {
			from = s.Str("notification_from_address")
		}
		if !s.Blank("notification_from_name") {
			name = s.Str("notification_from_name")
		}
	}
	if strings.TrimSpace(name) == "" {
		name = "Lighter"
	}
	if len(to) == 0 {
		return errors.New("no recipients")
	}
	for _, v := range append([]string{from}, to...) {
		addr, e := mail.ParseAddress(v)
		if e != nil || addr.Address != v {
			return errors.New("invalid email address")
		}
	}
	if strings.ContainsAny(name+m.subject, "\r\n") {
		return errors.New("invalid mail header")
	}
	sender := (&mail.Address{Name: name, Address: from}).String()
	if s.Bool("resend_enabled") {
		raw, _ := json.Marshal(map[string]any{"from": sender, "to": to, "subject": m.subject, "text": m.text, "html": m.html})
		r, _ := http.NewRequestWithContext(ctx, "POST", "https://api.resend.com/emails", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+s.Str("resend_api_key"))
		r.Header.Set("Content-Type", "application/json")
		return deliver(a, r)
	}
	if !s.Bool("smtp_enabled") {
		return errors.New("email delivery is disabled")
	}
	host := smtpHost(s.Str("smtp_host"))
	target := host
	if !instance {
		ips, why := resolve(ctx, a, host, true)
		if why != "" {
			if why == "could not be resolved." {
				return errSMTPTemporary
			}
			return errBlockedSMTP
		}
		target = ips[0].String()
	}
	timeout := time.Duration(s.Int("smtp_timeout")) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	port := s.Str("smtp_port")
	if port == "" {
		port = "25"
	}
	address, cfg := smtpAddress(host, target, port)
	conn, e := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if e != nil {
		return errSMTPTemporary
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	mode := s.Str("smtp_encryption")
	implicit, startTLS := smtpModes(mode, port)
	if implicit {
		conn = tls.Client(conn, cfg)
	}
	client, e := smtp.NewClient(conn, host)
	if e != nil {
		return e
	}
	defer client.Close()
	domain := s.Str("smtp_ehlo_domain")
	if domain == "" && !instance {
		domain = a.Settings().Str("smtp_ehlo_domain")
	}
	if domain != "" {
		if e = client.Hello(domain); e != nil {
			return e
		}
	}
	if ok, _ := client.Extension("STARTTLS"); startTLS && (ok || mode == "starttls") {
		if e = client.StartTLS(cfg); e != nil {
			return e
		}
	}
	if user := s.Str("smtp_username"); user != "" {
		if e = client.Auth(&smtpLogin{user: user, password: s.Str("smtp_password"), host: host, clear: mode == "none"}); e != nil {
			return e
		}
	}
	if e = client.Mail(from); e != nil {
		return e
	}
	for _, addr := range to {
		if e = client.Rcpt(addr); e != nil {
			return e
		}
	}
	w, e := client.Data()
	if e != nil {
		return e
	}
	sender = smtpSender(host, sender)
	parts := multipart.NewWriter(w)
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n", sender, strings.Join(to, ", "), mime.QEncoding.Encode("utf-8", m.subject), store.Now().Format(time.RFC1123Z), parts.Boundary())
	for _, p := range [][2]string{{"plain", m.text}, {"html", m.html}} {
		part, e := parts.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/" + p[0] + "; charset=UTF-8"}, "Content-Transfer-Encoding": {"base64"}})
		if e != nil {
			return e
		}
		raw := base64.StdEncoding.EncodeToString([]byte(p[1]))
		for len(raw) > 0 {
			n := min(len(raw), 76)
			if _, e = fmt.Fprintf(part, "%s\r\n", raw[:n]); e != nil {
				return e
			}
			raw = raw[n:]
		}
	}
	if e = parts.Close(); e != nil {
		return e
	}
	if e = w.Close(); e != nil {
		return e
	}
	// The server accepted DATA. A lost QUIT reply must not duplicate the message.
	client.Quit()
	return nil
}

// Proton Mail expects the name and address on the same line.
func smtpSender(host, sender string) string {
	if len("From: ")+len(sender) > 78 && host != "smtp.protonmail.ch" {
		if i := strings.LastIndex(sender, " <"); i > 0 {
			return sender[:i] + "\r\n" + sender[i:]
		}
	}
	return sender
}

// smtpLogin is PLAIN, or LOGIN for a server without it, such as Office 365.
type smtpLogin struct {
	user, password, host string
	clear                bool // the user chose a connection without encryption
}

func (l *smtpLogin) Start(server *smtp.ServerInfo) (string, []byte, error) {
	local := server.Name == "localhost" || server.Name == "127.0.0.1" || server.Name == "::1"
	if server.Name != l.host {
		return "", nil, errors.New("wrong host name")
	}
	if !server.TLS && !local && !l.clear {
		return "", nil, errors.New("unencrypted connection")
	}
	if slices.Contains(server.Auth, "LOGIN") && !slices.Contains(server.Auth, "PLAIN") {
		return "LOGIN", nil, nil
	}
	return "PLAIN", []byte("\x00" + l.user + "\x00" + l.password), nil
}

// Next answers LOGIN, which asks for the name and then for the password.
func (l *smtpLogin) Next(question []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if q := strings.ToLower(string(question)); strings.HasPrefix(q, "user") {
		return []byte(l.user), nil
	} else if strings.HasPrefix(q, "pass") {
		return []byte(l.password), nil
	}
	return nil, errors.New("unexpected question of the mail server")
}

func smtpModes(mode, port string) (implicit, startTLS bool) {
	implicit = mode == "tls" || mode == "" && port == "465"
	return implicit, !implicit && mode != "none"
}

func smtpAddress(host, target, port string) (string, *tls.Config) {
	return net.JoinHostPort(target, port), &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
}
