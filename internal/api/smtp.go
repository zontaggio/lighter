package api

import (
	"crypto/rand"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

// SMTPColumns are the SMTP server in use. smtp_servers keeps the others, each with a name and an id.
var SMTPColumns = strings.Fields("smtp_from_address smtp_from_name smtp_host smtp_port smtp_encryption smtp_username smtp_password smtp_timeout smtp_ehlo_domain")

var SMTPPresets = []struct{ Label, Host, Port, Encryption, Username string }{
	{"PostShiba", "smtp.postshiba.com", "587", "starttls", ""},
	{"Amazon SES (us-east-1)", "email-smtp.us-east-1.amazonaws.com", "587", "starttls", ""},
	{"Brevo", "smtp-relay.brevo.com", "587", "starttls", ""},
	{"Gmail", "smtp.gmail.com", "587", "starttls", ""},
	{"Mailgun", "smtp.mailgun.org", "587", "starttls", ""},
	{"Mailjet", "in-v3.mailjet.com", "587", "starttls", ""},
	{"Microsoft 365", "smtp.office365.com", "587", "starttls", ""},
	{"Postmark", "smtp.postmarkapp.com", "587", "starttls", ""},
	{"Proton Mail", "smtp.protonmail.ch", "587", "starttls", ""},
	{"Resend", "smtp.resend.com", "465", "tls", "resend"},
	{"SendGrid", "smtp.sendgrid.net", "587", "starttls", "apikey"},
	{"Zoho Mail", "smtp.zoho.com", "465", "tls", ""},
}

func SMTPName(r *store.Row) string {
	if r.Blank("smtp_server_name") {
		return "Default"
	}
	return r.Str("smtp_server_name")
}

// KeepSMTP puts the server in use into the list, so that new values can replace it.
func KeepSMTP(r *store.Row) {
	if r.Blank("smtp_host") {
		return
	}
	server := map[string]any{"id": rand.Text(), "name": SMTPName(r)}
	for _, k := range SMTPColumns {
		server[k] = r.Get(k)
	}
	r.Set("smtp_servers", append(slices.Clone(r.List("smtp_servers")), server))
}

// needSMTPLogin refuses a provider without its username and password, before mail to it fails.
func needSMTPLogin(c *Ctx, r *store.Row, fresh bool) {
	value := func(k string) string {
		if c.Has(k) && (k != "smtp_password" || fresh || c.Filled(k)) {
			return c.Str(k)
		}
		if fresh {
			return ""
		}
		return r.Str(k)
	}
	host := strings.ToLower(strings.TrimSpace(value("smtp_host")))
	provider := slices.ContainsFunc(SMTPPresets, func(p struct{ Label, Host, Port, Encryption, Username string }) bool { return p.Host == host })
	if provider && value("smtp_username") == "" {
		panic(app.Invalid("smtp_username", "The SMTP username field is required."))
	}
	if (provider || value("smtp_username") != "") && value("smtp_password") == "" {
		panic(app.Invalid("smtp_password", "The SMTP password field is required."))
	}
}
