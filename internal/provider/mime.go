package provider

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
)

// render builds the complete RFC 5322 message. hostname is used in the
// Message-ID when the message does not already carry one.
func render(msg Message, hostname string) ([]byte, error) {
	if err := validate(msg); err != nil {
		return nil, err
	}
	// A header set explicitly on the message (for example the original To from
	// a relayed message) replaces the generated one.
	extra := map[string]bool{}
	for _, h := range msg.Headers {
		extra[textproto.CanonicalMIMEHeaderKey(h.Name)] = true
	}
	from := msg.From
	if msg.FromName != "" {
		from = (&mail.Address{Name: msg.FromName, Address: msg.From}).String()
	}
	headers := []Header{
		{"From", from},
		{"To", strings.Join(msg.To, ", ")},
		{"Subject", mime.QEncoding.Encode("utf-8", msg.Subject)},
		{"Date", time.Now().UTC().Format(time.RFC1123Z)},
		{"Message-ID", "<" + randomToken() + "@" + hostname + ">"},
	}
	var out bytes.Buffer
	for _, h := range headers {
		if !extra[textproto.CanonicalMIMEHeaderKey(h.Name)] {
			writeHeader(&out, h.Name, h.Value)
		}
	}
	for _, h := range msg.Headers {
		writeHeader(&out, h.Name, h.Value)
	}
	writeHeader(&out, "MIME-Version", "1.0")

	body, err := content(msg)
	if err != nil {
		return nil, err
	}
	for _, h := range body.headers {
		writeHeader(&out, h.Name, h.Value)
	}
	out.WriteString("\r\n")
	out.Write(body.data)
	return out.Bytes(), nil
}

// entity is a rendered MIME part: its headers and encoded content.
type entity struct {
	headers []Header
	data    []byte
}

// content renders the body: text, HTML, or both as multipart/alternative,
// wrapped in multipart/mixed when there are attachments.
func content(msg Message) (entity, error) {
	var body entity
	var err error
	switch {
	case msg.HTML != "" && msg.Body != "":
		var text, html entity
		if text, err = textPart("text/plain", msg.Body); err != nil {
			return entity{}, err
		}
		if html, err = textPart("text/html", msg.HTML); err != nil {
			return entity{}, err
		}
		body, err = multi("alternative", text, html)
	case msg.HTML != "":
		body, err = textPart("text/html", msg.HTML)
	default:
		body, err = textPart("text/plain", msg.Body)
	}
	if err != nil || len(msg.Attachments) == 0 {
		return body, err
	}
	parts := []entity{body}
	for _, a := range msg.Attachments {
		p, err := attachmentPart(a)
		if err != nil {
			return entity{}, err
		}
		parts = append(parts, p)
	}
	return multi("mixed", parts...)
}

func textPart(contentType, text string) (entity, error) {
	var b bytes.Buffer
	w := quotedprintable.NewWriter(&b)
	if _, err := w.Write([]byte(text)); err != nil {
		return entity{}, err
	}
	if err := w.Close(); err != nil {
		return entity{}, err
	}
	return entity{
		headers: []Header{
			{"Content-Type", contentType + "; charset=utf-8"},
			{"Content-Transfer-Encoding", "quoted-printable"},
		},
		data: b.Bytes(),
	}, nil
}

func attachmentPart(a Attachment) (entity, error) {
	raw, err := base64.StdEncoding.DecodeString(a.ContentB64)
	if err != nil {
		return entity{}, fmt.Errorf("attachment content is not valid base64")
	}
	ct := a.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	disposition := "attachment"
	if a.ContentID != "" {
		disposition = "inline"
	}
	if a.Filename != "" {
		disposition = mime.FormatMediaType(disposition, map[string]string{"filename": a.Filename})
	}
	h := []Header{
		{"Content-Type", ct},
		{"Content-Disposition", disposition},
		{"Content-Transfer-Encoding", "base64"},
	}
	if a.ContentID != "" {
		h = append(h, Header{"Content-ID", a.ContentID})
	}
	// RFC 2045 limits encoded lines to 76 characters.
	enc := base64.StdEncoding.EncodeToString(raw)
	var b bytes.Buffer
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return entity{headers: h, data: b.Bytes()}, nil
}

func multi(subtype string, parts ...entity) (entity, error) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for _, p := range parts {
		h := textproto.MIMEHeader{}
		for _, kv := range p.headers {
			h.Set(kv.Name, kv.Value)
		}
		pw, err := w.CreatePart(h)
		if err != nil {
			return entity{}, err
		}
		if _, err := pw.Write(p.data); err != nil {
			return entity{}, err
		}
	}
	if err := w.Close(); err != nil {
		return entity{}, err
	}
	return entity{
		headers: []Header{{"Content-Type", "multipart/" + subtype + "; boundary=" + w.Boundary()}},
		data:    b.Bytes(),
	}, nil
}

// writeHeader writes one header, folding at spaces so lines stay under the
// 998-character limit in RFC 5322.
func writeHeader(b *bytes.Buffer, name, value string) {
	line := name + ":"
	for i, word := range strings.Split(value, " ") {
		if i > 0 && len(line)+1+len(word) > 76 {
			b.WriteString(line + "\r\n")
			line = ""
		}
		line += " " + word
	}
	b.WriteString(line + "\r\n")
}

// validate rejects CR/LF in anything that ends up in a header, which would
// allow header injection (such as adding a Bcc through the subject), and
// checks the attachments.
func validate(msg Message) error {
	values := append([]string{msg.From, msg.FromName, msg.Subject}, msg.To...)
	for _, h := range msg.Headers {
		if h.Name == "" || strings.ContainsAny(h.Name, ": \t") {
			return fmt.Errorf("invalid header name %q", h.Name)
		}
		values = append(values, h.Name, h.Value)
	}
	for _, v := range values {
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("header value contains CR/LF")
		}
	}
	for _, a := range msg.Attachments {
		if err := ValidateAttachment(a); err != nil {
			return err
		}
	}
	return nil
}

// ValidateAttachment checks an attachment's names and content type for
// characters that could break out of a header, and its content for valid
// base64.
func ValidateAttachment(a Attachment) error {
	if strings.ContainsAny(a.Filename+a.ContentType+a.ContentID, "\r\n") {
		return fmt.Errorf("attachment filename/content-type contains CR/LF")
	}
	if strings.Contains(a.Filename, "\"") {
		return fmt.Errorf("attachment filename contains a quote")
	}
	if a.ContentType != "" {
		if _, _, err := mime.ParseMediaType(a.ContentType); err != nil {
			return fmt.Errorf("attachment content type %q is invalid", a.ContentType)
		}
	}
	if _, err := base64.StdEncoding.DecodeString(a.ContentB64); err != nil {
		return fmt.Errorf("attachment content is not valid base64")
	}
	return nil
}

func randomToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return hex.EncodeToString(b)
}
