package smtprelay

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"

	"github.com/thomasteoh/smtp-router/internal/provider"
	"golang.org/x/text/encoding/htmlindex"
)

// maxDepth limits multipart nesting. Deeper parts become attachments.
const maxDepth = 10

// forwarded lists the headers kept from the submitted message, along with any
// List-* or X-* header. Everything else is regenerated for the upstream. Bcc is
// deliberately missing.
var forwarded = []string{
	"To", "Cc", "Reply-To", "Date", "Message-Id", "In-Reply-To", "References",
	"Auto-Submitted", "Importance", "Priority", "Precedence",
}

var words = mime.WordDecoder{CharsetReader: charsetReader}

// parseMessage turns the DATA content into a message for the send pipeline.
// from and to come from the SMTP envelope.
func parseMessage(from string, to []string, data []byte) RelayMessage {
	out := RelayMessage{From: from, To: to}
	m, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		// No usable header block: send the content as plain text.
		out.Body = string(data)
		out.Headers = []provider.Header{{Name: "To", Value: undisclosed}}
		return out
	}
	out.Subject = oneLine(decodeWords(m.Header.Get("Subject")))
	// Keep the display name only when it belongs to the authorised address.
	if a, err := (&mail.AddressParser{WordDecoder: &words}).Parse(m.Header.Get("From")); err == nil && strings.EqualFold(a.Address, from) {
		out.FromName = oneLine(a.Name)
	}
	out.Headers = forwardedHeaders(m.Header)

	body, _ := io.ReadAll(m.Body)
	p := parser{msg: &out}
	p.part(textproto.MIMEHeader(m.Header), body, 0)
	return out
}

const undisclosed = "undisclosed-recipients:;"

func forwardedHeaders(h mail.Header) []provider.Header {
	var out []provider.Header
	for name, values := range h {
		if !slices.Contains(forwarded, name) && !strings.HasPrefix(name, "List-") && !strings.HasPrefix(name, "X-") {
			continue
		}
		for _, v := range values {
			out = append(out, provider.Header{Name: name, Value: oneLine(v)})
		}
	}
	if h.Get("To") == "" {
		// Without this the provider would list every envelope recipient in
		// the To header, which would expose the Bcc ones.
		out = append(out, provider.Header{Name: "To", Value: undisclosed})
	}
	// Map order is random; keep the output stable.
	slices.SortStableFunc(out, func(a, b provider.Header) int { return strings.Compare(a.Name, b.Name) })
	return out
}

type parser struct{ msg *RelayMessage }

// part files one MIME part as the text body, the HTML body or an attachment,
// and descends into multipart containers.
func (p *parser) part(h textproto.MIMEHeader, body []byte, depth int) {
	ct := h.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		if ct == "" || depth == 0 {
			mediaType = "text/plain"
		} else {
			mediaType, ct = "application/octet-stream", "application/octet-stream"
		}
	}
	if strings.HasPrefix(mediaType, "multipart/") && params["boundary"] != "" && depth < maxDepth {
		r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			// NextRawPart leaves the transfer encoding for decodeTransfer.
			sub, err := r.NextRawPart()
			if err != nil {
				return // end of the container, or malformed: keep what we have
			}
			data, _ := io.ReadAll(sub)
			p.part(sub.Header, data, depth+1)
		}
	}

	raw := decodeTransfer(h.Get("Content-Transfer-Encoding"), body)
	disposition, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	filename := dparams["filename"]
	if filename == "" {
		filename = params["name"]
	}
	if disposition != "attachment" && filename == "" {
		switch {
		case mediaType == "text/plain" && p.msg.Body == "":
			p.msg.Body = decodeCharset(params["charset"], raw)
			return
		case mediaType == "text/html" && p.msg.HTML == "":
			p.msg.HTML = decodeCharset(params["charset"], raw)
			return
		}
	}
	if len(raw) == 0 && filename == "" {
		return
	}
	p.msg.Attachments = append(p.msg.Attachments, provider.Attachment{
		Filename:    strings.ReplaceAll(oneLine(decodeWords(filename)), `"`, "'"),
		ContentType: oneLine(ct),
		ContentB64:  base64.StdEncoding.EncodeToString(raw),
		ContentID:   oneLine(h.Get("Content-Id")),
	})
}

// decodeTransfer undoes a part's transfer encoding. Content that does not
// decode is returned as it arrived.
func decodeTransfer(encoding string, body []byte) []byte {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, bytes.NewReader(bytes.TrimSpace(body)))
	case "quoted-printable":
		r = quotedprintable.NewReader(bytes.NewReader(body))
	default:
		return body
	}
	if out, err := io.ReadAll(r); err == nil {
		return out
	}
	return body
}

// decodeCharset converts text to UTF-8. Unknown charsets pass through.
func decodeCharset(charset string, b []byte) string {
	if charset == "" {
		return string(b)
	}
	r, err := charsetReader(charset, bytes.NewReader(b))
	if err != nil {
		return string(b)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return string(b)
	}
	return string(out)
}

func charsetReader(charset string, in io.Reader) (io.Reader, error) {
	enc, err := htmlindex.Get(charset)
	if err != nil {
		return nil, err
	}
	return enc.NewDecoder().Reader(in), nil
}

// decodeWords decodes RFC 2047 encoded words such as =?utf-8?q?...?=.
func decodeWords(s string) string {
	if out, err := words.DecodeHeader(s); err == nil {
		return out
	}
	return s
}

// oneLine replaces line breaks, so decoded text cannot start a new header.
func oneLine(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(s))
}
