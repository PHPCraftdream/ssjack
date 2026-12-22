package mcphttp

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

var percentEscape = regexp.MustCompile(`%[0-9A-F]{2}`)

// echoForms returns fresh, distinct copies of literals, the URL, base64 and hex
// forms of secrets, the base64 forms of wrapped values (a scheme prefix plus a
// secret: their URL and hex forms already contain the secret's own), and the
// JSON-escaped spellings of all of them.
func echoForms(literals, secrets, wrapped [][]byte) [][]byte {
	seen := make(map[string]bool)
	var forms []string
	add := func(value string) {
		if value != "" && !seen[value] {
			seen[value] = true
			forms = append(forms, value)
		}
	}
	addBase64 := func(value []byte) {
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			add(encoding.EncodeToString(value))
		}
	}
	for _, literal := range literals {
		add(string(literal))
	}
	for _, value := range wrapped {
		addBase64(value)
	}
	for _, secret := range secrets {
		addBase64(secret)
		add(hex.EncodeToString(secret))
		add(strings.ToUpper(hex.EncodeToString(secret)))
		query := url.QueryEscape(string(secret))
		for _, escaped := range []string{query, strings.ReplaceAll(query, "+", "%20"), url.PathEscape(string(secret))} {
			add(escaped)
			add(percentEscape.ReplaceAllStringFunc(escaped, strings.ToLower))
		}
	}
	for _, value := range forms[:len(forms):len(forms)] {
		for _, html := range []bool{false, true} {
			addEscapedSpellings(add, jsonEscaped(value, html))
		}
	}
	out := make([][]byte, len(forms))
	for index, value := range forms {
		out[index] = []byte(value)
	}
	return out
}

func addEscapedSpellings(add func(string), escaped string) {
	for _, quoted := range []string{escaped, strings.ReplaceAll(escaped, `\"`, `\u0022`)} {
		for _, plus := range []string{"+", `\u002b`, `\u002B`} {
			value := strings.ReplaceAll(quoted, "+", plus)
			add(value)
			add(strings.ReplaceAll(value, "/", `\/`))
		}
	}
}

func jsonEscaped(value string, html bool) string {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(html)
	if encoder.Encode(value) != nil {
		return ""
	}
	// Strip the surrounding quotes and the trailing newline.
	return string(encoded.Bytes()[1 : encoded.Len()-2])
}
