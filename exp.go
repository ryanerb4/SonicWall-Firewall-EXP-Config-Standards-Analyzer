package main

// Decode a SonicWall SonicOS 7.x EXP export into flat settings.
//
// Confirmed format (SonicOS 7.3.x, verified against real client exports):
//
//	<download>.zip
//	    └── Default_<serial>_<date>_<hash>.exp     (single member)
//	            = base64 text, one long line
//	            = decodes to  key=value&key=value&...   (values URL-encoded)
//
// Because SonicWall indexes list items into the key names (foo_0, foo_1, ...)
// keys are unique and nothing is lost.

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

// Flat is the decoded export: key -> value, in file order.
type Flat struct {
	keys []string
	m    map[string]string
}

func (f *Flat) set(k, v string) {
	if _, ok := f.m[k]; !ok {
		f.keys = append(f.keys, k)
	}
	f.m[k] = v
}

func (f *Flat) get(k string) string { return f.m[k] }

func (f *Flat) has(k string) bool { _, ok := f.m[k]; return ok }

func (f *Flat) getDef(k, def string) string {
	if v, ok := f.m[k]; ok {
		return v
	}
	return def
}

// count is the length of an indexed array base_0, base_1, ...
func (f *Flat) count(base string) int {
	i := 0
	for f.has(base + "_" + itoa(i)) {
		i++
	}
	return i
}

// idx reads base_i ("" when absent).
func (f *Flat) idx(base string, i int) string { return f.m[base+"_"+itoa(i)] }

func (f *Flat) idxDef(base string, i int, def string) string {
	return f.getDef(base+"_"+itoa(i), def)
}

// b64Decode is Python's lenient base64.b64decode: characters outside the
// alphabet are skipped and decoding stops at the first complete padding.
func b64Decode(raw []byte) ([]byte, error) {
	var val [256]int8
	for i := range val {
		val[i] = -1
	}
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := 0; i < len(alpha); i++ {
		val[alpha[i]] = int8(i)
	}
	out := make([]byte, 0, len(raw)/4*3+3)
	var acc uint32
	quad, pads, nchars := 0, 0, 0
	for _, c := range raw {
		if c == '=' {
			if quad >= 2 {
				pads++
				if quad+pads >= 4 {
					quad = 0
					break
				}
			}
			continue
		}
		v := val[c]
		if v < 0 {
			continue
		}
		pads = 0
		nchars++
		acc = acc<<6 | uint32(v)
		quad++
		switch quad {
		case 2:
			out = append(out, byte(acc>>4))
		case 3:
			out = append(out, byte(acc>>2))
		case 4:
			out = append(out, byte(acc))
			quad = 0
		}
	}
	if quad != 0 {
		if quad == 1 {
			return nil, fmt.Errorf("Invalid base64-encoded string: number of "+
				"data characters (%d) cannot be 1 more than a multiple of 4", nchars)
		}
		return nil, errors.New("Incorrect padding")
	}
	return out, nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// decodeUTF8Replace is bytes.decode("utf-8", "replace"): one U+FFFD per
// maximal invalid sequence.
func decodeUTF8Replace(b []byte, out *strings.Builder) {
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r != utf8.RuneError || size > 1 {
			out.WriteRune(r)
			b = b[size:]
			continue
		}
		// invalid: swallow the valid prefix of a truncated sequence
		n := 1
		c := b[0]
		need := 0
		lo, hi := byte(0x80), byte(0xbf)
		switch {
		case c >= 0xc2 && c <= 0xdf:
			need = 1
		case c >= 0xe0 && c <= 0xef:
			need = 2
			if c == 0xe0 {
				lo = 0xa0
			} else if c == 0xed {
				hi = 0x9f
			}
		case c >= 0xf0 && c <= 0xf4:
			need = 3
			if c == 0xf0 {
				lo = 0x90
			} else if c == 0xf4 {
				hi = 0x8f
			}
		}
		for i := 1; i <= need && i < len(b); i++ {
			if b[i] < lo || b[i] > hi {
				break
			}
			n++
			lo, hi = 0x80, 0xbf
		}
		out.WriteRune(utf8.RuneError)
		b = b[n:]
	}
}

// unquoteLatin1 is urllib.parse.unquote() applied to a latin-1 decoded
// value: %XX runs are decoded as UTF-8, every other byte is one character.
func unquoteLatin1(v []byte) string {
	var out strings.Builder
	out.Grow(len(v))
	var run []byte
	flush := func() {
		if len(run) > 0 {
			decodeUTF8Replace(run, &out)
			run = run[:0]
		}
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '%' && i+2 < len(v) {
			h, ok1 := unhex(v[i+1])
			l, ok2 := unhex(v[i+2])
			if ok1 && ok2 {
				run = append(run, h<<4|l)
				i += 2
				continue
			}
		}
		flush()
		out.WriteRune(rune(c))
	}
	flush()
	return out.String()
}

func latin1(b []byte) string {
	ascii := true
	for _, c := range b {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return string(b)
	}
	var out strings.Builder
	for _, c := range b {
		out.WriteRune(rune(c))
	}
	return out.String()
}

// decodeExpBytes: the base64 body of a .exp file -> flat settings.
func decodeExpBytes(raw []byte) (*Flat, error) {
	decoded, err := b64Decode(raw)
	if err != nil {
		return nil, err
	}
	flat := &Flat{m: map[string]string{}}
	for _, pair := range bytes.Split(decoded, []byte("&")) {
		if len(pair) == 0 {
			continue
		}
		key, value := pair, []byte(nil)
		if i := bytes.IndexByte(pair, '='); i >= 0 {
			key, value = pair[:i], pair[i+1:]
		}
		flat.set(latin1(key), unquoteLatin1(value))
	}
	return flat, nil
}

func openZip(path string) (*zip.ReadCloser, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		if errors.Is(err, zip.ErrFormat) {
			return nil, errors.New("File is not a zip file")
		}
		return nil, err
	}
	return zr, nil
}

// parseExpFile accepts the downloaded .zip, a raw .exp, or an
// already-extracted file.
func parseExpFile(path string) (*Flat, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(data, []byte("PK")) {
		return decodeExpBytes(data) // raw .exp = base64 body directly
	}
	// ZIP download -> pull the single .exp member's base64 body
	zr, err := openZip(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	var pick *zip.File
	for _, f := range zr.File {
		if strings.HasSuffix(lower(f.Name), ".exp") {
			pick = f
			break
		}
	}
	if pick == nil {
		for _, f := range zr.File {
			if !strings.HasSuffix(f.Name, "/") {
				pick = f
				break
			}
		}
	}
	if pick == nil {
		return nil, fmt.Errorf("No .exp member found inside %s", path)
	}
	rc, err := pick.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	body, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	return decodeExpBytes(body)
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// expMemberName returns the inner .exp filename (used to label the firewall).
func expMemberName(path string) (string, error) {
	if strings.HasSuffix(lower(path), ".zip") {
		zr, err := openZip(path)
		if err != nil {
			return "", err
		}
		defer zr.Close()
		for _, f := range zr.File {
			if strings.HasSuffix(lower(f.Name), ".exp") {
				return baseName(f.Name), nil
			}
		}
	}
	return baseName(path), nil
}
