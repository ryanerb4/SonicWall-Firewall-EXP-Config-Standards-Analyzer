package main

// Small helpers that reproduce the Python standard-library behaviour the
// original tool relied on (html.escape, json.dumps, ipaddress, int(), ...),
// so the Go reports come out byte-for-byte identical.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var htmlEscaper = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;")

// esc is Python's html.escape(s, quote=True).
func esc(s string) string { return htmlEscaper.Replace(s) }

// pyJSONString is json.dumps(s) for a string (ensure_ascii=True).
func pyJSONString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r >= 0x20 && r <= 0x7e:
				b.WriteRune(r)
			case r > 0xffff:
				r -= 0x10000
				fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
			default:
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// pyJSONList is json.dumps(list_of_str).
func pyJSONList(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = pyJSONString(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// runePrefix is s[:n] counted in code points, like a Python str slice.
func runePrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos]
		}
		i++
	}
	return s
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

func itoa(n int) string { return strconv.Itoa(n) }

// or returns a unless it is empty (Python's `a or b` for strings).
func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func lower(s string) string { return strings.ToLower(s) }

func has(s, sub string) bool { return strings.Contains(s, sub) }

func inList(s string, list ...string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// strSet is a Python set of str.
type strSet map[string]struct{}

func newSet(items ...string) strSet {
	s := strSet{}
	for _, x := range items {
		s[x] = struct{}{}
	}
	return s
}

func (s strSet) add(x string)      { s[x] = struct{}{} }
func (s strSet) has(x string) bool { _, ok := s[x]; return ok }

// sorted is Python's sorted(set).
func (s strSet) sorted() []string {
	out := make([]string, 0, len(s))
	for x := range s {
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

// minus is sorted(s - other).
func (s strSet) minus(other strSet) []string {
	out := []string{}
	for x := range s {
		if !other.has(x) {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// sortedUnique is sorted(set(items)).
func sortedUnique(items []string) []string { return newSet(items...).sorted() }

// distinct reports how many different values the list holds (len(set(x))).
func distinct(items []string) int { return len(newSet(items...)) }

// truthy mirrors the tool's "is this setting switched on" test.
func truthy(v string) bool {
	return inList(lower(v), "1", "on", "yes", "true", "enabled")
}

// ---------------------------------------------------------------------------
// int()
// ---------------------------------------------------------------------------

// pyInt is Python's int(s, base) for base 10 or 16; ok=false on ValueError.
func pyInt(s string, base int) (*big.Int, bool) {
	t := strings.TrimFunc(s, unicode.IsSpace)
	neg := false
	if strings.HasPrefix(t, "+") || strings.HasPrefix(t, "-") {
		neg = t[0] == '-'
		t = t[1:]
	}
	if base == 16 && (strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X")) {
		t = t[2:]
		t = strings.TrimPrefix(t, "_")
	}
	if t == "" || strings.HasPrefix(t, "_") || strings.HasSuffix(t, "_") ||
		strings.Contains(t, "__") {
		return nil, false
	}
	t = strings.ReplaceAll(t, "_", "")
	for i := 0; i < len(t); i++ {
		c := t[i]
		isDigit := c >= '0' && c <= '9'
		isHex := (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !(isDigit || (base == 16 && isHex)) {
			return nil, false
		}
	}
	n, ok := new(big.Int).SetString(t, base)
	if !ok {
		return nil, false
	}
	if neg {
		n.Neg(n)
	}
	return n, true
}

// isDigits is str.isdigit() for the ASCII case.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// atoiLoose is int(s) for sorting, falling back to 0 when not a number.
func atoiLoose(s string) int64 {
	n, ok := pyInt(s, 10)
	if !ok || !n.IsInt64() {
		return 0
	}
	return n.Int64()
}

// ---------------------------------------------------------------------------
// ipaddress
// ---------------------------------------------------------------------------

// parseIPv4 is ipaddress.IPv4Address(s).
func parseIPv4(s string) (uint32, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return 0, false
	}
	var ip uint32
	for _, p := range parts {
		if !isDigits(p) || len(p) > 3 || (p != "0" && p[0] == '0') {
			return 0, false
		}
		n, _ := strconv.Atoi(p)
		if n > 255 {
			return 0, false
		}
		ip = ip<<8 | uint32(n)
	}
	return ip, true
}

func ipv4String(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", ip>>24, ip>>16&0xff, ip>>8&0xff, ip&0xff)
}

type ipv4Net struct {
	addr   uint32 // network address (host bits cleared)
	prefix int
}

func prefixFromMaskInt(m uint32) (int, bool) {
	tz := 32
	for i := 0; i < 32; i++ {
		if m>>uint(i)&1 == 1 {
			tz = i
			break
		}
	}
	prefix := 32 - tz
	if uint64(m)>>uint(tz) != (uint64(1)<<uint(prefix))-1 {
		return 0, false
	}
	return prefix, true
}

// parseIPv4Net is ipaddress.IPv4Network(s, strict=False): the part after the
// slash may be a prefix length, a netmask or a hostmask.
func parseIPv4Net(s string) (ipv4Net, bool) {
	parts := strings.Split(s, "/")
	if len(parts) > 2 {
		return ipv4Net{}, false
	}
	ip, ok := parseIPv4(parts[0])
	if !ok {
		return ipv4Net{}, false
	}
	prefix := 32
	if len(parts) == 2 {
		m := parts[1]
		if isDigits(m) {
			n, err := strconv.Atoi(m)
			if err != nil || n > 32 {
				return ipv4Net{}, false
			}
			prefix = n
		} else {
			mi, ok := parseIPv4(m)
			if !ok {
				return ipv4Net{}, false
			}
			if p, ok := prefixFromMaskInt(mi); ok {
				prefix = p
			} else if p, ok := prefixFromMaskInt(^mi); ok {
				prefix = p
			} else {
				return ipv4Net{}, false
			}
		}
	}
	return ipv4Net{addr: ip & netmaskBits(prefix), prefix: prefix}, true
}

func netmaskBits(prefix int) uint32 {
	if prefix == 0 {
		return 0
	}
	return ^uint32(0) << uint(32-prefix)
}

func (n ipv4Net) String() string      { return ipv4String(n.addr) + "/" + itoa(n.prefix) }
func (n ipv4Net) netmask() string     { return ipv4String(netmaskBits(n.prefix)) }
func (n ipv4Net) numAddresses() int64 { return int64(1) << uint(32-n.prefix) }

// fmtNet normalises "ip/mask" to CIDR, leaving anything else untouched.
func fmtNet(s string) string {
	if has(s, "/") {
		if n, ok := parseIPv4Net(s); ok {
			return n.String()
		}
	}
	return s
}

// ---------------------------------------------------------------------------
// Ordered JSON (Python dicts keep insertion order; Go maps do not)
// ---------------------------------------------------------------------------

// OMap is a JSON object that remembers key order.
type OMap struct {
	keys []string
	vals map[string]any
}

func newOMap() *OMap { return &OMap{vals: map[string]any{}} }

func (o *OMap) set(k string, v any) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

func (o *OMap) get(k string) (any, bool) {
	if o == nil {
		return nil, false
	}
	v, ok := o.vals[k]
	return v, ok
}

// parseJSON decodes JSON into string / json.Number / bool / nil / []any /
// *OMap values.
func parseJSON(data []byte) (any, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !json.Valid(data) {
		var probe any
		if err := json.Unmarshal(data, &probe); err != nil {
			return nil, err
		}
		return nil, errors.New("invalid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return decodeOrdered(dec)
}

func decodeOrdered(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	if d == '{' {
		om := newOMap()
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, _ := kt.(string)
			v, err := decodeOrdered(dec)
			if err != nil {
				return nil, err
			}
			om.set(key, v)
		}
		_, err := dec.Token()
		return om, err
	}
	list := []any{}
	for dec.More() {
		v, err := decodeOrdered(dec)
		if err != nil {
			return nil, err
		}
		list = append(list, v)
	}
	_, err = dec.Token()
	return list, err
}

func asMap(v any) *OMap {
	m, _ := v.(*OMap)
	return m
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// pyTruthy is bool(v) for a decoded JSON value.
func pyTruthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case json.Number:
		f, err := t.Float64()
		return err != nil || f != 0
	case []any:
		return len(t) > 0
	case *OMap:
		return t != nil && len(t.keys) > 0
	}
	return true
}

// pyStr is str(v) for a decoded JSON value.
func pyStr(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case string:
		return t
	case json.Number:
		return pyNumber(t)
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = pyRepr(x)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *OMap:
		parts := make([]string, len(t.keys))
		for i, k := range t.keys {
			parts[i] = pyRepr(k) + ": " + pyRepr(t.vals[k])
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return fmt.Sprint(v)
}

func pyRepr(v any) string {
	if s, ok := v.(string); ok {
		return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", `\'`) + "'"
	}
	return pyStr(v)
}

// pyNumber prints a JSON number the way Python would print the int / float
// json.loads produced from it.
func pyNumber(n json.Number) string {
	s := n.String()
	if !strings.ContainsAny(s, ".eE") {
		if i, ok := new(big.Int).SetString(s, 10); ok {
			return i.String()
		}
		return s
	}
	f, err := n.Float64()
	if err != nil {
		return s
	}
	if f == 0 {
		if strings.HasPrefix(s, "-") {
			return "-0.0"
		}
		return "0.0"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddddde±xx
	exp, _ := strconv.Atoi(e[strings.IndexByte(e, 'e')+1:])
	if exp >= -4 && exp < 16 {
		out := strconv.FormatFloat(f, 'f', -1, 64)
		if !strings.Contains(out, ".") {
			out += ".0"
		}
		return out
	}
	mant := e[:strings.IndexByte(e, 'e')]
	sign := "+"
	if exp < 0 {
		sign, exp = "-", -exp
	}
	return fmt.Sprintf("%se%s%02d", mant, sign, exp)
}

// jsonText turns a JSON value from the firewall export into the text the
// reports show: strings as-is, null as empty, anything else like str().
func jsonText(v any) string {
	if v == nil {
		return ""
	}
	return pyStr(v)
}

// numOf returns a JSON number as float64 (ok=false when it is not a number).
func numOf(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}
