package manifest

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type kind int

const (
	tEOF kind = iota
	tName
	tNumber
	tString
	tPunct
)

type token struct {
	kind kind
	text string // decoded value for strings
	line int
}

type comment struct {
	text string
	line int
}

type lexer struct {
	src      string
	pos      int
	line     int
	tokens   []token
	comments []comment // line comments only
}

// tokenize splits Lua source without evaluating any of it.
func tokenize(src string) (*lexer, error) {
	l := &lexer{src: strings.TrimPrefix(src, "\ufeff"), line: 1}
	for l.pos < len(l.src) {
		if err := l.next(); err != nil {
			return nil, fmt.Errorf("line %d: %w", l.line, err)
		}
	}
	l.tokens = append(l.tokens, token{kind: tEOF, line: l.line})
	return l, nil
}

func (l *lexer) next() error {
	c := l.src[l.pos]
	switch {
	case c == '\n':
		l.line++
		l.pos++
	case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
		l.pos++
	case strings.HasPrefix(l.src[l.pos:], "--"):
		return l.comment()
	case c == '\'' || c == '"':
		return l.quoted(c)
	case c == '[' && l.longLevel(l.pos) >= 0:
		line := l.line
		s, err := l.long()
		if err != nil {
			return err
		}
		l.tokens = append(l.tokens, token{tString, s, line})
	case isDigit(c) || c == '.' && l.pos+1 < len(l.src) && isDigit(l.src[l.pos+1]):
		l.word(tNumber, func(c byte) bool { return isNameByte(c) || c == '.' })
	case isNameByte(c):
		l.word(tName, isNameByte)
	default:
		l.tokens = append(l.tokens, token{tPunct, l.src[l.pos : l.pos+1], l.line})
		l.pos++
	}
	return nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isNameByte(c byte) bool {
	return isDigit(c) || c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func (l *lexer) word(k kind, part func(byte) bool) {
	start := l.pos
	for l.pos < len(l.src) && part(l.src[l.pos]) {
		l.pos++
	}
	l.tokens = append(l.tokens, token{k, l.src[start:l.pos], l.line})
}

// longLevel returns the number of "=" of a long bracket opening at i, or -1.
func (l *lexer) longLevel(i int) int {
	if i >= len(l.src) || l.src[i] != '[' {
		return -1
	}
	j := i + 1
	for j < len(l.src) && l.src[j] == '=' {
		j++
	}
	if j < len(l.src) && l.src[j] == '[' {
		return j - i - 1
	}
	return -1
}

func (l *lexer) long() (string, error) {
	level := l.longLevel(l.pos)
	start := l.pos + level + 2
	end := strings.Index(l.src[start:], "]"+strings.Repeat("=", level)+"]")
	if end < 0 {
		return "", errors.New("unterminated long bracket")
	}
	s := l.src[start : start+end]
	l.line += strings.Count(s, "\n")
	l.pos = start + end + level + 2
	return strings.TrimPrefix(s, "\n"), nil
}

func (l *lexer) comment() error {
	l.pos += 2
	if l.longLevel(l.pos) >= 0 {
		_, err := l.long()
		return err
	}
	end := strings.IndexByte(l.src[l.pos:], '\n')
	if end < 0 {
		end = len(l.src) - l.pos
	}
	text := l.src[l.pos : l.pos+end]
	// Lua also ends a line at a bare CR; reading on would hide what follows it.
	if i := strings.IndexByte(text, '\r'); i >= 0 && i != len(text)-1 {
		return errors.New("carriage return inside a comment")
	}
	l.comments = append(l.comments, comment{text, l.line})
	l.pos += end
	return nil
}

func (l *lexer) quoted(q byte) error {
	var b strings.Builder
	for l.pos++; l.pos < len(l.src); {
		switch c := l.src[l.pos]; c {
		case q:
			l.pos++
			l.tokens = append(l.tokens, token{tString, b.String(), l.line})
			return nil
		case '\n', '\r':
			return errors.New("unterminated string")
		case '\\':
			if err := l.escape(&b); err != nil {
				return err
			}
		default:
			b.WriteByte(c)
			l.pos++
		}
	}
	return errors.New("unterminated string")
}

// escape decodes the common escapes and refuses the rest, so no key can be spelled unnoticed.
func (l *lexer) escape(b *strings.Builder) error {
	rest := l.src[l.pos+1:]
	if rest == "" {
		return errors.New("unterminated string")
	}
	simple := map[byte]byte{'a': 7, 'b': 8, 'f': 12, 'n': '\n', 'r': '\r', 't': '\t', 'v': 11, '\\': '\\', '"': '"', '\'': '\''}
	if v, ok := simple[rest[0]]; ok {
		b.WriteByte(v)
		l.pos += 2
		return nil
	}
	// No \x: Lua 5.1 on the routers does not know it and would read something else.
	digits := 0
	for digits < 3 && digits < len(rest) && isDigit(rest[digits]) {
		digits++
	}
	v, err := strconv.ParseUint(rest[:digits], 10, 8)
	if err != nil {
		return errors.New("unsupported escape in string")
	}
	b.WriteByte(byte(v))
	l.pos += 1 + digits
	return nil
}
