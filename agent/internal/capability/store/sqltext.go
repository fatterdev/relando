package store

import (
	"fmt"
	"strings"

	"github.com/fatterdev/relando/agent/internal/capability"
)

// sqlTokenKind classifies one token produced by sqlScanner.
type sqlTokenKind int

const (
	sqlTokenWord sqlTokenKind = iota
	sqlTokenSemicolon
	sqlTokenOther
)

// sqlScanner tokenizes SQL well enough to split statements and classify
// read-only access. String literals, quoted identifiers, and comments are
// skipped so their contents can never be mistaken for SQL keywords.
type sqlScanner struct {
	text string
	pos  int
}

func (s *sqlScanner) next() (sqlTokenKind, string, bool) {
	for s.pos < len(s.text) {
		c := s.text[s.pos]
		switch {
		case isSQLSpace(c):
			s.pos++
		case c == '-' && s.peek(1) == '-':
			s.skipLineComment(2)
		case c == '/' && s.peek(1) == '*':
			s.skipBlockComment()
		case c == '\'':
			s.skipQuoted('\'')
		case c == '"':
			s.skipQuoted('"')
		case c == '`':
			s.skipQuoted('`')
		case c == '[':
			s.skipBracketIdentifier()
		case c == '$':
			if s.skipDollarQuote() {
				continue
			}
			s.pos++
			return sqlTokenOther, "$", true
		case c == ';':
			s.pos++
			return sqlTokenSemicolon, ";", true
		case isSQLWordStart(c):
			start := s.pos
			s.pos++
			for s.pos < len(s.text) && isSQLWordPart(s.text[s.pos]) {
				s.pos++
			}
			return sqlTokenWord, strings.ToUpper(s.text[start:s.pos]), true
		default:
			s.pos++
			return sqlTokenOther, string(c), true
		}
	}
	return 0, "", false
}

func (s *sqlScanner) peek(offset int) byte {
	if s.pos+offset >= len(s.text) {
		return 0
	}
	return s.text[s.pos+offset]
}

func (s *sqlScanner) skipLineComment(prefix int) {
	s.pos += prefix
	for s.pos < len(s.text) && s.text[s.pos] != '\n' {
		s.pos++
	}
}

// skipBlockComment ends at the first */. MySQL and SQLite do not nest block
// comments; treating them as nested could hide a statement from the
// multi-statement and read-only checks. Over-denying Postgres/SQL Server
// nested comments is the fail-closed direction.
func (s *sqlScanner) skipBlockComment() {
	s.pos += 2
	for s.pos < len(s.text) {
		if s.text[s.pos] == '*' && s.peek(1) == '/' {
			s.pos += 2
			return
		}
		s.pos++
	}
}

func (s *sqlScanner) skipQuoted(quote byte) {
	s.pos++
	for s.pos < len(s.text) {
		c := s.text[s.pos]
		if c != quote {
			s.pos++
			continue
		}
		if s.peek(1) == quote {
			s.pos += 2
			continue
		}
		s.pos++
		return
	}
}

func (s *sqlScanner) skipBracketIdentifier() {
	s.pos++
	for s.pos < len(s.text) {
		if s.text[s.pos] == ']' {
			if s.peek(1) == ']' {
				s.pos += 2
				continue
			}
			s.pos++
			return
		}
		s.pos++
	}
}

// skipDollarQuote skips PostgreSQL $tag$...$tag$ literals. It reports false
// for positional placeholders such as $1.
func (s *sqlScanner) skipDollarQuote() bool {
	end := s.pos + 1
	for end < len(s.text) && isSQLWordPart(s.text[end]) {
		end++
	}
	if end >= len(s.text) || s.text[end] != '$' {
		return false
	}
	tag := s.text[s.pos : end+1]
	closing := strings.Index(s.text[end+1:], tag)
	if closing < 0 {
		// Unterminated dollar quote: consume the rest so no keyword leaks.
		s.pos = len(s.text)
		return true
	}
	s.pos = end + 1 + closing + len(tag)
	return true
}

func isSQLSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '\f', '\v':
		return true
	}
	return false
}

func isSQLWordStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

func isSQLWordPart(c byte) bool {
	return isSQLWordStart(c) || c >= '0' && c <= '9' || c == '$'
}

// splitSQLStatements splits a SQL string on top-level semicolons. Semicolons
// inside literals, quoted identifiers, and comments are preserved.
func splitSQLStatements(text string) []string {
	scanner := &sqlScanner{text: text}
	segments := make([]string, 0, 1)
	start := 0
	for {
		kind, _, ok := scanner.next()
		if !ok {
			break
		}
		if kind != sqlTokenSemicolon {
			continue
		}
		if segment := strings.TrimSpace(text[start : scanner.pos-1]); segment != "" {
			segments = append(segments, segment)
		}
		start = scanner.pos
	}
	if segment := strings.TrimSpace(text[start:]); segment != "" {
		segments = append(segments, segment)
	}
	return segments
}

// sqlTokens returns the unquoted, uppercased word tokens of a SQL string.
func sqlTokens(text string) []string {
	scanner := &sqlScanner{text: text}
	var tokens []string
	for {
		kind, token, ok := scanner.next()
		if !ok {
			return tokens
		}
		if kind == sqlTokenWord {
			tokens = append(tokens, token)
		}
	}
}

// sqlRowKeywords lists the leading keywords that can return a result set.
var sqlRowKeywords = map[string]struct{}{
	"SELECT":   {},
	"WITH":     {},
	"SHOW":     {},
	"DESCRIBE": {},
	"DESC":     {},
	"EXPLAIN":  {},
	"VALUES":   {},
	"TABLE":    {},
	"PRAGMA":   {},
}

// sqlReadOnlyFirst lists the leading keywords allowed in read-only mode.
var sqlReadOnlyFirst = map[string]struct{}{
	"SELECT":   {},
	"WITH":     {},
	"SHOW":     {},
	"DESCRIBE": {},
	"DESC":     {},
	"EXPLAIN":  {},
	"VALUES":   {},
	"TABLE":    {},
}

// sqlWriteKeywords are denied anywhere in a read-only statement. The list is
// deliberately conservative: the database account and the read-only session
// remain the real boundary.
var sqlWriteKeywords = map[string]struct{}{
	"INSERT":      {},
	"UPDATE":      {},
	"DELETE":      {},
	"MERGE":       {},
	"REPLACE":     {},
	"UPSERT":      {},
	"CREATE":      {},
	"ALTER":       {},
	"DROP":        {},
	"TRUNCATE":    {},
	"GRANT":       {},
	"REVOKE":      {},
	"DENY":        {},
	"EXEC":        {},
	"EXECUTE":     {},
	"CALL":        {},
	"SET":         {},
	"USE":         {},
	"BACKUP":      {},
	"RESTORE":     {},
	"DBCC":        {},
	"BULK":        {},
	"VACUUM":      {},
	"REINDEX":     {},
	"ATTACH":      {},
	"DETACH":      {},
	"ANALYZE":     {},
	"PRAGMA":      {},
	"COPY":        {},
	"LOAD":        {},
	"LOCK":        {},
	"UNLOCK":      {},
	"RENAME":      {},
	"INTO":        {},
	"REFRESH":     {},
	"IMPORT":      {},
	"KILL":        {},
	"SHUTDOWN":    {},
	"RECONFIGURE": {},
	"CHECKPOINT":  {},
}

// isRowReturningSQL reports whether a statement should use Query instead of
// Exec. Non-row statements use Exec so RowsAffected is available. A WITH
// statement that contains a write keyword is a data-modifying CTE and uses
// Exec as well.
func isRowReturningSQL(text string) bool {
	tokens := sqlTokens(text)
	if len(tokens) == 0 {
		return false
	}
	if _, ok := sqlRowKeywords[tokens[0]]; !ok {
		return false
	}
	if tokens[0] == "WITH" {
		for _, token := range tokens[1:] {
			if _, write := sqlWriteKeywords[token]; write {
				return false
			}
		}
	}
	return true
}

// checkReadOnlySQL rejects statements that are not provably read-only. It is a
// defense-in-depth check on top of the read-only session set by each adapter.
func checkReadOnlySQL(text string) error {
	tokens := sqlTokens(text)
	if len(tokens) == 0 {
		return fmt.Errorf("%w: empty statement", capability.ErrInvalid)
	}
	if _, ok := sqlReadOnlyFirst[tokens[0]]; !ok {
		return fmt.Errorf("%w: statement %q is not read-only (mode read-only)", capability.ErrDenied, tokens[0])
	}
	for _, token := range tokens[1:] {
		if _, ok := sqlWriteKeywords[token]; ok {
			return fmt.Errorf("%w: statement contains write keyword %q (mode read-only)", capability.ErrDenied, token)
		}
	}
	return nil
}
