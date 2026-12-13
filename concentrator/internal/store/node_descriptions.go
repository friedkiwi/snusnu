package store

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// schemaV22 adds owners' free-text descriptions of their systems, shown in
// the directory. A description belongs to an owner's control point, so it
// survives reconnects; an LU shows the description of its hosting CP.
var schemaV22 = []string{
	`CREATE TABLE node_descriptions (owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, netid TEXT NOT NULL, cp_name TEXT NOT NULL, description TEXT NOT NULL, updated_at BIGINT NOT NULL, PRIMARY KEY(owner_id,netid,cp_name))`,
}

// NodeDescriptionMax is the longest description in characters.
const NodeDescriptionMax = 500

// ErrNodeDescriptionTooLong is returned for a description over
// NodeDescriptionMax characters.
var ErrNodeDescriptionTooLong = errors.New("the description can be at most 500 characters")

// NormalizeNodeDescription trims a description, turns CR LF into LF and
// drops other control characters except LF and tab. It reports
// ErrNodeDescriptionTooLong when the result is too long.
func NormalizeNodeDescription(text string) (string, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, text)
	text = strings.TrimSpace(text)
	if utf8.RuneCountInString(text) > NodeDescriptionMax {
		return "", ErrNodeDescriptionTooLong
	}
	return text, nil
}

// NodeKey names an owner's control point.
type NodeKey struct{ OwnerID, NetID, CPName string }

// SetNodeDescription stores an owner's description of a control point; an
// empty description removes it. The text must already be normalized.
func (s *Store) SetNodeDescription(ctx context.Context, key NodeKey, text string) error {
	if text == "" {
		_, err := s.Exec(ctx, "DELETE FROM node_descriptions WHERE owner_id=? AND netid=? AND cp_name=?", key.OwnerID, key.NetID, key.CPName)
		return err
	}
	_, err := s.Exec(ctx, "INSERT INTO node_descriptions(owner_id,netid,cp_name,description,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(owner_id,netid,cp_name) DO UPDATE SET description=excluded.description,updated_at=excluded.updated_at", key.OwnerID, key.NetID, key.CPName, text, Now())
	return err
}

// NodeDescriptions returns every stored description by owner and CP.
func (s *Store) NodeDescriptions(ctx context.Context) (map[NodeKey]string, error) {
	rows, err := s.Query(ctx, "SELECT owner_id,netid,cp_name,description FROM node_descriptions")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[NodeKey]string{}
	for rows.Next() {
		var k NodeKey
		var text string
		if err = rows.Scan(&k.OwnerID, &k.NetID, &k.CPName, &text); err != nil {
			return nil, err
		}
		out[k] = text
	}
	return out, rows.Err()
}
