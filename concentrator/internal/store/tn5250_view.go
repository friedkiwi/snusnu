package store

import (
	"context"
	"database/sql"
	"errors"
)

// schemaV28 adds each user's choice of first TN5250 gateway panel: the
// flat list of every location (the default, ”) or the networks first
// ('networks').
var schemaV28 = []string{
	`ALTER TABLE users ADD COLUMN tn5250_view TEXT NOT NULL DEFAULT ''`,
}

// TN5250 gateway first panels.
const (
	TN5250ViewFlat     = ""
	TN5250ViewNetworks = "networks"
)

// TN5250View returns the user's first gateway panel.
func (s *Store) TN5250View(ctx context.Context, userID string) (string, error) {
	var view string
	err := s.Row(ctx, "SELECT tn5250_view FROM users WHERE id=?", userID).Scan(&view)
	if errors.Is(err, sql.ErrNoRows) {
		return TN5250ViewFlat, ErrNotFound
	}
	if view != TN5250ViewNetworks {
		view = TN5250ViewFlat
	}
	return view, err
}

// SetTN5250View stores the user's first gateway panel.
func (s *Store) SetTN5250View(ctx context.Context, userID, view string) error {
	if view != TN5250ViewNetworks {
		view = TN5250ViewFlat
	}
	result, err := s.Exec(ctx, "UPDATE users SET tn5250_view=? WHERE id=?", view, userID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}
