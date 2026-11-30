package model

import (
	"bytes"
	"slices"
)

// Conflict es una cuenta con el secreto de otra pero con datos distintos.
type Conflict struct {
	Incoming Entry
	Existing Entry
}

// DedupeResult clasifica las cuentas recibidas frente a las existentes.
type DedupeResult struct {
	Unique     []Entry
	Duplicates []Entry
	Conflicts  []Conflict
}

// Dedupe compara cada cuenta recibida con las existentes y con las anteriores
// de la misma lista. El mismo secreto con los mismos datos es un duplicado; el
// mismo secreto con otros datos es un conflicto, que se comunica una sola vez.
func Dedupe(incoming, existing []Entry) DedupeResult {
	var d DedupeResult
	seen := slices.Clone(existing)

	for _, e := range incoming {
		var first *Entry
		duplicate := false
		for i := range seen {
			if !bytes.Equal(seen[i].Secret, e.Secret) {
				continue
			}
			if first == nil {
				first = &seen[i]
			}
			if sameAccount(seen[i], e) {
				duplicate = true
				break
			}
		}

		switch {
		case duplicate:
			d.Duplicates = append(d.Duplicates, e)
		case first != nil:
			d.Conflicts = append(d.Conflicts, Conflict{Incoming: e, Existing: *first})
			seen = append(seen, e)
		default:
			d.Unique = append(d.Unique, e)
			seen = append(seen, e)
		}
	}
	return d
}

func sameAccount(a, b Entry) bool {
	return a.Name == b.Name && a.Issuer == b.Issuer && a.Algorithm == b.Algorithm &&
		a.Digits == b.Digits && a.Period == b.Period
}
