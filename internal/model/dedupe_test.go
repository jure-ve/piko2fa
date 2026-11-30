package model

import (
	"fmt"
	"testing"

	"github.com/jure-ve/piko2fa/internal/totp"
)

func newTestEntry(t *testing.T, secret []byte, name, issuer string) Entry {
	t.Helper()
	e, err := New(name, issuer, secret, totp.SHA1, 6, 30)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func numberedSecret(n int) []byte {
	return []byte(fmt.Sprintf("secreto-falso-%06d", n))
}

func TestDedupe(t *testing.T) {
	s1, s2 := numberedSecret(1), numberedSecret(2)
	existing := []Entry{newTestEntry(t, s1, "a", "E")}

	otherDigits := newTestEntry(t, s1, "a", "E")
	otherDigits.Digits = 8

	tests := []struct {
		name                                      string
		incoming                                  []Entry
		wantUnique, wantDuplicates, wantConflicts int
	}{
		{"nueva", []Entry{newTestEntry(t, s2, "b", "E")}, 1, 0, 0},
		{"igual que una existente", []Entry{newTestEntry(t, s1, "a", "E")}, 0, 1, 0},
		{"mismo secreto, otro nombre", []Entry{newTestEntry(t, s1, "otro", "E")}, 0, 0, 1},
		{"mismo secreto, otro emisor", []Entry{newTestEntry(t, s1, "a", "Otro")}, 0, 0, 1},
		{"mismo secreto, otros dígitos", []Entry{otherDigits}, 0, 0, 1},
		{"mismo nombre, otro secreto", []Entry{newTestEntry(t, s2, "a", "E")}, 1, 0, 0},
		{"repetida en la lista", []Entry{newTestEntry(t, s2, "b", "E"), newTestEntry(t, s2, "b", "E")}, 1, 1, 0},
		{"conflicto dentro de la lista", []Entry{newTestEntry(t, s2, "b", "E"), newTestEntry(t, s2, "c", "E")}, 1, 0, 1},
		{"conflicto repetido se comunica una vez", []Entry{newTestEntry(t, s1, "otro", "E"), newTestEntry(t, s1, "otro", "E")}, 0, 1, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Dedupe(tt.incoming, existing)
			if len(d.Unique) != tt.wantUnique || len(d.Duplicates) != tt.wantDuplicates || len(d.Conflicts) != tt.wantConflicts {
				t.Errorf("nuevas = %d, duplicadas = %d, conflictos = %d; se esperaban %d, %d, %d",
					len(d.Unique), len(d.Duplicates), len(d.Conflicts), tt.wantUnique, tt.wantDuplicates, tt.wantConflicts)
			}
		})
	}
}

func TestDedupeConflictNamesExistingAccount(t *testing.T) {
	existing := newTestEntry(t, fakeSecret, "a", "E")
	incoming := newTestEntry(t, fakeSecret, "otro", "E")

	d := Dedupe([]Entry{incoming}, []Entry{existing})
	if len(d.Conflicts) != 1 {
		t.Fatalf("conflictos = %d, se esperaba 1", len(d.Conflicts))
	}
	if d.Conflicts[0].Existing.ID != existing.ID || d.Conflicts[0].Incoming.ID != incoming.ID {
		t.Errorf("conflicto incorrecto: %v", d.Conflicts[0])
	}
}

func TestDedupeDoesNotModifyExisting(t *testing.T) {
	existing := make([]Entry, 1, 10)
	existing[0] = newTestEntry(t, numberedSecret(1), "a", "E")

	Dedupe([]Entry{newTestEntry(t, numberedSecret(2), "b", "E")}, existing)

	if extra := existing[:2][1]; extra.ID != "" {
		t.Error("Dedupe escribió en el arreglo recibido")
	}
}
