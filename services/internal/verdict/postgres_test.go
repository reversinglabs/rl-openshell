package verdict

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const testOperator = "00000000-0000-4000-8000-000000000001"
const testWorker = "00000000-0000-4000-8000-000000000002"
const testInactive = "00000000-0000-4000-8000-000000000003"

type sqlFixture struct{ Owner, Writer, Worker string }

func fixtureDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("fixture connection failed")
	}
	t.Cleanup(func() { db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if db.PingContext(ctx) != nil {
		t.Fatal("fixture connection unavailable")
	}
	return db
}

func mustSQL(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatal("fixture SQL failed")
	}
}

func TestQuarantineNilDatabase(t *testing.T) {
	if _, err := NewAuthority(nil); !errors.Is(err, ErrDependencyUnavailable) {
		t.Fatal("nil database accepted")
	}
}

func TestQuarantineLive(t *testing.T) {
	if os.Getenv("RL_C05_SQL_LIVE") != "1" {
		t.Skip("disposable PostgreSQL opt-in required")
	}
	path := os.Getenv("RL_C05_SQL_CONFIG")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private fixture config required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("fixture config unreadable")
	}
	var cfg sqlFixture
	if json.Unmarshal(b, &cfg) != nil || cfg.Owner == "" || cfg.Writer == "" || cfg.Worker == "" {
		t.Fatal("invalid fixture config")
	}
	owner := fixtureDB(t, cfg.Owner)
	writer := fixtureDB(t, cfg.Writer)
	worker := fixtureDB(t, cfg.Worker)
	migration, err := os.ReadFile("../../migrations/001_authority.sql")
	if err != nil {
		t.Fatal("migration unavailable")
	}
	mustSQL(t, owner, string(migration))
	mustSQL(t, owner, "INSERT INTO principal_registration VALUES ($1,'operator',true),($2,'worker',true),($3,'operator',false)", testOperator, testWorker, testInactive)
	t.Log("C05_SETUP_OK_v1")
	a, err := NewAuthority(writer)
	if err != nil {
		t.Fatal("authority construction failed")
	}
	serial := 0
	seed := func(t *testing.T, epoch int64) QuarantineRequest {
		serial++
		id := fmt.Sprintf("slot-%d", serial)
		mustSQL(t, owner, "INSERT INTO worker_slot(id,pvc_id,worker_id,owner_generation,epoch,state) VALUES($1,'pvc-1',$2,'generation-1',$3,'owned')", id, testWorker, epoch)
		return QuarantineRequest{IdempotencyKey: "test_key_00000001", SlotID: id, ExpectedPVCID: "pvc-1", ExpectedWorkerID: testWorker, ExpectedOwnerGeneration: "generation-1", ExpectedEpoch: epoch, Reason: "unknown writer"}
	}
	counts := func(t *testing.T, id string, wantHistory, wantReceipts int) {
		t.Helper()
		var h, r int
		if owner.QueryRow("SELECT count(*) FROM slot_transition WHERE slot_id=$1", id).Scan(&h) != nil || owner.QueryRow("SELECT count(*) FROM idempotency_record WHERE target=$1", id).Scan(&r) != nil {
			t.Fatal("durable count unavailable")
		}
		if h != wantHistory || r != wantReceipts {
			t.Fatalf("durable counts = %d/%d; want %d/%d", h, r, wantHistory, wantReceipts)
		}
	}
	unchanged := func(t *testing.T, q QuarantineRequest) {
		t.Helper()
		var epoch int64
		var state string
		if owner.QueryRow("SELECT epoch,state FROM worker_slot WHERE id=$1", q.SlotID).Scan(&epoch, &state) != nil || epoch != q.ExpectedEpoch || state != "owned" {
			t.Fatal("rejected operation changed slot")
		}
		counts(t, q.SlotID, 0, 0)
	}
	ok := func(t *testing.T, q QuarantineRequest) QuarantineReceipt {
		t.Helper()
		before := time.Now()
		r, e := a.QuarantineSlot(context.Background(), testOperator, q)
		if e != nil {
			if errors.Is(e, ErrDependencyUnavailable) {
				t.Fatal("C05_DENY_ALL_EXPECTED:legitimate_quarantine_denied")
			}
			t.Fatal("legitimate quarantine denied")
		}
		if r.ID == "" || r.SlotID != q.SlotID || r.PVCID != q.ExpectedPVCID || r.WorkerID != q.ExpectedWorkerID || r.OwnerGeneration != q.ExpectedOwnerGeneration || r.Epoch != q.ExpectedEpoch+1 || r.AlreadyQuarantined || r.EpochExhausted || r.QuarantinedAt.Before(before.Add(-time.Second)) || r.QuarantinedAt.After(time.Now().Add(time.Second)) {
			t.Fatal("incorrect committed receipt")
		}
		return r
	}
	t.Run("replay_restart_conflict_and_fresh_key", func(t *testing.T) {
		q := seed(t, 3)
		r := ok(t, q)
		counts(t, q.SlotID, 1, 1)
		restarted, _ := NewAuthority(fixtureDB(t, cfg.Writer))
		replay, e := restarted.QuarantineSlot(context.Background(), testOperator, q)
		if e != nil || !reflect.DeepEqual(r, replay) {
			t.Fatal("restart did not preserve exact receipt")
		}
		changed := q
		changed.Reason = "changed"
		if _, e = a.QuarantineSlot(context.Background(), testOperator, changed); !errors.Is(e, ErrIdempotencyConflict) {
			t.Fatal("changed-body replay accepted")
		}
		q.IdempotencyKey = "test_key_00000002"
		if _, e = a.QuarantineSlot(context.Background(), testOperator, q); !errors.Is(e, ErrStaleSlot) {
			t.Fatal("old epoch accepted")
		}
		q.ExpectedEpoch = r.Epoch
		fresh, e := a.QuarantineSlot(context.Background(), testOperator, q)
		if e != nil || !fresh.AlreadyQuarantined || fresh.ID == r.ID || fresh.Epoch != r.Epoch || !fresh.QuarantinedAt.Equal(r.QuarantinedAt) {
			t.Fatal("fresh key changed quarantine")
		}
		counts(t, q.SlotID, 1, 2)
		mustSQL(t, owner, "UPDATE principal_registration SET active=false WHERE id=$1", testOperator)
		defer mustSQL(t, owner, "UPDATE principal_registration SET active=true WHERE id=$1", testOperator)
		if _, e = a.QuarantineSlot(context.Background(), testOperator, q); !errors.Is(e, ErrForbidden) {
			t.Fatal("inactive operator replay accepted")
		}
	})
	t.Run("ownership_and_actor_denials", func(t *testing.T) {
		for _, which := range []string{"pvc", "worker", "generation", "epoch", "inactive", "worker_actor", "missing"} {
			t.Run(which, func(t *testing.T) {
				original := seed(t, 3)
				q := original
				actor := testOperator
				want := ErrStaleSlot
				switch which {
				case "pvc":
					q.ExpectedPVCID = "other"
				case "worker":
					q.ExpectedWorkerID = testOperator
				case "generation":
					q.ExpectedOwnerGeneration = "other"
				case "epoch":
					q.ExpectedEpoch++
				case "inactive":
					actor = testInactive
					want = ErrForbidden
				case "worker_actor":
					actor = testWorker
					want = ErrForbidden
				case "missing":
					q.SlotID = "missing"
					want = ErrSlotNotFound
				}
				if _, e := a.QuarantineSlot(context.Background(), actor, q); !errors.Is(e, want) {
					if errors.Is(e, ErrDependencyUnavailable) {
						t.Fatal("C05_DENY_ALL_EXPECTED:request_denied_as_dependency")
					}
					t.Fatal("incorrect denial category")
				}
				unchanged(t, original)
			})
		}
	})
	t.Run("invalid_input", func(t *testing.T) {
		for _, which := range []string{"key_short", "key_long", "key_char", "slot_empty", "slot_long", "slot_utf8", "slot_nul", "pvc_nul", "worker_upper", "worker_nul", "generation_nul", "generation_empty", "epoch", "reason_blank", "reason_long", "reason_utf8", "reason_nul", "actor_nul", "actor_upper"} {
			t.Run(which, func(t *testing.T) {
				original := seed(t, 3)
				q := original
				actor := testOperator
				switch which {
				case "key_short":
					q.IdempotencyKey = "short"
				case "key_long":
					q.IdempotencyKey = strings.Repeat("a", 129)
				case "key_char":
					q.IdempotencyKey = "test_key_0000000!"
				case "slot_empty":
					q.SlotID = ""
				case "slot_long":
					q.SlotID = strings.Repeat("x", 129)
				case "slot_utf8":
					q.SlotID = "\xff"
				case "slot_nul":
					q.SlotID = "x\x00"
				case "pvc_nul":
					q.ExpectedPVCID = "x\x00"
				case "worker_upper":
					q.ExpectedWorkerID = "ABCDEF00-0000-4000-8000-000000000002"
				case "worker_nul":
					q.ExpectedWorkerID += "\x00"
				case "generation_nul":
					q.ExpectedOwnerGeneration = "x\x00"
				case "generation_empty":
					q.ExpectedOwnerGeneration = ""
				case "epoch":
					q.ExpectedEpoch = 0
				case "reason_blank":
					q.Reason = " \n\t"
				case "reason_long":
					q.Reason = strings.Repeat("x", 1025)
				case "reason_utf8":
					q.Reason = "\xff"
				case "reason_nul":
					q.Reason = "x\x00"
				case "actor_nul":
					actor += "\x00"
				case "actor_upper":
					actor = "ABCDEF00-0000-4000-8000-000000000001"
				}
				if _, e := a.QuarantineSlot(context.Background(), actor, q); !errors.Is(e, ErrInvalidRequest) {
					if errors.Is(e, ErrDependencyUnavailable) {
						t.Fatal("C05_DENY_ALL_EXPECTED:validation_not_implemented")
					}
					t.Fatal("invalid request did not fail closed")
				}
				unchanged(t, original)
			})
		}
	})
	t.Run("exhaustion", func(t *testing.T) {
		q := seed(t, math.MaxInt64)
		r, e := a.QuarantineSlot(context.Background(), testOperator, q)
		if e != nil || r.Epoch != math.MaxInt64 || !r.EpochExhausted || r.AlreadyQuarantined {
			if errors.Is(e, ErrDependencyUnavailable) {
				t.Fatal("C05_DENY_ALL_EXPECTED:exhaustion_not_implemented")
			}
			t.Fatal("epoch exhaustion escaped quarantine")
		}
		counts(t, q.SlotID, 1, 1)
	})
	t.Run("corrupt_replay_fails_closed", func(t *testing.T) {
		q := seed(t, 3)
		ok(t, q)
		mustSQL(t, owner, "UPDATE idempotency_record SET response=$1 WHERE target=$2", []byte(`{"ID":""}`), q.SlotID)
		if _, e := a.QuarantineSlot(context.Background(), testOperator, q); !errors.Is(e, ErrDependencyUnavailable) {
			t.Fatal("invalid stored receipt accepted")
		}
		counts(t, q.SlotID, 1, 1)
	})
	t.Run("missing_mutex_fails_closed", func(t *testing.T) {
		q := seed(t, 3)
		mustSQL(t, owner, "DELETE FROM authority_lock")
		defer mustSQL(t, owner, "INSERT INTO authority_lock VALUES(true)")
		if _, e := a.QuarantineSlot(context.Background(), testOperator, q); !errors.Is(e, ErrDependencyUnavailable) {
			t.Fatal("missing authority mutex accepted")
		}
		unchanged(t, q)
	})
	t.Run("canonical_vectors_and_key_bounds", func(t *testing.T) {
		for _, reason := range []string{"unknown writer", "<x>", "é e\u0301"} {
			q := seed(t, 3)
			q.Reason = reason
			q.IdempotencyKey = strings.Repeat("a", 128)
			ok(t, q)
			reasonJSON, _ := json.Marshal(reason)
			canonical := fmt.Sprintf(`{"schema":"quarantine-slot/1","slot_id":"%s","pvc_id":"pvc-1","worker_id":"00000000-0000-4000-8000-000000000002","owner_generation":"generation-1","expected_epoch":3,"reason":%s}`, q.SlotID, reasonJSON)
			if reason == "<x>" && !strings.Contains(canonical, `"\u003cx\u003e"`) {
				t.Fatal("HTML vector changed")
			}
			want := sha256.Sum256([]byte(canonical))
			var got []byte
			if owner.QueryRow("SELECT request_hash FROM idempotency_record WHERE target=$1", q.SlotID).Scan(&got) != nil || !bytes.Equal(got, want[:]) {
				t.Fatal("canonical fingerprint differs")
			}
		}
	})
	t.Run("concurrency", func(t *testing.T) {
		for _, same := range []bool{true, false} {
			func() {
				q := seed(t, 3)
				q2 := q
				if !same {
					q2.IdempotencyKey = "test_key_00000002"
				}
				pools := []*sql.DB{fixtureDB(t, cfg.Writer), fixtureDB(t, cfg.Writer)}
				authorities := make([]*Authority, 2)
				pids := make([]int, 2)
				for i, pool := range pools {
					pool.SetMaxOpenConns(1)
					pool.SetMaxIdleConns(1)
					if pool.QueryRow("SELECT pg_backend_pid()").Scan(&pids[i]) != nil {
						t.Fatal("concurrent writer backend unavailable")
					}
					authorities[i], _ = NewAuthority(pool)
				}
				if pids[0] == pids[1] {
					t.Fatal("concurrent writers share a backend")
				}
				observer := fixtureDB(t, cfg.Writer)
				observer.SetMaxOpenConns(1)
				observer.SetMaxIdleConns(1)
				holder, err := owner.Begin()
				if err != nil {
					t.Fatal("contention mutex fixture unavailable")
				}
				var wg sync.WaitGroup
				defer func() {
					holder.Rollback()
					wg.Wait()
				}()
				if _, err = holder.Exec("SELECT id FROM authority_lock WHERE id=true FOR UPDATE"); err != nil {
					t.Fatal("contention mutex fixture failed")
				}
				start := make(chan struct{})
				rs := make([]QuarantineReceipt, 2)
				es := make([]error, 2)
				for i, req := range []QuarantineRequest{q, q2} {
					wg.Add(1)
					go func(i int, req QuarantineRequest) {
						defer wg.Done()
						<-start
						rs[i], es[i] = authorities[i].QuarantineSlot(context.Background(), testOperator, req)
					}(i, req)
				}
				// Both independent transactions must be observed blocked by the
				// held mutex before it is released. Stay below its production 2s timeout.
				waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				poll := time.NewTicker(5 * time.Millisecond)
				defer poll.Stop()
				close(start)
				for {
					var waiting int
					if observer.QueryRowContext(waitCtx, "SELECT count(*) FROM pg_stat_activity WHERE pid IN ($1,$2) AND wait_event_type='Lock'", pids[0], pids[1]).Scan(&waiting) != nil {
						t.Fatal("could not observe both concurrent lock waits")
					}
					if waiting == 2 {
						break
					}
					select {
					case <-waitCtx.Done():
						t.Fatal("both writer backends did not contend before deadline")
					case <-poll.C:
					}
				}
				if holder.Rollback() != nil {
					t.Fatal("contention mutex release failed")
				}
				wg.Wait()
				if same {
					if es[0] != nil || es[1] != nil || !reflect.DeepEqual(rs[0], rs[1]) {
						if errors.Is(es[0], ErrDependencyUnavailable) && errors.Is(es[1], ErrDependencyUnavailable) {
							t.Fatal("C05_DENY_ALL_EXPECTED:concurrent_success_denied")
						}
						t.Fatal("same-key race failed")
					}
				} else {
					success := 0
					for _, e := range es {
						if e == nil {
							success++
						} else if !errors.Is(e, ErrStaleSlot) {
							t.Fatal("unexpected distinct-key outcome")
						}
					}
					if success != 1 {
						t.Fatal("distinct-key race did not serialize")
					}
				}
				counts(t, q.SlotID, 1, 1)
			}()
		}
	})
	t.Run("mutex_deadline", func(t *testing.T) {
		q := seed(t, 3)
		tx, e := owner.Begin()
		if e != nil {
			t.Fatal("mutex fixture failed")
		}
		defer tx.Rollback()
		if _, e = tx.Exec("SELECT id FROM authority_lock WHERE id=true FOR UPDATE"); e != nil {
			t.Fatal("mutex fixture failed")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		before := time.Now()
		_, e = a.QuarantineSlot(ctx, testOperator, q)
		if !errors.Is(e, ErrDependencyUnavailable) || time.Since(before) > time.Second {
			t.Fatal("bounded mutex wait failed")
		}
		unchanged(t, q)
	})
	t.Run("history_failure_rollback", func(t *testing.T) {
		q := seed(t, 3)
		mustSQL(t, owner, "CREATE FUNCTION fixture_reject_history() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture rejection'; END; $$; CREATE TRIGGER fixture_reject_history BEFORE INSERT ON slot_transition FOR EACH ROW EXECUTE FUNCTION fixture_reject_history()")
		defer mustSQL(t, owner, "DROP TRIGGER fixture_reject_history ON slot_transition; DROP FUNCTION fixture_reject_history()")
		if _, e := a.QuarantineSlot(context.Background(), testOperator, q); !errors.Is(e, ErrDependencyUnavailable) {
			t.Fatal("failed history reported success")
		}
		unchanged(t, q)
	})
	t.Run("privileges_and_irreversibility", func(t *testing.T) {
		q := seed(t, 3)
		ok(t, q)
		for _, stmt := range []string{"UPDATE principal_registration SET active=false", "UPDATE worker_slot SET pvc_id='other'", "UPDATE worker_slot SET worker_id='00000000-0000-4000-8000-000000000001'", "UPDATE worker_slot SET owner_generation='other'", "DELETE FROM slot_transition", "DELETE FROM idempotency_record", "DELETE FROM authority_lock", "INSERT INTO principal_registration VALUES('00000000-0000-4000-8000-000000000004','operator',true)", "INSERT INTO worker_slot(id,pvc_id,worker_id,owner_generation,epoch,state) VALUES('unauthorized','p','00000000-0000-4000-8000-000000000002','g',1,'owned')", "CREATE TABLE forbidden_table(id int)", "CREATE ROLE forbidden_role", "UPDATE worker_slot SET state='owned',quarantined_at=NULL", "UPDATE worker_slot SET epoch=epoch+1"} {
			if _, e := writer.Exec(stmt); e == nil {
				t.Fatal("state writer exceeded privilege boundary")
			}
		}
		for _, table := range []string{"authority_lock", "principal_registration", "worker_slot", "idempotency_record", "slot_transition"} {
			if _, e := worker.Exec("SELECT * FROM " + table); e == nil {
				t.Fatal("worker accessed authority table")
			}
		}
		if _, e := owner.Exec("UPDATE worker_slot SET state='owned',quarantined_at=NULL WHERE id=$1", q.SlotID); e == nil {
			t.Fatal("owner bypassed quarantine trigger")
		}
		counts(t, q.SlotID, 1, 1)
	})
}
