package verdict

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrInvalidRequest        = errors.New("invalid quarantine request")
	ErrForbidden             = errors.New("operator forbidden")
	ErrSlotNotFound          = errors.New("slot not found")
	ErrStaleSlot             = errors.New("stale slot")
	ErrIdempotencyConflict   = errors.New("idempotency conflict")
	ErrDependencyUnavailable = errors.New("authority unavailable")
)

type QuarantineRequest struct {
	IdempotencyKey          string
	SlotID                  string
	ExpectedPVCID           string
	ExpectedWorkerID        string
	ExpectedOwnerGeneration string
	ExpectedEpoch           int64
	Reason                  string
}

type QuarantineReceipt struct {
	ID                 string
	SlotID             string
	PVCID              string
	WorkerID           string
	OwnerGeneration    string
	Epoch              int64
	EpochExhausted     bool
	QuarantinedAt      time.Time
	AlreadyQuarantined bool
}

// Authority is an operator-only SQL boundary, deliberately separate from Store.
type Authority struct{ db *sql.DB }

func NewAuthority(db *sql.DB) (*Authority, error) {
	if db == nil {
		return nil, ErrDependencyUnavailable
	}
	return &Authority{db: db}, nil
}

var (
	quarantineUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	quarantineKey  = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

const quarantineOperation = "quarantine-slot/1"

// QuarantineSlot records irreversible database quarantine. It proves no physical
// fencing and exposes no slot reuse or release operation.
func (a *Authority) QuarantineSlot(ctx context.Context, authenticatedOperatorID string, request QuarantineRequest) (QuarantineReceipt, error) {
	if !validQuarantineRequest(authenticatedOperatorID, request) || ctx == nil {
		return QuarantineReceipt{}, ErrInvalidRequest
	}
	if a == nil || a.db == nil {
		return QuarantineReceipt{}, ErrDependencyUnavailable
	}
	body, err := json.Marshal(struct {
		Schema          string `json:"schema"`
		SlotID          string `json:"slot_id"`
		PVCID           string `json:"pvc_id"`
		WorkerID        string `json:"worker_id"`
		OwnerGeneration string `json:"owner_generation"`
		ExpectedEpoch   int64  `json:"expected_epoch"`
		Reason          string `json:"reason"`
	}{quarantineOperation, request.SlotID, request.ExpectedPVCID, request.ExpectedWorkerID,
		request.ExpectedOwnerGeneration, request.ExpectedEpoch, request.Reason})
	if err != nil {
		return QuarantineReceipt{}, ErrInvalidRequest
	}
	fingerprint := sha256.Sum256(body)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return QuarantineReceipt{}, ErrDependencyUnavailable
		}
		receipt, err, retry := a.quarantineTransaction(ctx, authenticatedOperatorID, request, fingerprint[:])
		if err == nil {
			return receipt, nil
		}
		if retry && ctx.Err() == nil && attempt < 2 {
			continue
		}
		switch err {
		case ErrForbidden, ErrSlotNotFound, ErrStaleSlot, ErrIdempotencyConflict:
			return QuarantineReceipt{}, err
		default:
			return QuarantineReceipt{}, ErrDependencyUnavailable
		}
	}
	return QuarantineReceipt{}, ErrDependencyUnavailable
}

func validQuarantineText(value string, maximum int) bool {
	return len(value) > 0 && len(value) <= maximum && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func validQuarantineRequest(operator string, q QuarantineRequest) bool {
	return quarantineUUID.MatchString(operator) && quarantineUUID.MatchString(q.ExpectedWorkerID) &&
		quarantineKey.MatchString(q.IdempotencyKey) && q.ExpectedEpoch > 0 &&
		validQuarantineText(q.SlotID, 128) && validQuarantineText(q.ExpectedPVCID, 128) &&
		validQuarantineText(q.ExpectedOwnerGeneration, 128) && validQuarantineText(q.Reason, 1024) &&
		strings.TrimSpace(q.Reason) != ""
}

func retryQuarantineSQL(err error) bool {
	var state interface{ SQLState() string }
	return errors.As(err, &state) && (state.SQLState() == "40001" || state.SQLState() == "40P01")
}

func (a *Authority) quarantineTransaction(ctx context.Context, operator string, q QuarantineRequest, fingerprint []byte) (receipt QuarantineReceipt, err error, retry bool) {
	commitStarted := false
	defer func() {
		// An ambiguous commit must be resolved by a later same-key invocation.
		if err != nil && !commitStarted {
			retry = retryQuarantineSQL(err)
		}
	}()
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return QuarantineReceipt{}, err, false
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SET LOCAL lock_timeout = '2s'"); err != nil {
		return QuarantineReceipt{}, err, false
	}
	if _, err = tx.ExecContext(ctx, "SET LOCAL statement_timeout = '5s'"); err != nil {
		return QuarantineReceipt{}, err, false
	}
	var lockID bool
	if err = tx.QueryRowContext(ctx, "SELECT id FROM authority_lock WHERE id = true FOR UPDATE").Scan(&lockID); err != nil || !lockID {
		if err == nil {
			err = ErrDependencyUnavailable
		}
		return QuarantineReceipt{}, err, false
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return QuarantineReceipt{}, err, false
	}
	now = now.UTC()
	var role string
	var active bool
	err = tx.QueryRowContext(ctx, "SELECT role, active FROM principal_registration WHERE id=$1", operator).Scan(&role, &active)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (role != "operator" || !active)) {
		return QuarantineReceipt{}, ErrForbidden, false
	}
	if err != nil {
		return QuarantineReceipt{}, err, false
	}
	var storedHash, response []byte
	var receiptID string
	err = tx.QueryRowContext(ctx, "SELECT request_hash, receipt_id, response FROM idempotency_record WHERE principal_id=$1 AND operation=$2 AND target=$3 AND key=$4", operator, quarantineOperation, q.SlotID, q.IdempotencyKey).Scan(&storedHash, &receiptID, &response)
	if err == nil {
		if !bytes.Equal(storedHash, fingerprint) {
			return QuarantineReceipt{}, ErrIdempotencyConflict, false
		}
		receipt, err = decodeQuarantineReceipt(response, receiptID, q)
		if err != nil {
			return QuarantineReceipt{}, err, false
		}
		commitStarted = true
		if err = tx.Commit(); err != nil {
			return QuarantineReceipt{}, err, false
		}
		return receipt, nil, false
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return QuarantineReceipt{}, err, false
	}
	var pvc, worker, generation, state string
	var epoch int64
	var exhausted bool
	var quarantinedAt sql.NullTime
	err = tx.QueryRowContext(ctx, "SELECT pvc_id,worker_id,owner_generation,epoch,state,epoch_exhausted,quarantined_at FROM worker_slot WHERE id=$1 FOR UPDATE", q.SlotID).Scan(&pvc, &worker, &generation, &epoch, &state, &exhausted, &quarantinedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return QuarantineReceipt{}, ErrSlotNotFound, false
	}
	if err != nil {
		return QuarantineReceipt{}, err, false
	}
	if pvc != q.ExpectedPVCID || worker != q.ExpectedWorkerID || generation != q.ExpectedOwnerGeneration || epoch != q.ExpectedEpoch {
		return QuarantineReceipt{}, ErrStaleSlot, false
	}
	receipt = QuarantineReceipt{SlotID: q.SlotID, PVCID: pvc, WorkerID: worker, OwnerGeneration: generation, Epoch: epoch, EpochExhausted: exhausted}
	oldEpoch := epoch
	switch state {
	case "quarantined":
		if !quarantinedAt.Valid {
			return QuarantineReceipt{}, ErrDependencyUnavailable, false
		}
		receipt.AlreadyQuarantined = true
		receipt.QuarantinedAt = quarantinedAt.Time.UTC()
	case "owned", "unqualified":
		receipt.QuarantinedAt = now
		if epoch == math.MaxInt64 {
			receipt.EpochExhausted = true
		} else {
			receipt.Epoch++
		}
		var result sql.Result
		result, err = tx.ExecContext(ctx, "UPDATE worker_slot SET epoch=$1,state='quarantined',epoch_exhausted=$2,quarantined_at=$3 WHERE id=$4", receipt.Epoch, receipt.EpochExhausted, now, q.SlotID)
		if err != nil {
			return QuarantineReceipt{}, err, false
		}
		var count int64
		count, err = result.RowsAffected()
		if err != nil || count != 1 {
			if err == nil {
				err = ErrDependencyUnavailable
			}
			return QuarantineReceipt{}, err, false
		}
	default:
		return QuarantineReceipt{}, ErrDependencyUnavailable, false
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return QuarantineReceipt{}, err, false
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	receipt.ID = fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	response, err = json.Marshal(receipt)
	if err != nil {
		return QuarantineReceipt{}, err, false
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO idempotency_record(principal_id,operation,target,key,request_hash,receipt_id,response,created_at,retain_until) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)", operator, quarantineOperation, q.SlotID, q.IdempotencyKey, fingerprint, receipt.ID, response, now, now.Add(24*time.Hour))
	if err != nil {
		return QuarantineReceipt{}, err, false
	}
	if !receipt.AlreadyQuarantined {
		_, err = tx.ExecContext(ctx, "INSERT INTO slot_transition(receipt_id,slot_id,pvc_id,worker_id,owner_generation,old_state,old_epoch,new_epoch,epoch_exhausted,operator_id,reason,recorded_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)", receipt.ID, q.SlotID, pvc, worker, generation, state, oldEpoch, receipt.Epoch, receipt.EpochExhausted, operator, q.Reason, now)
		if err != nil {
			return QuarantineReceipt{}, err, false
		}
	}
	commitStarted = true
	if err = tx.Commit(); err != nil {
		return QuarantineReceipt{}, err, false
	}
	return receipt, nil, false
}

func decodeQuarantineReceipt(response []byte, id string, q QuarantineRequest) (QuarantineReceipt, error) {
	var receipt QuarantineReceipt
	if len(response) == 0 || len(response) > 4096 || json.Unmarshal(response, &receipt) != nil {
		return QuarantineReceipt{}, ErrDependencyUnavailable
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, response) || !quarantineUUID.MatchString(receipt.ID) || receipt.ID != id ||
		receipt.SlotID != q.SlotID || receipt.PVCID != q.ExpectedPVCID || receipt.WorkerID != q.ExpectedWorkerID ||
		receipt.OwnerGeneration != q.ExpectedOwnerGeneration || receipt.QuarantinedAt.IsZero() || receipt.Epoch <= 0 ||
		(receipt.EpochExhausted && receipt.Epoch != math.MaxInt64) {
		return QuarantineReceipt{}, ErrDependencyUnavailable
	}
	expectedEpoch := q.ExpectedEpoch
	if !receipt.AlreadyQuarantined && expectedEpoch != math.MaxInt64 {
		expectedEpoch++
	}
	if receipt.Epoch != expectedEpoch || (!receipt.AlreadyQuarantined && receipt.EpochExhausted != (q.ExpectedEpoch == math.MaxInt64)) {
		return QuarantineReceipt{}, ErrDependencyUnavailable
	}
	return receipt, nil
}
