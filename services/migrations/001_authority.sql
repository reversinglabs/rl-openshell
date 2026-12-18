BEGIN;

CREATE TABLE authority_lock (id boolean PRIMARY KEY CHECK (id));
INSERT INTO authority_lock(id) VALUES (true);

CREATE TABLE principal_registration (
  id uuid PRIMARY KEY,
  role text NOT NULL CHECK (role IN ('operator','worker')),
  active boolean NOT NULL
);

CREATE TABLE worker_slot (
  id text PRIMARY KEY CHECK (octet_length(id) BETWEEN 1 AND 128),
  pvc_id text NOT NULL CHECK (octet_length(pvc_id) BETWEEN 1 AND 128),
  worker_id uuid NOT NULL REFERENCES principal_registration(id) ON DELETE RESTRICT,
  owner_generation text NOT NULL CHECK (octet_length(owner_generation) BETWEEN 1 AND 128),
  epoch bigint NOT NULL CHECK (epoch > 0),
  state text NOT NULL CHECK (state IN ('unqualified','owned','quarantined')),
  epoch_exhausted boolean NOT NULL DEFAULT false,
  quarantined_at timestamptz,
  CHECK ((state = 'quarantined') = (quarantined_at IS NOT NULL)),
  CHECK (NOT epoch_exhausted OR (epoch = 9223372036854775807 AND state = 'quarantined'))
);

CREATE TABLE idempotency_record (
  principal_id uuid NOT NULL REFERENCES principal_registration(id) ON DELETE RESTRICT,
  operation text NOT NULL CHECK (operation = 'quarantine-slot/1'),
  target text NOT NULL REFERENCES worker_slot(id) ON DELETE RESTRICT,
  key text NOT NULL CHECK (key ~ '^[A-Za-z0-9_-]{16,128}$'),
  request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
  receipt_id uuid NOT NULL UNIQUE,
  response bytea NOT NULL CHECK (octet_length(response) BETWEEN 1 AND 4096),
  created_at timestamptz NOT NULL,
  retain_until timestamptz NOT NULL,
  CHECK (retain_until >= created_at + interval '24 hours'),
  PRIMARY KEY (principal_id, operation, target, key)
);

CREATE TABLE slot_transition (
  receipt_id uuid PRIMARY KEY REFERENCES idempotency_record(receipt_id) ON DELETE RESTRICT,
  slot_id text NOT NULL REFERENCES worker_slot(id) ON DELETE RESTRICT,
  pvc_id text NOT NULL,
  worker_id uuid NOT NULL REFERENCES principal_registration(id) ON DELETE RESTRICT,
  owner_generation text NOT NULL,
  old_state text NOT NULL CHECK (old_state IN ('unqualified','owned')),
  old_epoch bigint NOT NULL CHECK (old_epoch > 0),
  new_epoch bigint NOT NULL CHECK (new_epoch >= old_epoch),
  epoch_exhausted boolean NOT NULL,
  operator_id uuid NOT NULL REFERENCES principal_registration(id) ON DELETE RESTRICT,
  reason text NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 1024),
  recorded_at timestamptz NOT NULL,
  CHECK ((NOT epoch_exhausted AND new_epoch > old_epoch AND new_epoch - old_epoch = 1)
      OR (epoch_exhausted AND old_epoch = 9223372036854775807 AND new_epoch = old_epoch))
);

CREATE FUNCTION protect_slot_quarantine() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.state = 'quarantined' THEN
    IF NEW IS DISTINCT FROM OLD THEN
      RAISE EXCEPTION 'quarantine is irreversible in this schema' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.state <> 'quarantined' OR NEW.quarantined_at IS NULL THEN
    RAISE EXCEPTION 'only quarantine transition is supported' USING ERRCODE = '23514';
  END IF;
  IF OLD.epoch = 9223372036854775807 THEN
    IF NEW.epoch <> OLD.epoch OR NOT NEW.epoch_exhausted THEN
      RAISE EXCEPTION 'epoch exhaustion must remain quarantined' USING ERRCODE = '23514';
    END IF;
  ELSIF NEW.epoch <> OLD.epoch + 1 OR NEW.epoch_exhausted THEN
    RAISE EXCEPTION 'quarantine must increment epoch exactly once' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER protect_slot_quarantine BEFORE UPDATE ON worker_slot
  FOR EACH ROW EXECUTE FUNCTION protect_slot_quarantine();

REVOKE ALL ON authority_lock, principal_registration, worker_slot,
  idempotency_record, slot_transition FROM PUBLIC;
GRANT SELECT, UPDATE(id) ON authority_lock TO openshell_state_writer;
GRANT SELECT ON principal_registration TO openshell_state_writer;
GRANT SELECT, UPDATE(epoch,state,epoch_exhausted,quarantined_at)
  ON worker_slot TO openshell_state_writer;
GRANT SELECT, INSERT ON idempotency_record, slot_transition TO openshell_state_writer;

COMMIT;
