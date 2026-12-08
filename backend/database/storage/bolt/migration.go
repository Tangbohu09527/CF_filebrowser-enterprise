package bolt

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	storm "github.com/asdine/storm/v3"
	auditdb "github.com/gtsteffaniak/filebrowser/backend/database/audit"
	bbolt "go.etcd.io/bbolt"
)

var (
	auditSequenceBucket      = []byte("file_changes_v1")
	auditEventsBucket        = []byte("audit_events")
	auditPendingBucket       = []byte("audit_pending")
	auditRequestIDsBucket    = []byte("audit_request_ids")
	auditIndexActorBucket    = []byte("audit_index_actor")
	auditIndexActionBucket   = []byte("audit_index_action")
	auditIndexTokenRefBucket = []byte("audit_index_token_ref")
	auditIndexShareRefBucket = []byte("audit_index_share_ref")
	auditIndexSourceBucket   = []byte("audit_index_source")
	auditIndexResultBucket   = []byte("audit_index_result")
	auditMetadataBucket      = []byte("audit_metadata")
	auditSchemaVersionKey    = []byte("schema_version")

	auditBucketNames = [][]byte{
		auditSequenceBucket,
		auditEventsBucket,
		auditPendingBucket,
		auditRequestIDsBucket,
		auditIndexActorBucket,
		auditIndexActionBucket,
		auditIndexTokenRefBucket,
		auditIndexShareRefBucket,
		auditIndexSourceBucket,
		auditIndexResultBucket,
		auditMetadataBucket,
	}
)

// Audit storage is additive to the existing application database format.
func MigrateDatabase(db *storm.DB) error {
	if db == nil || db.Bolt == nil {
		return errors.New("audit storage requires an open database")
	}
	return db.Bolt.Update(func(tx *bbolt.Tx) error {
		for _, name := range auditBucketNames {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return fmt.Errorf("initialize audit storage: %w", err)
			}
		}
		return initializeAuditSchemaMetadata(tx)
	})
}

func initializeAuditSchemaMetadata(tx *bbolt.Tx) error {
	metadata := tx.Bucket(auditMetadataBucket)
	if metadata == nil {
		return errors.New("required audit metadata bucket is missing")
	}
	if metadata.Get([]byte("changes_epoch")) == nil {
		var epoch [16]byte
		if _, err := rand.Read(epoch[:]); err != nil {
			return err
		}
		if err := metadata.Put([]byte("changes_epoch"), epoch[:]); err != nil {
			return err
		}
	}
	expected := make([]byte, 8)
	binary.BigEndian.PutUint64(expected, uint64(auditdb.CurrentSchemaVersion))
	stored := metadata.Get(auditSchemaVersionKey)
	if stored != nil && !bytes.Equal(stored, expected) {
		return errors.New("incompatible audit schema metadata")
	}
	if stored == nil {
		if err := metadata.Put(auditSchemaVersionKey, expected); err != nil {
			return fmt.Errorf("initialize audit schema metadata: %w", err)
		}
	}
	return nil
}
