package store

import (
	"context"
	"reflect"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
)

// A version 13 database keeps its print jobs through the separator metadata
// migration; their content-derived titles are cleared and they have no
// metadata.
func TestPrintJobSeparatorMetadataMigration(t *testing.T) {
	ctx := context.Background()
	driver, dsn := testdb.Target(t)
	db := oldSchemaStore(t, driver, dsn, 13)
	var err error
	owner := RandomUUID()
	if _, err = db.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',1)", owner, "owner@example.test", "hash"); err != nil {
		t.Fatal(err)
	}
	old := RandomUUID()
	if _, err = db.Exec(ctx, "INSERT INTO print_jobs(id,owner_id,source_router_id,source_netid,source_cp,source_lu,device_name,title,byte_count,page_count,created_at,viewed_at) VALUES(?,?,'r','NET','CP','LU','DEV','Library List',10,1,100,5)", old, owner); err != nil {
		t.Fatal(err)
	}
	db.DB.Close()

	s := reopenTestStore(t, driver, dsn)
	var version int
	if err = s.Row(ctx, "SELECT version FROM schema_migrations WHERE version=14").Scan(&version); err != nil {
		t.Fatalf("migration version 14: %v", err)
	}
	job, err := s.PrintJobByID(ctx, owner, old)
	if err != nil || job.Title != "" || job.Spool != nil || job.ViewedAt != 5 || job.ByteCount != 10 || job.DisplayTitle() != "Untitled print" {
		t.Fatalf("migrated job: %+v %v", job, err)
	}

	spool := &PrintSpoolInfo{Source: PrintSpoolSeparator, JobName: "DSP04", JobUser: "QSECOFR", JobNumber: "003207", FileName: "QPRTLIBL", FileNumber: 6,
		JobSystemName: "PRTGUEST", Created: "11/30/26 14:53:23", Fields: []PrintSpoolField{{Label: "Job name", Value: "DSP04"}, {Label: "Copy number", Value: "001"}}}
	fresh := PrintJob{ID: RandomUUID(), OwnerID: owner, SourceRouterID: "r", SourceNetID: "NET", SourceCP: "CP", SourceLU: "LU", DeviceName: "DEV",
		Title: "QPRTLIBL (job 003207/QSECOFR/DSP04, file 6)", ByteCount: 20, PageCount: 1, CreatedAt: 200, Spool: spool}
	if err = s.InsertPrintJob(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	got, err := s.PrintJobByID(ctx, owner, fresh.ID)
	if err != nil || !reflect.DeepEqual(got, fresh) || got.Spool.QualifiedJob() != "003207/QSECOFR/DSP04" {
		t.Fatalf("round trip:\n got %+v %+v %v\nwant %+v %+v", got, got.Spool, err, fresh, spool)
	}
	// Columns the separator did not print stay NULL.
	partial := fresh
	partial.ID, partial.Spool = RandomUUID(), &PrintSpoolInfo{Source: PrintSpoolSeparator, FileName: "QSYSPRT"}
	if err = s.InsertPrintJob(ctx, partial); err != nil {
		t.Fatal(err)
	}
	var nulls int
	if err = s.Row(ctx, "SELECT COUNT(*) FROM print_jobs WHERE id=? AND job_name IS NULL AND spool_file_number IS NULL AND spool_created IS NULL AND metadata_source='separator'", partial.ID).Scan(&nulls); err != nil || nulls != 1 {
		t.Fatalf("partial metadata columns: %d %v", nulls, err)
	}
	if got, err = s.PrintJobByID(ctx, owner, partial.ID); err != nil || got.Spool == nil || got.Spool.FileName != "QSYSPRT" || got.Spool.Fields != nil {
		t.Fatalf("partial metadata: %+v %v", got.Spool, err)
	}
}
