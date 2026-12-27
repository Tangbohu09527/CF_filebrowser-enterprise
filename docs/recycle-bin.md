# Durable FileBrowser recycle bin

This change is based on `4750a97cfdf5bd067e04b6b36bf9616f5ada836d`.
It adds an explicit single-file recycle API and makes the ordinary Web delete
confirmation use it. Existing `DELETE /api/resources` and public DELETE contracts
remain available to existing API consumers. Web shares refuse recycling until
the caller opens the file through an authenticated Source. Single-file recycle
still rejects directories. A separate administrator confirmation handles
directories synchronously with the same per-file journal. See [safe file
operations](FILE_SAFETY.md).

## API

All routes use the existing authenticated `withUser` middleware. Source names
are configured display names. Paths are relative to the caller's **current**
SourceScope, with a leading `/`; no filesystem paths or actor identities are
accepted. Operation IDs contain 8–128 ASCII letters, digits, `_`, or `-`.

The optional [restricted file account](FILE_CHANGE_LOG.md) has a narrow exception
to the ordinary Delete gate. Only an explicitly granted full token can submit
one verified file for recycling, then GET its own item by ID within the same
current access rules. Include X-CF-Operation and X-CF-SHA256 on POST. A stale
digest or conflicting ID returns 409. Keep the original ID to check the outcome.
This exception never permits listing, reading restore attempts, restoring,
permanent DELETE, purging or changing retention.

| Request | Body / query | Result |
| --- | --- | --- |
| `POST /api/trash` | JSON `{source,path,operation_id}` | Durable plain item |
| `GET /api/trash/{operation_id}` | `source` | Current item and reconciliation result |
| `GET /api/trash` | `source`, optional `state` (trashed, restored or issues), `query`, `offset`, `limit` (1–200; default 50) | `{items,total}`, newest first, including restored records |
| `GET /api/trash/directories/preview` | `source` and `path` | File and folder counts, bytes and snapshot |
| `POST /api/trash/directories` | JSON `{source,path,operation_id,snapshot}` | Receipt with moved file count, removed directory count and outcome |
| `GET /api/trash/directories/{operation_id}` | `source` | Receipt only, no replay |
| `POST /api/trash/{operation_id}/restore` | JSON `{source,path,restore_operation_id,create_parents?}` | Item plus `restore_attempt` |
| `GET /api/trash/{operation_id}` | `source`, `restore_operation_id` | Item plus the specified historical `restore_attempt` |
| `GET /api/trash/purge/preview` | `source`, optional `offset` and `limit` | Authorized purge candidates, count, bytes and ordered-ID snapshot |
| `POST /api/trash/purge` | JSON `{source,operation_ids}`, up to 50 IDs | Per-item purge result |
| `PUT /api/trash/retention` | JSON `{source,days,enabled}` | Persisted retention policy for the Source |

Items include `operation_id`, `state`, original `source`, scoped `path`, `name`,
`size`, streaming `sha256`, `actor_id`, `actor`, `created_at`, `updated_at`, and
the latest `restore_operation_id`, `restored_path`, restore actor and error code
when applicable. Filesystem Source keys are persisted privately and never sent
to clients. Restore targets are disclosed only within the current scope and ACL.

Item states are `pending_trash`, `trashed`, `pending_restore`, `restored`,
`failed`, or `manual_reconciliation`. A failed **trash** means that no payload
was moved into the bin. A failed **restore** leaves the item `trashed` and records
a separate failed restore attempt. Each restore attempt retains its ID, target,
actor, timestamps, state and error permanently. After a confirmed failed attempt
the client may use a **new** restore ID. Reusing an earlier ID never executes a
new move, even after later attempts, and changing its target returns 409.

An existing destination returns 409 and a durable `failed/target_exists` restore
attempt. The Web UI checks the exact restore attempt, then allows a new ID
and an edited target on this specific conflict. With `create_parents=true`,
missing ordinary parent directories can be created under the caller's existing
scope when each is allowed. Without that flag parents must already exist.
Managed WeChat originals remain locked to their original path and hash. The
batch UI requests one restore at a time, leaving conflicts for individual review.

The directory preview and commit both check effective Admin, Browse and Delete,
source writability, scopes and all member access. No root, nested Source,
protected workspace, recycle storage or symlink is accepted. Files are hashed
and the snapshot must match before commit. On a failure, processing stops and
a partial or unknown receipt is retained. Review remaining entries before a
new explicit preview. Empty directory removal uses rmdir semantics only.
No empty-directory history is created. A folder receipt never starts background
work. Under the Source lock an interrupted receipt is reconciled from matching
child journals and the presence of the directory. This does not replay the
deletion. A partial completion needs a new preview. The preview and confirmation
each read the bytes once. The single-file move reuses the confirmation digest
and checks file identity, length and modification time before and after the move.

A confirmed directory recycle first revokes the folder's links and the links
below it. Unrelated roots and similarly named folders are unaffected. Old links
remain revoked on partial failure or restore. A replay only reads the original
receipt. An ordinary enterprise folder named Originals is not a WeChat source.

The material change feed omits hidden path components and all purges.
An alternate-path restore or restored backup reports only the actual target.
The full audit retains the original path, recycle ID and action. The overwrite
flag on a restore or purge identifies a replacement backup from the journal.

The Web default is the restorable file list. Listing enumerates journal IDs
and checks current access. Reuse of bounded decoded metadata requires the same
physical record, timestamp and size. All mutations read the journal directly.

HTTP 400 indicates unsupported/invalid input, 403 current authorization denial,
404 an absent operation/path, 409 a conflict, and 503 an unknown outcome that
must be queried. Storage failures may return 500; clients must query the original
ID before deciding whether to submit a new operation. A successful historical
request can return the current item together with an older failed
`restore_attempt`; clients should inspect the requested attempt's state.

## Storage, durability, and isolation

Every Source stores bytes **and** journals under its own `.filebrowser-trash/`:

```text
Source/.filebrowser-trash/version
Source/.filebrowser-trash/{trash-operation-id}/record.json
Source/.filebrowser-trash/{trash-operation-id}/content
Source/.filebrowser-trash/{trash-operation-id}/restore-{restore-id}.json
```

No trash bytes or journals use the application database, cache directory, `/tmp`,
or a system-disk staging path. Production configuration must keep the Source on
the `/srv/storage` data filesystem. No deployment, mount, or production account
changes are made by this feature.

Linux uses `renameat2(RENAME_NOREPLACE)`: same-filesystem moves are atomic and
cannot replace a concurrent destination. Cross-device or unsupported operations
fail closed; there is no copying fallback or memory-sized file buffering.
Other platforms use rooted no-overwrite link/unlink; an interrupted two-name
result is retained for manual reconciliation. Payload SHA-256 is streamed, and
Linux data and containing directories are synced before acknowledging completion.
Journals are written to the same directory, synced, atomically renamed and synced
again. One FileBrowser process must be the sole writer for a Source.
After a move, the inode, size and modification time must still match the hashed
snapshot. A concurrent source replacement becomes `manual_reconciliation` with
`source_changed`; the moved bytes remain retained and are not falsely acknowledged.

The durable pending intent precedes any move. Queries reconcile source and
payload/target existence and hashes without replaying a move. Mismatched bytes,
both names, or unexpected missing data become `manual_reconciliation`; neither
copy is removed. If an intent exists but execution never started, a query records
the definite non-move result. Interrupted initialization or damaged metadata is
rejected for operator review; the service does not adopt an unrelated preexisting
directory or automatically clean it.

Delete permission, Source/Scope, ReadOnly and fresh AccessRules are enforced at
the trash boundary. Listing/status additionally require Browse. Restore also
requires Create at the current target and access to the original item. Ordinary
users can act only on their own items; admins still need Source/Scope, operation
permissions and AccessRules. The existing token/user permission intersection and
revocations apply to every request. Roots, directories, symlinks and symlink
parents are rejected by the single-file operation.

The reserved directory, its descendants and resolved aliases are excluded from
ordinary Access checks, indexing, listing, search, download, archive and writes.
Share archives explicitly skip reserved entries. Extraction cannot write a
reserved entry or create an alias to it. Recursive copy/move/delete and WebDAV
mutations refuse a tree containing reserved storage, including nested Sources.
This guard inspects directory entries and link metadata, not file contents.
Creation also checks the nearest existing ancestor before consulting path caches,
so a missing leaf beneath an existing reserved alias cannot be created by PUT,
POST, directory or chunk uploads. Public Source-root archives skip the reserved
subtree while continuing to reject ordinary children denied by AccessRules.
The exact name is reserved case-insensitively on all platforms, including Windows
trailing-dot/space and ADS aliases. This intentionally also excludes user-created
directories with that name. Server-side archive creation rejects an inaccessible member and never removes originals.

## Retention and permanent removal

The recycle-bin page reports the logical byte total of visible recycled files,
the next cleanup time and estimated bytes due, and each file's expiry time.
Administrators can sort by size, select files, or preview and confirm the
eligible files in the current Source. Confirmation shows the Source, file
count, and total bytes. The browser submits only the confirmed operation IDs.
Manual purge requires effective Admin, Browse and Delete permissions and the
current Source scope and AccessRules. A source-wide policy change also requires
root scope and access to the Source root. Read-only Sources reject changes.

The initial retention setting is 30 days. An administrator enables it in each
Source. Files already in the bin get the full retention period from that first
enablement, and new files age from the time they entered the bin. Changing
days, pausing, and resuming preserve the first enablement date. The service
checks for expired items at 03:00 China time and catches up on the last elapsed
cleanup window at startup.

Purge and restore are serialized. A purge intent is recorded before the private
payload is unlinked. After an interruption, the journal reconciles with that
payload. The original path stays outside the purge operation. A successful
purge records the actor, method and time. The journal and prior restore attempts
remain available through the same operation ID.

## Verification and synthetic preview

Local Windows checks use temporary synthetic fixtures. The new store/HTTP tests
cover ordinary users, token intersections/revocations, current target ACLs,
scope/ownership, same-name protection, recursive isolation, 32 MiB streamed data,
EXDEV rejection, move-before-journal failure, uncommitted restore intent and
historical restore IDs. Frontend tests exercise the original delete confirmation,
share refusal, partial failure, retained unknown-operation IDs and reconciliation.

The existing Playwright general file-actions test now exercises the original
menu → recycle bin → same-name 409 → alternate-path restore, and checks the
restored SHA-256 and unchanged occupant. Directory deletion requires preview and separate confirmation. The suite also checks nested restores and absence of permanent DELETE. Existing no-auth and screenshot assertions use the new recycle text.
These are extensions to the existing configuration, not a separate smoke suite.

Commands (Makefile expansions where Make/Git Bash are unavailable on Windows):

```text
cd backend
go test -mod=readonly -timeout=30s ./http ./trash ./common/utils -run 'TestTrash|TestLifecycle|TestMoveThen|TestRejectedCross|TestPendingIntent|TestIntentNot|TestLargeFile|TestRejectsDirectories|TestSymlinkSource|TestListOnly|TestReservedStorage|TestEveryRestore|TestRestoreIntent|TestSourceReplacement'
go tool golangci-lint run --path-prefix=backend
go build -o filebrowser.exe .
cd ../frontend
npm run typecheck
npm run lint
npm test
npm run i18n:check
npm run build:docker
```

For a complete embedded binary, build the frontend, copy its `dist/*` into
`backend/http/embed/`, then build the backend (the normal Makefile build does
this on supported shells). English fallback strings are included for all locales;
Simplified Chinese is translated. No dependencies or lockfiles are changed.

The fixed baseline also fails the existing Windows Unix-path/executable-bit
tests. Repository-pinned backend lint reports 18 existing baseline findings;
those were removed in an independent mechanical prerequisite commit using only
local variable renames and an equivalent `TrimPrefix` simplification. No checks,
permissions, error bindings or assertions were suppressed. The existing CI linter
v2.1.6 with Go 1.25.14 reports zero issues after integration. Linux CI and
production acceptance must be reported independently from local checks.

Create a loopback-only synthetic preview with an explicitly built binary:

```powershell
pwsh -NoProfile -File tools/recycle-preview.ps1 -Binary backend/filebrowser.exe -Port 18089
```

The script uses only ignored `.local/recycle-preview/`, preserves previous
fixture files/journals, strips inherited FileBrowser settings from its child
environment, and prints its helper PID. It never selects a production Source,
opens a browser, or removes files. Stop only that displayed helper PID when done.

Browser access to **http://127.0.0.1:18089** requires the exact origin to be
authorized. On November 10, 2026, auto-review initially rejected it. The human
user then explicitly approved that exact origin in the main chat; normal Chrome
approval subsequently succeeded. No alternate browser, origin, CDP session or
indirect channel was used to bypass the gate.

Chrome acceptance at feature commit `48ff1478` completed through the original
Delete menu: confirmation moved the synthetic PNG out of its ordinary listing,
the recycle table showed it, restoration to the existing `synthetic-notes.txt`
was rejected as `target_exists`, operation query kept the item in the bin, and
restoration to its original free path showed `Restored`. The persisted failed and
successful restore attempts both remain present. The recovered PNG matches the
tracked fixture SHA-256
`722ecd86ab3547c3e8c35b9c579cfdf113913e4977b7a9561791209df6916c03`;
the notes occupant retained its original bytes. No production data or credentials
were involved. The synthetic startup script parsed and ran successfully.

First Linux CI passed all new trash HTTP tests and the complete `trash` package
under the existing `-race` command, and exposed prerequisites that were repaired
in separate commits:

- Docker copies the existing lockfile and uses `npm ci`, without dependency
  upgrades. Go CI uses the module-compatible tested Go 1.25.14; both existing
  golangci versions remain unchanged.
- Generated Swagger includes the new recycle routes plus missing existing API
  fields; generated frontend config includes the existing Browse/Preview defaults.
  Repeating the established generator produced identical files.
- Existing traversal tests assert the exact 400 rejection and absence of file
  content/listing; the screenshot theme fixture is correctly registered as an
  option. No arbitrary 4xx or skipped checks are accepted.
- Share metadata is detached from its stable download runtime state, so old
  in-flight snapshots cannot mutate/revert a moved share path or lose counters.
  Concurrent global/per-user limits and failed-save cache integrity have dedicated
  regression tests. The complete Share and HTTP packages pass locally after
  integration; Linux race checks remain a required PR gate.

The initial general Playwright run completed restore, hash and occupant checks
but failed an incorrect Firefox console-count expectation. The corrected scenario
uses actual Firefox behavior and a unique restore path on retries, and passed in
Linux CI. The current full check verdict is recorded on the independent PR.
