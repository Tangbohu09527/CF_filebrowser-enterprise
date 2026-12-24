package trash

import (
	"os"
	"path"
	"sync"
)

type listKey struct{ source, id string }
type listedRecord struct {
	info os.FileInfo
	item Item
}

// Cache decoded metadata only. The on-disk journal (replaced atomically), ACL
// and payload stat remain authoritative. Mutations never use this cache.
var listCache = struct {
	sync.Mutex
	rows map[listKey]listedRecord
}{rows: make(map[listKey]listedRecord)}

// ListEntry is for IDs returned by this open Store's IDs call. Check the
// physical record before reuse and return a detached copy for scope trimming.
func (s *Store) ListEntry(id string) (*Item, error) {
	if !ValidID(id) {
		return nil, ErrInvalid
	}
	key := listKey{s.key, id}
	info, err := s.root.Lstat(path.Join(recordDir(id), "record.json"))
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrInvalid
	}
	listCache.Lock()
	row, ok := listCache.rows[key]
	listCache.Unlock()
	if ok && os.SameFile(info, row.info) && info.Size() == row.info.Size() && info.ModTime().Equal(row.info.ModTime()) {
		return &row.item, nil
	}
	item, err := s.Peek(id)
	if err != nil {
		return nil, err
	}
	listCache.Lock()
	if len(listCache.rows) >= 4096 {
		for victim := range listCache.rows {
			delete(listCache.rows, victim)
			break
		}
	}
	listCache.rows[key] = listedRecord{info, *item}
	listCache.Unlock()
	return item, nil
}
