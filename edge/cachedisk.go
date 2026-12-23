package edge

// cachedisk.go — the edge's disk cache backend: parapet's DiskStorage plus an
// automatic entry (inode) limit and a periodic sweep of expired entries.
//
// WHY THIS EXISTS
//
// parapet's DiskStorage bounds the cache by BODY BYTES only. Each entry also
// costs two files (.body + .meta) whatever its size, and an expired entry is
// removed only when it is looked up again. So a long tail of small or one-off
// URLs (an API called with a random query parameter) can use up the filesystem's
// inodes with the byte cap nowhere near reached. From then on every new entry
// fails to store — silently, as a permanent MISS — and anything else on that
// filesystem fails too.
//
// The limit needs no configuration: it is derived from the filesystem's own inode
// counts (see entryLimit) and re-derived every cacheLimitInterval, so it follows a
// resized volume and inodes used by other things on a shared one.

import (
	"container/list"
	"context"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/moonrhythm/parapet/pkg/cache"
)

const (
	// filesPerCacheEntry is what one stored entry costs in inodes: .body + .meta.
	filesPerCacheEntry = 2

	// cacheLimitInterval is how often the entry limit is re-derived (one statfs).
	cacheLimitInterval = time.Minute

	// cacheSweepInterval is how often expired entries are swept. A sweep reads
	// every entry's metadata, so it is deliberately infrequent.
	cacheSweepInterval = time.Hour
)

// DiskCache is a disk-backed cache.Storage bounded by body bytes AND by entry
// count. It is the only evictor: the wrapped DiskStorage gets no effective byte
// cap of its own, because evictions it made by itself would be invisible here and
// the entry count would drift. Safe for concurrent use.
//
// The index and the files are not updated atomically together. Every path is
// ordered so a race can only leave an index record without files (harmless: it
// ages out of the LRU), never files the index doesn't know about; the periodic
// sweep re-adds any that slip through.
type DiskCache struct {
	disk     *cache.DiskStorage
	inodes   func() (total, free uint64, ok bool)
	maxBytes int64

	mu         sync.Mutex
	ll         *list.List               // front = most recently used; holds diskCacheItem
	items      map[string]*list.Element // key -> element
	bytes      int64
	maxEntries int  // 0 = no limit (not derived yet, or the filesystem reports no inode count)
	seeded     bool // entries that predate this process are all indexed
}

var _ cache.Storage = (*DiskCache)(nil)

type diskCacheItem struct {
	key  string
	size int64
}

// NewDiskCache opens (or creates) the disk cache rooted at dir, bounded to
// maxBytes of bodies. Call Run to index entries left by an earlier process, derive
// the entry limit, and keep sweeping; until its first pass completes both bounds
// cover only entries used or stored since startup.
func NewDiskCache(dir string, maxBytes int64) (*DiskCache, error) {
	disk, err := cache.NewDisk(dir, math.MaxInt64)
	if err != nil {
		return nil, err
	}
	return &DiskCache{
		disk:     disk,
		inodes:   func() (uint64, uint64, bool) { return diskInodes(dir) },
		maxBytes: maxBytes,
		ll:       list.New(),
		items:    map[string]*list.Element{},
	}, nil
}

// Get implements cache.Storage.
func (d *DiskCache) Get(key string) (cache.Meta, []byte, bool) {
	m, body, ok := d.disk.Get(key)
	if !ok {
		return m, body, false
	}
	d.mu.Lock()
	if el := d.items[key]; el != nil {
		d.ll.MoveToFront(el)
	} else if !d.seeded {
		// Not reached by the startup pass yet: index it now, as recently used, so
		// entries in active use outlive cold ones if that pass has to shed.
		d.putLocked(key, m.Size)
	}
	d.mu.Unlock()
	return m, body, true
}

// Writer implements cache.Storage.
func (d *DiskCache) Writer(key string) (cache.EntryWriter, error) {
	w, err := d.disk.Writer(key)
	if err != nil {
		return nil, err
	}
	return &diskCacheWriter{EntryWriter: w, d: d, key: key}, nil
}

// Delete implements cache.Storage. The index goes first: the reverse order could
// drop the record of an entry stored in between, leaving its files untracked.
func (d *DiskCache) Delete(key string) {
	d.mu.Lock()
	d.removeLocked(key)
	d.mu.Unlock()
	d.disk.Delete(key)
}

// Range implements cache.Storage.
func (d *DiskCache) Range(fn func(key string, m cache.Meta) bool) { d.disk.Range(fn) }

// Size returns the body bytes held. O(1).
func (d *DiskCache) Size() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.bytes
}

// MaxSize returns the configured body-byte cap.
func (d *DiskCache) MaxSize() int64 { return d.maxBytes }

// Entries returns the number of entries held. O(1).
func (d *DiskCache) Entries() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ll.Len()
}

// MaxEntries returns the current automatic entry limit; 0 means none.
func (d *DiskCache) MaxEntries() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.maxEntries
}

type diskCacheWriter struct {
	cache.EntryWriter
	d    *DiskCache
	key  string
	done bool
}

// Commit stores the entry, then evicts least-recently-used ones to stay in bounds.
func (w *diskCacheWriter) Commit(m cache.Meta) error {
	if w.done {
		return nil
	}
	w.done = true
	if err := w.EntryWriter.Commit(m); err != nil {
		return err
	}
	if m.Size > w.d.maxBytes {
		w.d.Delete(w.key) // can never fit; don't empty the cache trying
		return nil
	}
	w.d.mu.Lock()
	w.d.putLocked(w.key, m.Size)
	w.d.mu.Unlock()
	w.d.evict()
	return nil
}

func (w *diskCacheWriter) Abort() {
	w.done = true
	w.EntryWriter.Abort()
}

// putLocked records key as most recently used. Caller holds d.mu.
func (d *DiskCache) putLocked(key string, size int64) {
	d.removeLocked(key)
	d.items[key] = d.ll.PushFront(diskCacheItem{key, size})
	d.bytes += size
}

// removeLocked forgets key, if present. Caller holds d.mu.
func (d *DiskCache) removeLocked(key string) {
	el := d.items[key]
	if el == nil {
		return
	}
	d.bytes -= el.Value.(diskCacheItem).size
	d.ll.Remove(el)
	delete(d.items, key)
}

// popLocked forgets the least recently used entry and returns its key. Caller
// holds d.mu and has checked the list is not empty.
func (d *DiskCache) popLocked() string {
	key := d.ll.Back().Value.(diskCacheItem).key
	d.removeLocked(key)
	return key
}

// evict removes least-recently-used entries until both bounds hold. Files are
// deleted one at a time outside the lock, right after their record is dropped, to
// keep the window for racing a re-store of the same key small.
func (d *DiskCache) evict() {
	for {
		d.mu.Lock()
		over := d.bytes > d.maxBytes || (d.maxEntries > 0 && d.ll.Len() > d.maxEntries)
		if !over || d.ll.Len() == 0 {
			d.mu.Unlock()
			return
		}
		key := d.popLocked()
		d.mu.Unlock()
		d.disk.Delete(key)
	}
}

// entryLimit derives how many entries the cache may hold from the filesystem's
// inode counts and the number it holds now. The cache gets at most half of all
// inodes, and at most three quarters of those not used by anything else, so it
// always leaves some free even on a volume that is mostly full of other files.
// Its own entries count as available, which keeps the result stable as it fills.
func entryLimit(total, free uint64, entries int) int {
	// Clamped step by step: a network filesystem may report near-MaxUint64 counts,
	// and an overflow here would read as "almost no inodes" and empty the cache.
	own := min(uint64(entries)*filesPerCacheEntry, total)
	avail := own + min(free, total-own)
	budget := min(total/2, avail/4*3)
	return int(max(budget/filesPerCacheEntry, 1))
}

// adjustLimit re-derives the entry limit and sheds down to it, returning how many
// entries were shed. A lower limit takes effect only once shedding is done, so the
// bulk deletion stays on this (background) goroutine rather than landing on
// whichever request stores next.
func (d *DiskCache) adjustLimit(ctx context.Context) (shed int) {
	total, free, ok := d.inodes()
	if !ok {
		return 0 // no inode count (e.g. btrfs) or statfs failed: keep what we have
	}
	limit := entryLimit(total, free, d.Entries())
	for ctx.Err() == nil {
		d.mu.Lock()
		if d.ll.Len() <= limit {
			d.maxEntries = limit
			d.mu.Unlock()
			return shed
		}
		key := d.popLocked()
		d.mu.Unlock()
		d.disk.Delete(key)
		shed++
	}
	return shed
}

// sweep deletes expired entries and indexes live ones the index is missing — on
// the first pass, everything an earlier process left behind. Recency isn't
// persisted, so those rank behind anything used since startup.
func (d *DiskCache) sweep(ctx context.Context) (expired int) {
	expired = sweepExpired(ctx, d, func(key string, m cache.Meta) {
		d.mu.Lock()
		if d.items[key] == nil {
			d.items[key] = d.ll.PushBack(diskCacheItem{key, m.Size})
			d.bytes += m.Size
		}
		d.mu.Unlock()
		d.evict()
	})
	if ctx.Err() == nil {
		d.mu.Lock()
		d.seeded = true
		d.mu.Unlock()
	}
	return expired
}

// Run maintains the cache until ctx is done: it sweeps at once and then every
// cacheSweepInterval, and re-derives the entry limit every cacheLimitInterval. The
// limit is first derived after the initial sweep: before the existing entries are
// counted, their inodes would look like someone else's and the limit would come
// out far too low.
func (d *DiskCache) Run(ctx context.Context) {
	t := time.NewTicker(cacheLimitInterval)
	defer t.Stop()
	var lastSweep time.Time
	for {
		expired, first := 0, lastSweep.IsZero()
		if first || time.Since(lastSweep) >= cacheSweepInterval {
			expired = d.sweep(ctx)
			lastSweep = time.Now()
		}
		shed := d.adjustLimit(ctx)
		if first || expired > 0 || shed > 0 {
			slog.Info("edge cache: disk maintenance", "expired", expired, "shed", shed,
				"entries", d.Entries(), "max_entries", d.MaxEntries())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunExpirySweep deletes expired entries from s every cacheSweepInterval until ctx
// is done. It is for the memory backend; DiskCache.Run does its own.
func RunExpirySweep(ctx context.Context, s cache.Storage) {
	for sleepCtx(ctx, cacheSweepInterval) {
		if n := sweepExpired(ctx, s, nil); n > 0 {
			slog.Info("edge cache: swept expired entries", "expired", n)
		}
	}
}

// sweepExpired deletes every entry in s that can no longer be served, calling live
// (if non-nil) for each of the others. An entry refreshed while the sweep looks at
// its old metadata may be deleted too, which only costs a re-fetch.
func sweepExpired(ctx context.Context, s cache.Storage, live func(key string, m cache.Meta)) (expired int) {
	s.Range(func(key string, m cache.Meta) bool {
		if ctx.Err() != nil {
			return false
		}
		// An entry stays serveable past FreshUntil for the longer of its RFC 5861
		// stale windows, matching parapet's own rule.
		if time.Now().UnixNano() > m.FreshUntil+max(m.StaleWhileRevalidate, m.StaleIfError) {
			s.Delete(key)
			expired++
		} else if live != nil {
			live(key, m)
		}
		return true
	})
	return expired
}
