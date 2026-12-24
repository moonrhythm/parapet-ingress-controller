package edge

import (
	"context"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/moonrhythm/parapet/pkg/cache"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixedInodes fakes a filesystem whose other files use a constant number of
// inodes, counting the cache's own files for real.
func fixedInodes(t *testing.T, dir string, total, others uint64) func() (uint64, uint64, bool) {
	return func() (uint64, uint64, bool) {
		return total, total - others - uint64(countFiles(t, dir)), true
	}
}

func countFiles(t *testing.T, dir string) (n int) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			n++
		}
		return nil
	}))
	return n
}

func newTestDiskCache(t *testing.T, dir string, maxBytes int64) *DiskCache {
	t.Helper()
	d, err := NewDiskCache(dir, maxBytes)
	require.NoError(t, err)
	d.inodes = func() (uint64, uint64, bool) { return 0, 0, false }
	return d
}

func testKey(i int) string { return fmt.Sprintf("%02x%030x", i%256, i) }

func freshMeta() cache.Meta {
	now := time.Now()
	return cache.Meta{Status: 200, Created: now.UnixNano(), FreshUntil: now.Add(time.Hour).UnixNano()}
}

func has(s cache.Storage, key string) bool {
	_, _, ok := s.Get(key)
	return ok
}

func TestEntryLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		total, free uint64
		entries     int
		want        int
	}{
		{"empty volume: half the inodes, two per entry", 1000, 1000, 0, 250},
		{"unchanged as the cache fills it", 1000, 500, 250, 250},
		{"full, all of it cache (the incident)", 1036320, 0, 518160, 259080},
		{"others use most: three quarters of the rest", 1000, 200, 0, 75},
		{"same, with the cache at its limit", 1000, 50, 75, 75},
		{"full of other files: never zero", 1000, 0, 0, 1},
		{"stale count can't exceed the volume", 1000, 1000, 5000, 250},
		{"unknown counts reported as all ones", math.MaxUint64, math.MaxUint64, 1000, math.MaxUint64 / 4},
	} {
		assert.Equal(t, tc.want, entryLimit(tc.total, tc.free, tc.entries), tc.name)
	}
}

// Zero-byte entries never move the byte cap, so only the entry limit can stop them.
func TestDiskCache_EntryLimitEvictsLRU(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := newTestDiskCache(t, dir, 1<<20)
	d.inodes = fixedInodes(t, dir, 40, 0) // 10 entries
	d.sweep(t.Context())
	d.adjustLimit(t.Context())
	require.Equal(t, 10, d.MaxEntries())

	for i := range 10 {
		putStorageEntry(t, d, testKey(i), freshMeta(), nil)
	}
	require.True(t, has(d, testKey(0))) // now the most recently used
	for i := 10; i < 15; i++ {
		putStorageEntry(t, d, testKey(i), freshMeta(), nil)
	}

	assert.Equal(t, 10, d.Entries())
	assert.Equal(t, 20, countFiles(t, dir), "evicted entries' files are gone")
	assert.True(t, has(d, testKey(0)), "recently used entry survives")
	assert.False(t, has(d, testKey(1)), "least recently used is evicted")
	assert.True(t, has(d, testKey(14)))

	// Overwriting an entry is not a new one.
	putStorageEntry(t, d, testKey(14), freshMeta(), []byte("abc"))
	assert.Equal(t, 10, d.Entries())
	assert.EqualValues(t, 3, d.Size())
}

func TestDiskCache_ByteCap(t *testing.T) {
	t.Parallel()
	d := newTestDiskCache(t, t.TempDir(), 100)
	for i := range 5 {
		putStorageEntry(t, d, testKey(i), freshMeta(), make([]byte, 30))
	}
	assert.Equal(t, 3, d.Entries())
	assert.EqualValues(t, 90, d.Size())
	assert.False(t, has(d, testKey(1)))
	assert.True(t, has(d, testKey(2)))

	// An object that can never fit is refused without emptying the cache.
	putStorageEntry(t, d, testKey(9), freshMeta(), make([]byte, 101))
	assert.False(t, has(d, testKey(9)))
	assert.Equal(t, 3, d.Entries())
	assert.EqualValues(t, 100, d.MaxSize())
}

// The incident: an edge restarts onto a filesystem with no inodes left. The
// existing entries must be counted before a limit is derived, or it would come out
// near zero and wipe the cache.
func TestDiskCache_RestartOnFullVolume(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	old := newTestDiskCache(t, dir, 1<<20)
	for i := range 100 {
		m := freshMeta()
		if i < 20 {
			m.FreshUntil = time.Now().Add(-time.Minute).UnixNano()
		}
		putStorageEntry(t, old, testKey(i), m, []byte("x"))
	}

	d := newTestDiskCache(t, dir, 1<<20)
	d.inodes = fixedInodes(t, dir, 200, 0) // 200 files: 0 free
	require.True(t, has(d, testKey(99)))   // served before the startup pass reaches it
	assert.Zero(t, d.MaxEntries())

	assert.Equal(t, 20, d.sweep(t.Context()))
	assert.Equal(t, 80, d.Entries())
	assert.Equal(t, 30, d.adjustLimit(t.Context()))
	assert.Equal(t, 50, d.MaxEntries())
	assert.Equal(t, 50, d.Entries())
	assert.EqualValues(t, 50, d.Size())
	assert.Equal(t, 100, countFiles(t, dir))
	assert.True(t, has(d, testKey(99)), "entry in use outlives the cold ones")

	// Steady state: nothing more to do.
	assert.Zero(t, d.sweep(t.Context()))
	assert.Zero(t, d.adjustLimit(t.Context()))
}

func TestDiskCache_LimitFollowsFilesystem(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := newTestDiskCache(t, dir, 1<<20)
	d.inodes = fixedInodes(t, dir, 400, 0)
	d.adjustLimit(t.Context())
	require.Equal(t, 100, d.MaxEntries())
	for i := range 100 {
		putStorageEntry(t, d, testKey(i), freshMeta(), nil)
	}

	d.inodes = fixedInodes(t, dir, 400, 200) // something else takes half
	assert.Equal(t, 25, d.adjustLimit(t.Context()))
	assert.Equal(t, 75, d.MaxEntries())

	d.inodes = func() (uint64, uint64, bool) { return 0, 0, false } // statfs fails: keep it
	d.adjustLimit(t.Context())
	assert.Equal(t, 75, d.MaxEntries())

	d.inodes = fixedInodes(t, dir, 800, 0) // volume grown
	d.adjustLimit(t.Context())
	assert.Equal(t, 200, d.MaxEntries())
}

func TestDiskCache_NoInodeCountMeansNoLimit(t *testing.T) {
	t.Parallel()
	d := newTestDiskCache(t, t.TempDir(), 1<<20)
	d.sweep(t.Context())
	d.adjustLimit(t.Context())
	for i := range 50 {
		putStorageEntry(t, d, testKey(i), freshMeta(), nil)
	}
	assert.Equal(t, 50, d.Entries())
	assert.Zero(t, d.MaxEntries())
}

func TestDiskCache_AbortAndFailedCommitAreNotCounted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := newTestDiskCache(t, dir, 1<<20)

	w, err := d.Writer(testKey(1))
	require.NoError(t, err)
	w.Abort()
	require.NoError(t, w.Commit(freshMeta())) // spent writer: a no-op
	assert.Zero(t, d.Entries())

	w, err = d.Writer(testKey(2))
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(filepath.Join(dir, "tmp"))) // makes the commit fail
	assert.Error(t, w.Commit(freshMeta()))
	assert.Zero(t, d.Entries())
	_, err = d.Writer(testKey(3))
	assert.Error(t, err)
}

func TestSweepExpired_KeepsStaleServeable(t *testing.T) {
	t.Parallel()
	past := time.Now().Add(-time.Minute).UnixNano()
	for name, s := range map[string]cache.Storage{
		"memory": cache.NewMemory(1 << 20),
		"disk":   newTestDiskCache(t, t.TempDir(), 1<<20),
	} {
		putStorageEntry(t, s, "aa01", cache.Meta{FreshUntil: past}, []byte("x"))
		putStorageEntry(t, s, "aa02", cache.Meta{FreshUntil: past, StaleWhileRevalidate: int64(time.Hour)}, []byte("x"))
		putStorageEntry(t, s, "aa03", cache.Meta{FreshUntil: past, StaleIfError: int64(time.Hour)}, []byte("x"))
		putStorageEntry(t, s, "aa04", cache.Meta{FreshUntil: past, StaleIfError: int64(time.Second)}, []byte("x"))
		putStorageEntry(t, s, "aa05", freshMeta(), []byte("x"))

		assert.Equal(t, 2, sweepExpired(t.Context(), s, nil), name)
		assert.False(t, has(s, "aa01"), name)
		assert.True(t, has(s, "aa02"), name)
		assert.True(t, has(s, "aa03"), name)
		assert.False(t, has(s, "aa04"), name)
		assert.True(t, has(s, "aa05"), name)
	}
}

func TestSweepExpired_StopsOnCancel(t *testing.T) {
	t.Parallel()
	d := newTestDiskCache(t, t.TempDir(), 1<<20)
	putStorageEntry(t, d, "aa01", cache.Meta{FreshUntil: 1}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assert.Zero(t, d.sweep(ctx))
	assert.False(t, d.seeded, "an interrupted first pass doesn't count as done")
}

// Run sweeps at once, re-derives the limit each minute, and sweeps again hourly.
func TestDiskCache_RunSchedule(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		d := newTestDiskCache(t, dir, 1<<20)
		var total atomic.Uint64
		total.Store(400)
		d.inodes = func() (uint64, uint64, bool) { n := total.Load(); return n, n, true }
		m := cache.Meta{FreshUntil: time.Now().Add(cacheSweepInterval / 2).UnixNano()}
		putStorageEntry(t, d, testKey(1), m, nil)
		ctx, cancel := context.WithCancel(t.Context())
		go d.Run(ctx)

		synctest.Wait()
		assert.Equal(t, 100, d.MaxEntries())

		total.Store(800)
		time.Sleep(cacheLimitInterval + time.Second)
		synctest.Wait()
		assert.Equal(t, 200, d.MaxEntries())
		assert.Equal(t, 1, d.Entries())

		time.Sleep(cacheSweepInterval + cacheLimitInterval)
		synctest.Wait()
		assert.Zero(t, d.Entries(), "expired entry swept without being looked up")

		cancel()
		synctest.Wait()
	})
}

func TestRunExpirySweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := cache.NewMemory(1 << 20)
		putStorageEntry(t, s, "aa01", cache.Meta{FreshUntil: time.Now().Add(time.Minute).UnixNano()}, []byte("x"))
		ctx, cancel := context.WithCancel(t.Context())
		go RunExpirySweep(ctx, s)
		time.Sleep(cacheSweepInterval + time.Second)
		synctest.Wait()
		assert.Zero(t, s.Size())
		cancel()
		synctest.Wait()
	})
}

// Drives the real cache middleware with the reported traffic shape: one site with
// a few stable URLs, one API called with an ever-changing query parameter.
func TestDiskCache_RandomQueryFlood(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := newTestDiskCache(t, dir, 1<<30)
	d.inodes = fixedInodes(t, dir, 60, 0) // 15 entries
	d.sweep(t.Context())
	d.adjustLimit(t.Context())

	h := cache.New(d, cache.Options{}).ServeHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	get := func(url string) string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, url, nil))
		return w.Header().Get("X-Cache")
	}

	get("https://site.example/logo")
	for i := range 60 {
		get(fmt.Sprintf("https://api.example/data?_=%d", i))
		if i%10 == 0 {
			require.Equal(t, "HIT", get("https://site.example/logo"), "after %d one-off URLs", i)
		}
	}
	assert.Equal(t, 15, d.Entries())
	assert.Equal(t, 30, countFiles(t, dir))
	get("https://site.example/new")
	assert.Equal(t, "HIT", get("https://site.example/new"), "new URLs are still stored")
}

func TestDiskCache_Concurrent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := newTestDiskCache(t, dir, 1<<20)
	d.inodes = func() (uint64, uint64, bool) { return 40, 40, true } // 10 entries

	// parapet serializes writes per key, so each writer owns its keys; reads,
	// deletes, sweeps and limit changes hit all of them.
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 24 {
				putStorageEntry(t, d, testKey(g*100+i%12), freshMeta(), []byte("x"))
				d.Get(testKey(((g+1)%4)*100 + i%12))
				if i%5 == 0 {
					d.Delete(testKey(((g+2)%4)*100 + i%12))
				}
			}
		})
	}
	wg.Go(func() {
		for range 20 {
			d.sweep(t.Context())
			d.adjustLimit(t.Context())
		}
	})
	wg.Wait()

	d.sweep(t.Context())
	d.adjustLimit(t.Context())
	assert.LessOrEqual(t, d.Entries(), 10)
	assert.Equal(t, d.ll.Len(), len(d.items))
	// Files never outnumber what the index accounts for.
	n := 0
	d.Range(func(key string, _ cache.Meta) bool {
		n++
		assert.Contains(t, d.items, key)
		return true
	})
	assert.LessOrEqual(t, n, d.Entries())
}

func TestCacheStorageCollectorDiskCache(t *testing.T) {
	dir := t.TempDir()
	d := newTestDiskCache(t, dir, 1<<20)
	putStorageEntry(t, d, testKey(1), freshMeta(), []byte("xyz"))
	c := &cacheStorageCollector{storage: d, maxSize: d.MaxSize(), dir: dir}

	// bytes, max bytes, disk pair, inode pair, entries — and no limit series yet.
	assert.Equal(t, 7, testutil.CollectAndCount(c))
	d.inodes = func() (uint64, uint64, bool) { return 400, 400, true }
	d.adjustLimit(t.Context())
	assert.Equal(t, 1, testutil.CollectAndCount(c, "parapet_cache_storage_entries"))
	assert.Equal(t, 1, testutil.CollectAndCount(c, "parapet_cache_storage_max_entries"))
	assert.Equal(t, 1, testutil.CollectAndCount(c, "parapet_cache_disk_inodes"))
	assert.Equal(t, 1, testutil.CollectAndCount(c, "parapet_cache_disk_available_inodes"))
}

func TestDiskInodes(t *testing.T) {
	_, _, ok := diskInodes(filepath.Join(t.TempDir(), "missing"))
	assert.False(t, ok)
}
