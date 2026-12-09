package cachefile

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/sagernet/bbolt"
)

// desync and desync2 keep separate buckets: the same partition key in one
// never reads, persists or clears the other.
func TestDesync2BucketIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cache := openDesyncTestCacheFile(t, path)
	v1 := []byte(`{"version":1}`)
	v2 := []byte(`{"version":2}`)
	if err := cache.StoreDesync("partition", v1); err != nil {
		t.Fatal(err)
	}
	if err := cache.StoreDesync2("partition", v2); err != nil {
		t.Fatal(err)
	}
	if got, err := cache.LoadDesync2("partition"); err != nil || !bytes.Equal(got, v2) {
		t.Fatalf("pending desync2 load %s %v", got, err)
	}
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}
	cache = openDesyncTestCacheFile(t, path)
	defer cache.Close()
	if err := cache.view(func(tx *bbolt.Tx) error {
		for _, bucket := range []struct {
			name []byte
			want []byte
		}{{bucketDesync, v1}, {bucketDesync2, v2}} {
			b := cache.bucket(tx, bucket.name)
			if b == nil || !bytes.Equal(b.Get([]byte("partition")), bucket.want) {
				t.Fatalf("bucket %s not persisted on shutdown", bucket.name)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := cache.ClearDesync2(""); err != nil {
		t.Fatal(err)
	}
	if got, err := cache.LoadDesync2("partition"); err != nil || len(got) > 0 {
		t.Fatalf("desync2 clear failed %s %v", got, err)
	}
	if got, err := cache.LoadDesync("partition"); err != nil || !bytes.Equal(got, v1) {
		t.Fatalf("desync2 clear touched desync: %s %v", got, err)
	}
}
