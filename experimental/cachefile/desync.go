package cachefile

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sagernet/bbolt"
)

var (
	bucketDesync  = []byte("desync_v1")
	bucketDesync2 = []byte("desync2")
)

// desyncPending coalesces snapshot writes of one desync bucket.
type desyncPending struct {
	sync.Mutex
	bucket  []byte
	pending map[string][]byte
	timer   *time.Timer
	closed  bool
}

func (c *CacheFile) LoadDesync(partition string) ([]byte, error) {
	return c.loadDesync(&c.desync, partition)
}

func (c *CacheFile) LoadDesync2(partition string) ([]byte, error) {
	return c.loadDesync(&c.desync2, partition)
}

func (c *CacheFile) loadDesync(p *desyncPending, partition string) ([]byte, error) {
	p.Lock()
	if data, ok := p.pending[partition]; ok {
		result := append([]byte(nil), data...)
		p.Unlock()
		return result, nil
	}
	p.Unlock()
	var result []byte
	err := c.view(func(tx *bbolt.Tx) error {
		bucket := c.bucket(tx, p.bucket)
		if bucket != nil {
			result = append([]byte(nil), bucket.Get([]byte(partition))...)
		}
		return nil
	})
	return result, err
}

// StoreDesync coalesces snapshots per partition. No network event writes to disk.
func (c *CacheFile) StoreDesync(partition string, data []byte) error {
	return c.storeDesync(&c.desync, partition, data)
}

func (c *CacheFile) StoreDesync2(partition string, data []byte) error {
	return c.storeDesync(&c.desync2, partition, data)
}

func (c *CacheFile) storeDesync(p *desyncPending, partition string, data []byte) error {
	if len(partition) > 256 || len(data) > 16<<20 || !json.Valid(data) {
		return fmt.Errorf("invalid desync snapshot")
	}
	p.Lock()
	defer p.Unlock()
	if p.closed {
		return fmt.Errorf("desync cache closed")
	}
	if p.pending == nil {
		p.pending = map[string][]byte{}
	}
	if _, ok := p.pending[partition]; !ok && len(p.pending) >= 128 {
		return fmt.Errorf("too many pending desync partitions")
	}
	total := len(data)
	for key, value := range p.pending {
		if key != partition {
			total += len(value)
		}
	}
	if total > 32<<20 {
		return fmt.Errorf("pending desync snapshots exceed 32 MiB")
	}
	p.pending[partition] = append([]byte(nil), data...)
	if p.timer == nil {
		p.timer = time.AfterFunc(5*time.Second, func() {
			if err := c.flushDesync(p); err != nil {
				c.logger.Error("flush desync cache: ", err)
			}
		})
	}
	return nil
}
func (c *CacheFile) FlushDesync() error {
	return c.flushDesync(&c.desync)
}

func (c *CacheFile) flushDesync(p *desyncPending) error {
	p.Lock()
	defer p.Unlock()
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	if len(p.pending) == 0 {
		return nil
	}
	err := c.batch(func(tx *bbolt.Tx) error {
		bucket, err := c.createBucket(tx, p.bucket)
		if err != nil {
			return err
		}
		for key, data := range p.pending {
			if err = bucket.Put([]byte(key), data); err != nil {
				return err
			}
		}
		var stale [][]byte
		var count, total int
		now := time.Now()
		if err = bucket.ForEach(func(key, data []byte) error {
			count++
			total += len(data)
			var snap struct {
				Entries map[string]struct {
					Updated time.Time `json:"updated"`
				} `json:"entries"`
			}
			if json.Unmarshal(data, &snap) == nil && len(snap.Entries) > 0 {
				latest := time.Time{}
				for _, entry := range snap.Entries {
					if entry.Updated.After(latest) {
						latest = entry.Updated
					}
				}
				if now.Sub(latest) > 7*24*time.Hour {
					stale = append(stale, append([]byte(nil), key...))
				}
			}
			return nil
		}); err != nil {
			return err
		}
		for _, key := range stale {
			if data := bucket.Get(key); data != nil {
				total -= len(data)
				count--
			}
			if err = bucket.Delete(key); err != nil {
				return err
			}
		}
		cursor := bucket.Cursor()
		for count > 128 || total > 64<<20 {
			key, data := cursor.First()
			if key == nil {
				break
			}
			total -= len(data)
			count--
			if err = cursor.Delete(); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		p.pending = nil
	}
	return err
}
func (c *CacheFile) ClearDesync(partition string) error {
	return c.clearDesync(&c.desync, partition)
}

func (c *CacheFile) ClearDesync2(partition string) error {
	return c.clearDesync(&c.desync2, partition)
}

func (c *CacheFile) clearDesync(p *desyncPending, partition string) error {
	p.Lock()
	defer p.Unlock()
	if partition == "" {
		p.pending = nil
	} else {
		delete(p.pending, partition)
	}
	return c.batch(func(tx *bbolt.Tx) error {
		bucket := c.bucket(tx, p.bucket)
		if bucket == nil {
			return nil
		}
		if partition != "" {
			return bucket.Delete([]byte(partition))
		}
		var keys [][]byte
		if err := bucket.ForEach(func(k, v []byte) error { keys = append(keys, append([]byte(nil), k...)); return nil }); err != nil {
			return err
		}
		for _, key := range keys {
			if err := bucket.Delete(key); err != nil {
				return err
			}
		}
		return nil
	})
}
func (c *CacheFile) closeDesync() error {
	return errors.Join(c.closeDesyncBucket(&c.desync), c.closeDesyncBucket(&c.desync2))
}

func (c *CacheFile) closeDesyncBucket(p *desyncPending) error {
	p.Lock()
	p.closed = true
	p.Unlock()
	return c.flushDesync(p)
}
