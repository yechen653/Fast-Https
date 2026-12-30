package cache

import (
	"testing"
	"time"
)

func TestHashKeyUsesSHA256(t *testing.T) {
	k := HashKey("edge|example.com/a/b")
	if len(k) != 64 {
		t.Fatalf("SHA-256 hex key length = %d, want 64", len(k))
	}
	if k == HashKey("edge|example.com/a/c") {
		t.Fatal("distinct inputs produced identical hash")
	}
}

func TestVersionedRollbackDoesNotClobberNewerWrite(t *testing.T) {
	cc := NewCacheContainer()
	key := HashKey("same-key-concurrent")

	ok1, ver1, prev1, hadPrev1, _ := cc.admitWithPrevZone(key, "z1", 100, 1000)
	if !ok1 || ver1 != 1 {
		t.Fatalf("first admit failed: ok=%v ver=%d", ok1, ver1)
	}
	ok2, ver2, _, _, _ := cc.admitWithPrevZone(key, "z1", 250, 1000)
	if !ok2 || ver2 != 2 {
		t.Fatalf("second admit failed: ok=%v ver=%d", ok2, ver2)
	}

	// 旧写入 ver1 队列满触发回滚时，不得破坏新写入 ver2 的 250 字节记账。
	cc.rollbackAdmit(key, ver1, prev1, hadPrev1)
	snap := cc.Snapshot()
	if snap.TotalBytes != 250 || snap.ZoneBytes["z1"] != 250 {
		t.Fatalf("stale rollback clobbered newer accounting: %+v", snap)
	}

	// 旧写入 ver1 落盘失败触发 releaseVersion 时，也不得释放新写入 ver2 的记账。
	cc.releaseVersion(key, ver1)
	snap = cc.Snapshot()
	if snap.TotalBytes != 250 || snap.ZoneBytes["z1"] != 250 {
		t.Fatalf("stale releaseVersion clobbered newer accounting: %+v", snap)
	}
}

func TestIndexStaleWindowsAndHardExpire(t *testing.T) {
	idx := NewCacheIndex()
	now := int(time.Now().Unix())

	idx.Set(&CacheNode{
		Md5:                  "swr-key",
		Expire:               now - 10,
		StaleWhileRevalidate: now + 30,
		StaleIfError:         now + 60,
	})
	idx.Set(&CacheNode{
		Md5:                  "sie-key",
		Expire:               now - 40,
		StaleWhileRevalidate: now - 10,
		StaleIfError:         now + 60,
	})
	idx.Set(&CacheNode{
		Md5:                  "dead-key",
		Expire:               now - 100,
		StaleWhileRevalidate: now - 50,
		StaleIfError:         now - 10,
	})

	if _, status := idx.GetWithStale("swr-key"); status != CacheStaleRevalidate {
		t.Fatalf("swr-key status = %v, want CacheStaleRevalidate", status)
	}
	if _, status := idx.GetWithStale("sie-key"); status != CacheStaleError {
		t.Fatalf("sie-key status = %v, want CacheStaleError", status)
	}
	if _, status := idx.GetWithStale("dead-key"); status != CacheMiss {
		t.Fatalf("dead-key status = %v, want CacheMiss", status)
	}

	// TakeExpired 只应摘除已超过硬过期窗口的 dead-key，保留仍在 stale 窗口内的 swr-key/sie-key。
	expired := idx.TakeExpired(now)
	if len(expired) != 1 || expired[0].Md5 != "dead-key" {
		t.Fatalf("TakeExpired = %v, want only dead-key", expired)
	}
	if idx.Len() != 2 {
		t.Fatalf("idx.Len() = %d, want 2", idx.Len())
	}
}
