package rating

import (
	"path/filepath"
	"testing"
	"time"
)

func TestManualBanStrictPerDomain(t *testing.T) {
	now := time.Now()
	r := NewRegistry()
	r.Now = func() time.Time { return now }
	pool := poolWith(t, "one", "two")
	pool.Select = r.Select
	var bans []Ban
	r.OnBan = func(domain, id string, b Ban) { bans = append(bans, b) }
	if err := r.BanProxy("example.com", "one", time.Hour, "maintenance"); err != nil {
		t.Fatal(err)
	}
	if len(bans) != 1 || bans[0].Source != Manual || bans[0].Reason != "maintenance" || !bans[0].Until.Equal(now.Add(time.Hour)) {
		t.Fatal(bans)
	}
	if r.ManuallyBanned("other.com", "one") {
		t.Fatal("cross-domain ban")
	}
	if got := r.Select("example.com", candidates(t, pool)); got == nil || got.ID != "two" {
		t.Fatal(got)
	}
	if err := r.BanProxy("example.com", "two", time.Minute, "inspect"); err != nil {
		t.Fatal(err)
	}
	if lease, err := pool.Acquire("example.com"); err == nil || lease != nil {
		t.Fatal("manual ban used as fallback")
	}
	now = now.Add(time.Minute)
	if got := r.Select("example.com", candidates(t, pool)); got == nil || got.ID != "two" {
		t.Fatal("expired ban still enforced")
	}
	snap := r.Stats("example.com", "two").Snapshot()
	if snap.Strikes != 0 || snap.Bans != 0 || snap.Probation || snap.Requests != 0 || snap.Banned(now) {
		t.Fatal(snap)
	}
	if !r.Unban("example.com", "one") || r.ManuallyBanned("example.com", "one") {
		t.Fatal("unban failed")
	}
}

func TestOverlappingBansSurviveRestart(t *testing.T) {
	now := time.Now()
	r := NewRegistry()
	r.Now = func() time.Time { return now }
	r.BanDuration = func(string) time.Duration { return 20 * time.Minute }
	pool := poolWith(t, "one", "two")
	domain := "example.com"
	for _, id := range []string{"one", "two"} {
		block(r, sample(domain, id, 0, 0, 0, 403, nil))
	}
	for _, reason := range []string{"initial", "replacement"} {
		if err := r.BanProxy(domain, "one", time.Minute, reason); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "ratings.json")
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	dst := NewRegistry()
	dst.Now = r.Now
	if err := dst.Load(path); err != nil {
		t.Fatal(err)
	}
	snap := dst.Stats(domain, "one").Snapshot()
	active := snap.ActiveBans(now)
	if len(active) != 2 || active[0].Source != Manual || active[0].Reason != "replacement" || active[1].Source != Automatic || snap.Strikes != 1 || snap.Bans != 1 {
		t.Fatal(snap)
	}
	if got := dst.Select(domain, candidates(t, pool)); got == nil || got.ID != "two" {
		t.Fatal("manual ban takes precedence over automatic fallback")
	}
	if !dst.UnbanSource(domain, "one", Automatic) || !dst.ManuallyBanned(domain, "one") {
		t.Fatal("lifting automatic ban removed manual ban")
	}
	now = now.Add(time.Minute)
	if dst.Stats(domain, "one").Snapshot().Banned(now) {
		t.Fatal("expired manual ban")
	}
	remaining := r.Stats(domain, "one").Snapshot().ActiveBans(now)
	if len(remaining) != 1 || remaining[0].Source != Automatic {
		t.Fatal("manual expiry cleared automatic ban")
	}
}

func TestManualBanPreventsEviction(t *testing.T) {
	now := time.Now()
	r := NewRegistry()
	r.Now = func() time.Time { return now }
	if err := r.BanProxy("example.com", "one", 48*time.Hour, "maintenance"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Hour)
	if r.Evict() != 0 || !r.ManuallyBanned("example.com", "one") {
		t.Fatal("live manual ban evicted")
	}
	now = now.Add(24 * time.Hour)
	if r.Evict() != 1 {
		t.Fatal("expired manual ban prevented eviction")
	}
}
