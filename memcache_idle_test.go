package shuffle

import "testing"

func TestMemcacheClientKeepsIdleConnections(t *testing.T) {
	t.Setenv("SHUFFLE_MEMCACHED_MAX_IDLE_CONNS", "")
	c := newShuffleMemcacheClient("a:11211", "b:11211")
	for _, s := range c.servers {
		if s.client.MaxIdleConns != 64 {
			t.Errorf("%s: MaxIdleConns = %d, want 64", s.address, s.client.MaxIdleConns)
		}
	}
	t.Setenv("SHUFFLE_MEMCACHED_MAX_IDLE_CONNS", "8")
	if got := newShuffleMemcacheClient("a:11211").servers[0].client.MaxIdleConns; got != 8 {
		t.Errorf("MaxIdleConns = %d, want 8", got)
	}
	t.Setenv("SHUFFLE_MEMCACHED_MAX_IDLE_CONNS", "x")
	if got := newShuffleMemcacheClient("a:11211").servers[0].client.MaxIdleConns; got != 64 {
		t.Errorf("invalid value: MaxIdleConns = %d, want 64", got)
	}
}
