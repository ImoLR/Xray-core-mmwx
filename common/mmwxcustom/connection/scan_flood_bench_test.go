package connection

import (
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

// Like benchmarkScanDial, through a freedom outbound so flood counting sees
// the dials: 2000 new dials per second of one identity.
func benchmarkFloodDial(b *testing.B, guard *ScanGuardConfig, next func(int) xnet.Destination) {
	manager := NewManager()
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { clock = clock.Add(500 * time.Microsecond); return clock }
	if err := manager.ReplaceConfig(Config{ScanGuard: guard}); err != nil {
		b.Fatal(err)
	}
	ctx := outboundContext("flvxl-1", directOutbound)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lease, err := manager.acquire(ctx, next(i))
		if err != nil {
			b.Fatalf("dial %d: %v", i, err)
		}
		lease.failed()
	}
}

func withFlood(guard *ScanGuardConfig, flood int) *ScanGuardConfig {
	with := *guard
	with.Flood = intp(flood)
	return &with
}

func oneTarget(int) xnet.Destination { return xnet.TCPDestination(ipv4(7), 443) }

func BenchmarkScanFloodDialOff(b *testing.B) { benchmarkFloodDial(b, nil, browse) }
func BenchmarkScanFloodDialV1Browse(b *testing.B) {
	benchmarkFloodDial(b, guardFor("flvxl-1"), browse)
}
func BenchmarkScanFloodDialOnBrowse(b *testing.B) {
	benchmarkFloodDial(b, withFlood(guardFor("flvxl-1"), 200), browse)
}

// Raised port-scan thresholds, a new destination every dial: every dial is a
// new flood key (20000 live keys in 10 s), the flood worst case without a hit.
func BenchmarkScanFloodDialOnNewTargets(b *testing.B) {
	benchmarkFloodDial(b, withFlood(raised, 200), scanAll)
}
func BenchmarkScanFloodDialV1NewTargets(b *testing.B) { benchmarkFloodDial(b, raised, scanAll) }

// Observe mode during a flood: 2000 dials per second to one target, far over
// the threshold, never refused.
func BenchmarkScanFloodDialObserveOneTarget(b *testing.B) {
	benchmarkFloodDial(b, withFlood(guardFor("flvxl-1"), 200), oneTarget)
}
