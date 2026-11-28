package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

func strp(value string) *string { return &value }

// outboundContext is a dial of node tag (user = tag, like an FLVX node)
// through an outbound of the given protocol name ("freedom" = direct).
func outboundContext(tag, outbound string) context.Context {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Tag:     tag,
		Name:    "shadowsocks",
		Gateway: xnet.TCPDestination(xnet.AnyIP, 12968),
		User:    &protocol.MemoryUser{Email: tag},
	})
	return session.ContextWithOutbounds(ctx, []*session.Outbound{{Tag: "direct", Name: outbound}})
}

// floodDial runs one dial through acquire and reports whether it was
// admitted; a refused dial must be the scan block.
func floodDial(t *testing.T, manager *Manager, ctx context.Context, address xnet.Address, port int) bool {
	t.Helper()
	lease, err := manager.acquire(ctx, xnet.TCPDestination(address, xnet.Port(port)))
	if err != nil {
		var limitErr *LimitError
		if !errors.As(err, &limitErr) || limitErr.Reason != BlockedIdentity {
			t.Fatalf("unexpected dial error: %v", err)
		}
		return false
	}
	lease.failed()
	return true
}

func floodGuard(action string, identities ...string) *ScanGuardConfig {
	guard := guardFor(identities...)
	guard.Flood = intp(200)
	if action != "" {
		guard.FloodAction = strp(action)
	}
	return guard
}

var floodTarget = xnet.ParseAddress("203.0.113.80")

func TestScanFloodValidation(t *testing.T) {
	bad := map[string]*ScanGuardConfig{
		"flood 19":        {Enabled: true, Flood: intp(19)},
		"flood 1":         {Enabled: true, Flood: intp(1)},
		"flood negative":  {Enabled: true, Flood: intp(-1)},
		"flood big":       {Enabled: true, Flood: intp(100001)},
		"window short":    {Enabled: true, Flood: intp(200), FloodWindowS: intp(4)},
		"window long":     {Enabled: true, Flood: intp(200), FloodWindowS: intp(601)},
		"action empty":    {Enabled: true, Flood: intp(200), FloodAction: strp("")},
		"action unknown":  {Enabled: true, Flood: intp(200), FloodAction: strp("drop")},
		"action casing":   {Enabled: true, Flood: intp(200), FloodAction: strp("Block")},
		"bad v1 + flood":  {Enabled: true, Flood: intp(200), Vertical: intp(0)},
		"bad flood alone": {Enabled: true, Identities: []string{"in-a"}, Flood: intp(10)},
	}
	for name, guard := range bad {
		t.Run(name, func(t *testing.T) {
			manager, _ := newScanManager(t, floodGuard("", "in-a"))
			before, beforeFlood := manager.scan.settings, manager.scan.flood
			if err := manager.ReplaceConfig(Config{ScanGuard: guard}); err == nil || !strings.Contains(err.Error(), "scan_guard") {
				t.Fatalf("bad flood config accepted or unclear error: %v", err)
			}
			if manager.scan.settings != before || manager.scan.flood != beforeFlood || !manager.scan.enabled || len(manager.scan.floods) != 1 {
				t.Fatal("rejected config changed the guard")
			}
		})
	}
	manager, _ := newScanManager(t, nil)
	// flood 0 / omitted is off and its other fields are not looked at, like
	// a disabled guard.
	for _, guard := range []*ScanGuardConfig{
		{Enabled: true, Flood: intp(0), FloodWindowS: intp(1), FloodAction: strp("x")},
		{Enabled: true, FloodWindowS: intp(1), FloodAction: strp("")},
	} {
		if err := manager.ReplaceConfig(Config{ScanGuard: guard}); err != nil {
			t.Fatalf("flood off rejected: %v", err)
		}
		if manager.scan.flood != (floodSettings{}) || manager.scan.floods != nil {
			t.Fatalf("flood off = %#v", manager.scan.flood)
		}
	}
	for guard, want := range map[*ScanGuardConfig]floodSettings{
		{Enabled: true, Flood: intp(200)}: {threshold: 200, windowS: 10},
		{Enabled: true, Flood: intp(20), FloodWindowS: intp(5), FloodAction: strp("observe")}:     {threshold: 20, windowS: 5},
		{Enabled: true, Flood: intp(100000), FloodWindowS: intp(600), FloodAction: strp("block")}: {threshold: 100000, windowS: 600, block: true},
	} {
		if err := manager.ReplaceConfig(Config{ScanGuard: guard}); err != nil {
			t.Fatalf("edge flood values rejected: %v", err)
		}
		if manager.scan.flood != want {
			t.Fatalf("flood = %#v, want %#v", manager.scan.flood, want)
		}
	}
}

func TestScanFloodObserveRecordsWithoutBlocking(t *testing.T) {
	manager, clock := newScanManager(t, floodGuard("", "flvxl-1", "flvxl-2"))
	ctx := outboundContext("flvxl-1", directOutbound)
	start := clock.now
	// 300 dials to one host:port in 10 s: every one is admitted.
	for i := 0; i < 300; i++ {
		if !floodDial(t, manager, ctx, floodTarget, 443) {
			t.Fatalf("observe refused dial %d", i)
		}
		if i == 199 {
			start = clock.now
		}
		clock.advance(33 * time.Millisecond)
	}
	report := manager.ScanReport(0)
	if len(report.Hits) != 1 || len(report.Blocked) != 0 || len(manager.scan.hits) != 0 {
		t.Fatalf("report = %#v", report)
	}
	hit := report.Hits[0]
	if hit.Identity != "flvxl-1" || hit.Type != "flood" || hit.Count != 200 || hit.Host != "203.0.113.80" || hit.Port != 443 || hit.WindowS != 10 || !hit.Observe || !hit.At.Equal(start) {
		t.Fatalf("observe hit = %#v", hit)
	}
	if got := findSnapshot(t, manager, Identity{InboundTag: "flvxl-1", User: "flvxl-1"}); got.Blocked || got.RejectedBlocked != 0 {
		t.Fatalf("observe blocked the node: %#v", got)
	}
	if len(report.FloodPeak) != 1 || report.FloodPeak[0].Identity != "flvxl-1" || report.FloodPeak[0].Count < 270 || report.FloodPeak[0].Host != "203.0.113.80" || report.FloodPeak[0].Port != 443 || report.FloodPeak[0].WindowS != 10 {
		t.Fatalf("peak = %#v", report.FloodPeak)
	}

	// The flood goes on and pauses for 10 minutes: no second record of the
	// same target inside the quiet time; another target or node records.
	for second := 0; second < 300; second++ {
		for i := 0; i < 30; i++ {
			floodDial(t, manager, ctx, floodTarget, 443)
		}
		clock.advance(time.Second)
		if second == 100 {
			clock.advance(30 * time.Second) // below the threshold again, then over
		}
	}
	for i := 0; i < 200; i++ {
		floodDial(t, manager, ctx, floodTarget, 8443)
		floodDial(t, manager, outboundContext("flvxl-2", directOutbound), floodTarget, 443)
	}
	hits := manager.ScanReport(hit.Seq).Hits
	if len(hits) != 2 || hits[0].Port != 8443 || hits[1].Identity != "flvxl-2" || !hits[0].Observe || !hits[1].Observe {
		t.Fatalf("hits inside the quiet time = %#v", hits)
	}
	clock.advance(10*time.Minute - 330*time.Second + time.Second)
	for i := 0; i < 200; i++ {
		floodDial(t, manager, ctx, floodTarget, 443)
	}
	if hits := manager.ScanReport(hits[1].Seq).Hits; len(hits) != 1 || hits[0].Port != 443 || hits[0].Identity != "flvxl-1" {
		t.Fatalf("hit after the quiet time = %#v", hits)
	}
	if len(manager.ScanReport(0).Blocked) != 0 || len(manager.scan.hits) != 0 {
		t.Fatal("observe hits reached the block ring")
	}
}

func TestScanFloodBlockBlocksOnlyThatIdentity(t *testing.T) {
	manager, clock := newScanManager(t, floodGuard("block", "flvxl-1", "flvxl-2"))
	previous := Default
	Default = manager
	t.Cleanup(func() { Default = previous })
	owners := []Identity{{InboundTag: "flvxl-1", User: "flvxl-1"}, {InboundTag: "flvxl-2", User: "flvxl-2"}}
	var conns []*closeCountConn
	for index, owner := range owners {
		conn := &closeCountConn{addressedConn: newAddressedConn("127.0.0.1", 30001, "198.51.100.7", 40000+index)}
		if err := BindInbound(userContext(owner.InboundTag, owner.User), TrackInbound(conn)); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	ctx := outboundContext("flvxl-1", directOutbound)
	for i := 0; i < 199; i++ {
		if !floodDial(t, manager, ctx, floodTarget, 443) {
			t.Fatalf("dial %d refused below the threshold", i)
		}
		clock.advance(40 * time.Millisecond)
	}
	if floodDial(t, manager, ctx, floodTarget, 443) {
		t.Fatal("the 200th dial in 10 s was admitted")
	}
	report := manager.ScanReport(0)
	if len(report.Hits) != 1 || len(report.Blocked) != 1 || report.Blocked[0] != report.Hits[0] {
		t.Fatalf("report = %#v", report)
	}
	hit := report.Hits[0]
	if hit.Identity != "flvxl-1" || hit.Type != "flood" || hit.Count != 200 || hit.Host != "203.0.113.80" || hit.Port != 443 || hit.WindowS != 10 || hit.Observe || !hit.At.Equal(clock.now) {
		t.Fatalf("hit = %#v", hit)
	}
	waitClosed(t, conns, []bool{true, false})
	if floodDial(t, manager, ctx, xnet.ParseAddress("198.51.100.1"), 80) || floodDial(t, manager, userContext("flvxl-1", "flvxl-1"), floodTarget, 22) {
		t.Fatal("blocked identity dialled")
	}
	for i := 0; i < 199; i++ {
		if !floodDial(t, manager, outboundContext("flvxl-2", directOutbound), floodTarget, 443) {
			t.Fatal("another identity was blocked")
		}
	}
	// Sticky: re-pushes and flood setting changes keep the block.
	for _, guard := range []*ScanGuardConfig{floodGuard("block", "flvxl-1", "flvxl-2"), floodGuard("observe", "flvxl-1", "flvxl-2"), guardFor("flvxl-1", "flvxl-2")} {
		if err := manager.ReplaceConfig(Config{ScanGuard: guard}); err != nil {
			t.Fatal(err)
		}
		if floodDial(t, manager, ctx, floodTarget, 443) {
			t.Fatal("a config without the matching scan_unblock lifted the flood block")
		}
	}
	if err := manager.ReplaceConfig(Config{ScanGuard: floodGuard("block", "flvxl-1", "flvxl-2"), ScanUnblock: []ScanUnblock{{Identity: "flvxl-1", Seq: hit.Seq}}}); err != nil {
		t.Fatal(err)
	}
	// After the unblock counting starts from empty.
	for i := 0; i < 199; i++ {
		if !floodDial(t, manager, ctx, floodTarget, 443) {
			t.Fatalf("dial %d after the unblock refused", i)
		}
	}
	if floodDial(t, manager, ctx, floodTarget, 443) {
		t.Fatal("second flood not detected")
	}
	if hits := manager.ScanReport(hit.Seq).Hits; len(hits) != 1 || hits[0].Seq != hit.Seq+1 || hits[0].Type != "flood" {
		t.Fatalf("second hit = %#v", hits)
	}
}

func TestScanFloodCountsOnlyDirectDials(t *testing.T) {
	manager, _ := newScanManager(t, floodGuard("block", "flvxl-1"))
	// Through a proxy / chain outbound every dial goes to the proxy, through
	// WireGuard it is UDP; a dial without an outbound name is no freedom one.
	for _, outbound := range []string{"shadowsocks", "vless", "vmess", "trojan", "socks", "http", "wireguard", "loopback", "dns", ""} {
		ctx := outboundContext("flvxl-1", outbound)
		for i := 0; i < 3000; i++ {
			if !floodDial(t, manager, ctx, floodTarget, 8388) {
				t.Fatalf("%q dial %d refused", outbound, i)
			}
		}
	}
	for i := 0; i < 3000; i++ {
		lease, err := manager.acquire(outboundContext("flvxl-1", directOutbound), xnet.UDPDestination(floodTarget, 443))
		if err != nil || lease != nil {
			t.Fatalf("UDP dial = %v %v", lease, err)
		}
	}
	if state := manager.scan.floods["flvxl-1"]; state != nil {
		t.Fatal("a non-direct or UDP dial was counted as flood")
	}
	if report := manager.ScanReport(0); len(report.Hits) != 0 || len(report.FloodPeak) != 0 {
		t.Fatalf("report = %#v", report)
	}
	// The port-scan counting still sees every dial, as before.
	if counter := manager.scan.guarded["flvxl-1"]; counter == nil || len(counter.pairs.keys) != 1 {
		t.Fatal("port-scan counting changed for proxied dials")
	}
}

func TestScanFloodSlidingWindow(t *testing.T) {
	manager, clock := newScanManager(t, floodGuard("block", "flvxl-1"))
	ctx := outboundContext("flvxl-1", directOutbound)
	// 19 dials per second for two minutes: 190 per window, never a hit.
	for second := 0; second < 120; second++ {
		for i := 0; i < 19; i++ {
			if !floodDial(t, manager, ctx, floodTarget, 443) {
				t.Fatalf("19/s refused at %d s", second)
			}
			clock.advance(time.Second / 19)
		}
	}
	if peak := manager.ScanReport(0).FloodPeak; len(peak) != 1 || peak[0].Count > 191 || peak[0].Count < 171 {
		t.Fatalf("peak at 19/s = %#v", peak)
	}
	// Two bursts of 199 just over a window apart never add up.
	clock.advance(11 * time.Second)
	for burst := 0; burst < 3; burst++ {
		for i := 0; i < 199; i++ {
			if !floodDial(t, manager, ctx, floodTarget, 443) {
				t.Fatalf("burst %d dial %d refused", burst, i)
			}
		}
		clock.advance(10*time.Second + time.Millisecond)
	}
	// 200 dials within 9 s always hit, whatever their alignment to slices.
	for offset := 0; offset < 10; offset++ {
		probe, clock := newScanManager(t, floodGuard("block", "flvxl-1"))
		clock.advance(time.Duration(offset) * 100 * time.Millisecond)
		admitted := 0
		for i := 0; i < 200; i++ {
			if floodDial(t, probe, ctx, floodTarget, 443) {
				admitted++
			}
			clock.advance(9 * time.Second / 200)
		}
		if admitted != 199 {
			t.Fatalf("offset %d: %d of 200 dials in 9 s admitted", offset, admitted)
		}
	}
	// Each (host, port) counts on its own.
	spread, _ := newScanManager(t, floodGuard("block", "flvxl-1"))
	for i := 0; i < 199; i++ {
		for _, port := range []int{80, 443} {
			if !floodDial(t, spread, ctx, floodTarget, port) || !floodDial(t, spread, ctx, xnet.ParseAddress("203.0.113.81"), port) {
				t.Fatal("dials to different destinations added up")
			}
		}
	}
}

func TestScanFloodSettingsResetOnlyTheirCounters(t *testing.T) {
	guard := func(flood int, horizontal int) *ScanGuardConfig {
		return &ScanGuardConfig{Enabled: true, Identities: []string{"flvxl-1"}, Flood: intp(flood), FloodAction: strp("block"), Horizontal: intp(horizontal)}
	}
	manager, _ := newScanManager(t, guard(200, 100))
	ctx := outboundContext("flvxl-1", directOutbound)
	fill := func(m *Manager) {
		for i := 0; i < 199; i++ {
			floodDial(t, m, ctx, floodTarget, 443)
		}
		for i := 0; i < 99; i++ {
			floodDial(t, m, ctx, ipv4(i), 22)
		}
	}
	fill(manager)
	// The agent re-sends the same settings: both counters go on.
	for i := 0; i < 3; i++ {
		if err := manager.ReplaceConfig(Config{ScanGuard: &ScanGuardConfig{Enabled: true, Identities: []string{"flvxl-1"}, Flood: intp(200), FloodWindowS: intp(10), FloodAction: strp("block"), Horizontal: intp(100), WebPorts: []int{443, 80}}}); err != nil {
			t.Fatal(err)
		}
	}
	if floodDial(t, manager, ctx, floodTarget, 443) {
		t.Fatal("flood counters were reset by identical settings")
	}

	// A flood change resets the flood counters only.
	changed, _ := newScanManager(t, guard(200, 100))
	fill(changed)
	if err := changed.ReplaceConfig(Config{ScanGuard: guard(201, 100)}); err != nil {
		t.Fatal(err)
	}
	if peak := changed.ScanReport(0).FloodPeak; len(peak) != 0 {
		t.Fatalf("peak kept across a flood change: %#v", peak)
	}
	for i := 0; i < 200; i++ {
		if !floodDial(t, changed, ctx, floodTarget, 443) {
			t.Fatal("old flood counts survived a flood change")
		}
	}
	if floodDial(t, changed, ctx, ipv4(99), 22) {
		t.Fatal("a flood change reset the port-scan counters")
	}

	// A port-scan change resets the port-scan counters only.
	other, _ := newScanManager(t, guard(200, 100))
	fill(other)
	if err := other.ReplaceConfig(Config{ScanGuard: guard(200, 101)}); err != nil {
		t.Fatal(err)
	}
	for i := 99; i < 99+100; i++ {
		if !floodDial(t, other, ctx, ipv4(i), 22) {
			t.Fatal("old port-scan counts survived a threshold change")
		}
	}
	if floodDial(t, other, ctx, floodTarget, 443) {
		t.Fatal("a port-scan change reset the flood counters")
	}

	// A port-scan hit restarts the flood counts too; the peak stays.
	hit, _ := newScanManager(t, guard(200, 100))
	fill(hit)
	if floodDial(t, hit, ctx, ipv4(99), 22) {
		t.Fatal("horizontal scan not detected")
	}
	report := hit.ScanReport(0)
	if peak := report.FloodPeak; len(peak) != 1 || peak[0].Count != 199 {
		t.Fatalf("peak after a scan hit = %#v", peak)
	}
	if err := hit.ReplaceConfig(Config{ScanGuard: guard(200, 100), ScanUnblock: []ScanUnblock{{Identity: "flvxl-1", Seq: report.Hits[0].Seq}}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 199; i++ {
		if !floodDial(t, hit, ctx, floodTarget, 443) {
			t.Fatal("flood counts survived the block")
		}
	}
}

// Flood off (omitted or 0) must behave exactly like scan_guard.v1.
func TestScanFloodOffIsScanGuardV1(t *testing.T) {
	run := func(guard *ScanGuardConfig) (string, string) {
		manager, clock := newScanManager(t, guard)
		ctx := outboundContext("flvxl-1", directOutbound)
		for i := 0; i < 5000; i++ {
			floodDial(t, manager, ctx, floodTarget, 443)
			floodDial(t, manager, outboundContext("flvxl-2", directOutbound), ipv4(i%150), 443)
			clock.advance(time.Millisecond)
		}
		for i := 0; i < 120; i++ {
			floodDial(t, manager, ctx, ipv4(i), 22)
		}
		report, _ := json.Marshal(manager.ScanReport(0))
		snapshots, _ := json.Marshal(manager.Snapshots())
		if manager.scan.floods != nil || manager.scan.observed.keys != nil || manager.scan.observeHits != nil {
			t.Fatal("flood state allocated while flood is off")
		}
		return string(report), string(snapshots)
	}
	wantReport, wantSnapshots := run(guardFor("flvxl-1", "flvxl-2"))
	for _, guard := range []*ScanGuardConfig{
		{Enabled: true, Identities: []string{"flvxl-1", "flvxl-2"}, Flood: intp(0)},
		{Enabled: true, Identities: []string{"flvxl-1", "flvxl-2"}, Flood: intp(0), FloodWindowS: intp(10), FloodAction: strp("block")},
	} {
		report, snapshots := run(guard)
		if report != wantReport || snapshots != wantSnapshots {
			t.Fatalf("flood off differs from v1:\n%s\n%s", report, wantReport)
		}
	}
	if strings.Contains(wantReport, "flood") || strings.Contains(wantReport, "observe") || !strings.Contains(wantReport, `"type":"horizontal"`) {
		t.Fatalf("v1 report = %s", wantReport)
	}
}

func TestScanFloodObserveRingKeepsBlockHits(t *testing.T) {
	guard := &ScanGuardConfig{Enabled: true, Identities: []string{"flvxl-1", "flvxl-2"}, Flood: intp(20), Vertical: intp(100000), Horizontal: intp(100000), HorizontalWeb: intp(100000)}
	manager, clock := newScanManager(t, guard)
	ctx := outboundContext("flvxl-1", directOutbound)
	var blockSeqs []uint64
	for target := 0; target < 3*floodObserveRing; target++ {
		for i := 0; i < 20; i++ {
			floodDial(t, manager, ctx, ipv4(target), 443)
		}
		if target%16 == 0 {
			// flvxl-2 gets blocked (total 1) and unblocked again.
			manager.scan.settings.total = 1
			floodDial(t, manager, outboundContext("flvxl-2", directOutbound), ipv4(target), 22)
			manager.scan.settings.total = 1000
			blocked := manager.ScanReport(0).Blocked
			if len(blocked) != 1 {
				t.Fatalf("blocked = %#v", blocked)
			}
			blockSeqs = append(blockSeqs, blocked[0].Seq)
			if err := manager.ReplaceConfig(Config{ScanGuard: guard, ScanUnblock: []ScanUnblock{{Identity: "flvxl-2", Seq: blocked[0].Seq}}}); err != nil {
				t.Fatal(err)
			}
			manager.scan.guarded["flvxl-2"] = nil
		}
		clock.advance(time.Second)
	}
	hits := manager.ScanReport(0).Hits
	var observed, blocks []ScanHit
	for index, hit := range hits {
		if index > 0 && hit.Seq <= hits[index-1].Seq {
			t.Fatal("hits not in seq order")
		}
		if hit.Observe {
			observed = append(observed, hit)
		} else {
			blocks = append(blocks, hit)
		}
	}
	if len(observed) != floodObserveRing || len(blocks) != len(blockSeqs) || blocks[0].Seq != blockSeqs[0] {
		t.Fatalf("%d observe hits, %d of %d block hits", len(observed), len(blocks), len(blockSeqs))
	}
	if last := observed[len(observed)-1]; last.Host != ipv4(3*floodObserveRing-1).String() {
		t.Fatalf("newest observe hit = %#v", last)
	}
	after := observed[len(observed)-3].Seq
	if got := manager.ScanReport(after).Hits; len(got) != 2 || got[0].Seq != observed[len(observed)-2].Seq {
		t.Fatalf("incremental read = %#v", got)
	}
}

func TestScanFloodPeakAndReset(t *testing.T) {
	manager, clock := newScanManager(t, floodGuard("", "flvxl-1", "flvxl-2", "flvxl-3"))
	for i := 0; i < 150; i++ {
		floodDial(t, manager, outboundContext("flvxl-1", directOutbound), floodTarget, 443)
		if i < 40 {
			floodDial(t, manager, outboundContext("flvxl-2", directOutbound), xnet.DomainAddress("cdn.example"), 80)
		}
		if i == 120 {
			clock.advance(time.Second)
		}
	}
	report := manager.ScanReportPeak(0, true)
	if len(report.FloodPeak) != 2 {
		t.Fatalf("peaks = %#v", report.FloodPeak)
	}
	if got := report.FloodPeak[0]; got.Identity != "flvxl-1" || got.Count != 150 || got.Host != "203.0.113.80" || got.Port != 443 || got.WindowS != 10 || !got.At.Equal(clock.now) {
		t.Fatalf("flvxl-1 peak = %#v", got)
	}
	if got := report.FloodPeak[1]; got.Identity != "flvxl-2" || got.Count != 40 || got.Host != "cdn.example" || got.Port != 80 {
		t.Fatalf("flvxl-2 peak = %#v", got)
	}
	if peak := manager.ScanReport(0).FloodPeak; len(peak) != 0 {
		t.Fatalf("peaks after reset = %#v", peak)
	}
	// After a reset the next dial reports the count still inside the window.
	clock.advance(time.Second)
	floodDial(t, manager, outboundContext("flvxl-1", directOutbound), floodTarget, 443)
	if peak := manager.ScanReport(0).FloodPeak; len(peak) != 1 || peak[0].Count != 151 {
		t.Fatalf("peak after reset = %#v", peak)
	}
	clock.advance(11 * time.Second)
	floodDial(t, manager, outboundContext("flvxl-1", directOutbound), floodTarget, 443)
	if peak := manager.ScanReport(0).FloodPeak; len(peak) != 1 || peak[0].Count != 151 {
		t.Fatalf("peak without reset = %#v", peak)
	}
	// Switching flood off drops the peaks.
	if err := manager.ReplaceConfig(Config{ScanGuard: guardFor("flvxl-1")}); err != nil {
		t.Fatal(err)
	}
	if peak := manager.ScanReport(0).FloodPeak; peak != nil {
		t.Fatalf("peaks with flood off = %#v", peak)
	}
}

func TestScanFloodMemoryStaysBounded(t *testing.T) {
	guard := &ScanGuardConfig{Enabled: true, Identities: []string{"flvxl-1"}, Flood: intp(200), Horizontal: intp(100000), HorizontalWeb: intp(100000), Vertical: intp(100000), Total: intp(100000), WindowS: intp(3600), TotalWindowS: intp(3600)}
	manager, clock := newScanManager(t, guard)
	ctx := outboundContext("flvxl-1", directOutbound)
	for i := 0; i < floodMaxKeys+5000; i++ {
		floodDial(t, manager, ctx, ipv4(i), 1+i%60000)
		clock.advance(100 * time.Microsecond)
	}
	state := manager.scan.floods["flvxl-1"]
	if live := len(state.cur) + len(state.old); live != floodMaxKeys {
		t.Fatalf("flood keys = %d", live)
	}
	// An untracked key never hits (fail open), a tracked one still does.
	for i := 0; i < 300; i++ {
		floodDial(t, manager, ctx, ipv4(floodMaxKeys+4000), 1+(floodMaxKeys+4000)%60000)
	}
	if hits := manager.ScanReport(0).Hits; len(hits) != 0 {
		t.Fatalf("an untracked key was counted: %#v", hits)
	}
	for i := 0; i < 250; i++ {
		floodDial(t, manager, ctx, ipv4(floodMaxKeys-1), 1+(floodMaxKeys-1)%60000)
	}
	if hits := manager.ScanReport(0).Hits; len(hits) != 1 || hits[0].Host != ipv4(floodMaxKeys-1).String() {
		t.Fatalf("hits = %#v", hits)
	}
	// Two idle windows later one dial leaves one key.
	clock.advance(20 * time.Second)
	floodDial(t, manager, ctx, floodTarget, 443)
	if len(state.cur) != 1 || state.old != nil {
		t.Fatalf("expired keys kept: cur=%d old=%d", len(state.cur), len(state.old))
	}
	// Rotating keeps the keys of the last window: 300 targets, 20/s each.
	busy, clock := newScanManager(t, floodGuard("block", "flvxl-1"))
	for step := 0; step < 600; step++ {
		for target := 0; target < 300; target++ {
			if !floodDial(t, busy, ctx, ipv4(target), 443) {
				t.Fatal("a busy node at 19/s per target was refused")
			}
		}
		clock.advance(time.Second / 19)
	}
	state = busy.scan.floods["flvxl-1"]
	if live := len(state.cur) + len(state.old); live != 300 {
		t.Fatalf("busy keys = %d", live)
	}
}

func TestFloodKeySlices(t *testing.T) {
	var key floodKey
	if key.add(5) != 1 || key.add(5) != 2 || key.add(14) != 3 {
		t.Fatal("dials inside ten slices must add up")
	}
	if got := key.add(15); got != 2 {
		t.Fatalf("slice 5 must leave at slice 15, count = %d", got)
	}
	if got := key.add(40); got != 1 {
		t.Fatalf("a long gap must clear every slice, count = %d", got)
	}
	if got := key.add(39); got != 2 || key.newest != 40 {
		t.Fatalf("an older slice counts as the newest, count = %d", got)
	}
}

func TestControlServerScanFlood(t *testing.T) {
	manager := NewManager()
	server := newControlServer(manager)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, httptest.NewRequest(method, path, bytes.NewBufferString(body)))
		return response
	}
	if response := request(http.MethodGet, "/v1/features", ""); !strings.Contains(response.Body.String(), `"scan_guard.v1","scan_guard.flood.v1"`) {
		t.Fatalf("features = %s", response.Body.String())
	}
	config := `{"scan_guard":{"enabled":true,"identities":["flvxl-1"],"horizontal":100,"horizontal_web":500,"web_ports":[80,443],"window_s":60,"vertical":30,"total":1000,"total_window_s":300,"flood":20,"flood_window_s":10,"flood_action":"observe"}}`
	if response := request(http.MethodPut, "/v1/config", config); response.Code != http.StatusOK {
		t.Fatalf("config = %d %s", response.Code, response.Body.String())
	}
	for body, message := range map[string]string{
		`{"scan_guard":{"enabled":true,"flood":5}}`:                        "scan_guard flood must be 0 or between 20 and 100000",
		`{"scan_guard":{"enabled":true,"flood":200,"flood_window_s":700}}`: "scan_guard flood_window_s must be between 5 and 600",
		`{"scan_guard":{"enabled":true,"flood":200,"flood_action":"x"}}`:   `scan_guard flood_action must be \"observe\" or \"block\"`,
		`{"scan_guard":{"enabled":true,"flood_burst":1}}`:                  "unknown field",
	} {
		if response := request(http.MethodPut, "/v1/config", body); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), message) {
			t.Fatalf("%s = %d %s", body, response.Code, response.Body.String())
		}
	}
	for i := 0; i < 25; i++ {
		floodDial(t, manager, outboundContext("flvxl-1", directOutbound), floodTarget, 443)
	}
	response := request(http.MethodGet, "/v1/scan?peak=reset", "")
	var report ScanReport
	if err := json.Unmarshal(response.Body.Bytes(), &report); err != nil || report.Version != 1 || len(report.Hits) != 1 || len(report.Blocked) != 0 || len(report.FloodPeak) != 1 {
		t.Fatalf("scan report = %s", response.Body.String())
	}
	for _, field := range []string{`"type":"flood"`, `"count":20`, `"port":443`, `"host":"203.0.113.80"`, `"window_s":10`, `"observe":true`, `"flood_peak":[{"identity":"flvxl-1","count":25,"host":"203.0.113.80","port":443,"window_s":10,"at":"`} {
		if !strings.Contains(response.Body.String(), field) {
			t.Fatalf("scan report misses %s: %s", field, response.Body.String())
		}
	}
	response = request(http.MethodGet, fmt.Sprintf("/v1/scan?after=%d", report.Hits[0].Seq), "")
	if body := strings.TrimSpace(response.Body.String()); body != `{"version":1,"hits":[],"blocked":[]}` {
		t.Fatalf("after + reset peak = %s", body)
	}
	if response = request(http.MethodGet, "/v1/scan?peak=1", ""); response.Code != http.StatusBadRequest {
		t.Fatalf("bad peak = %d", response.Code)
	}
}
