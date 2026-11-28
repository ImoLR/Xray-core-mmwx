package connection

import (
	"fmt"
	"math"
	"time"
)

// Single-target flood (FLVX landing-scan-guard v2, scan_guard.flood.v1).
// Inside an enabled scan_guard, flood > 0 also counts, per guarded identity,
// the new TCP dials to each destination (host, port) within a sliding
// flood_window_s. The dials counted are the ones the port-scan guard counts
// (admitted by every other limit, TCP only, no Reality guard hop), and only
// those that leave through a freedom (direct) outbound: through a proxy or
// chain outbound every dial targets the same proxy host:port, so busy normal
// use would look like a flood, and WireGuard (WARP) dials UDP. A blackholed
// request makes no dial at all.
//
// flood_action "block" handles a hit like a scan hit: record, sticky block,
// scan_unblock {identity, seq} lifts it. "observe" (the default) records the
// hit with observe=true and nothing else: no block, no refused dial. The same
// (identity, host, port) is recorded at most once per floodObserveQuiet, in a
// ring of its own, so observe hits never push block hits out of the main ring.
// Either way GET /v1/scan reports per identity the highest count seen
// (flood_peak), the baseline for choosing a threshold.
//
// A key keeps floodSlices counters, one per window/floodSlices of time. Its
// count is the sum of the slices fully inside the window plus the current
// one: it never includes a dial older than the window and may miss up to one
// slice of the oldest dials (a slightly lower count, never a false hit). Keys
// live in two generations of maps that rotate once per window. A key
// untouched for a whole generation has no dial left inside the window, so
// dropping the older generation loses nothing. No sweep, no goroutine, no
// log line.

const (
	ScanFloodFeature = "scan_guard.flood.v1"

	scanFloodType = "flood"

	floodMinThreshold   = 20
	floodMaxThreshold   = 100000
	floodMinWindowS     = 5
	floodMaxWindowS     = 600
	floodDefaultWindowS = 10
	floodActionObserve  = "observe"
	floodActionBlock    = "block"

	// directOutbound is the protocol name freedom puts on its outbound
	// session (proxy/freedom); the dial of any other outbound goes to a proxy.
	directOutbound = "freedom"

	floodSlices = 10
	// Tracked (host, port) keys per identity, both generations together. A
	// key lives at most two windows; with a window up to 30 s that is inside
	// the port-scan windows, which keep fewer live pairs than this with the
	// default thresholds ((1000-1) hosts x (30-1) ports) unless they hit
	// first. A full table tracks no new key (fail open).
	floodMaxKeys = 32768
	// Observe hits: one per (identity, host, port) per quiet time, at most
	// floodMaxObserved remembered, the last floodObserveRing kept for reading.
	floodObserveQuiet = int64(10 * time.Minute)
	floodObserveRing  = 64
	floodMaxObserved  = 4096
)

type floodSettings struct {
	threshold int // 0 = off
	windowS   int
	block     bool
}

// resolveFlood validates the flood fields of an enabled guard. flood 0 or
// omitted is off, and then the other flood fields are not looked at.
func resolveFlood(config *ScanGuardConfig) (floodSettings, error) {
	if config.Flood == nil || *config.Flood == 0 {
		return floodSettings{}, nil
	}
	if *config.Flood < floodMinThreshold || *config.Flood > floodMaxThreshold {
		return floodSettings{}, fmt.Errorf("scan_guard flood must be 0 or between %d and %d", floodMinThreshold, floodMaxThreshold)
	}
	settings := floodSettings{threshold: *config.Flood}
	var err error
	if settings.windowS, err = scanIntSetting("flood_window_s", config.FloodWindowS, floodDefaultWindowS, floodMinWindowS, floodMaxWindowS); err != nil {
		return floodSettings{}, err
	}
	if config.FloodAction != nil {
		switch *config.FloodAction {
		case floodActionObserve:
		case floodActionBlock:
			settings.block = true
		default:
			return floodSettings{}, fmt.Errorf("scan_guard flood_action must be %q or %q", floodActionObserve, floodActionBlock)
		}
	}
	return settings, nil
}

// FloodPeak is an identity's highest dial count to one destination within
// one window since the last read that reset the peaks.
type FloodPeak struct {
	Identity string    `json:"identity"`
	Count    int       `json:"count"`
	Host     string    `json:"host"`
	Port     uint16    `json:"port"`
	WindowS  int       `json:"window_s"`
	At       time.Time `json:"at"`
}

type floodPeak struct {
	count int
	pair  scanPair
	at    int64
}

// floodKey counts one destination's dials: buckets[slice % floodSlices] holds
// the dials of that slice, for the slices newest-floodSlices+1 .. newest.
type floodKey struct {
	newest  int64
	sum     uint32
	buckets [floodSlices]uint32
}

func (k *floodKey) add(slice int64) uint32 {
	switch gap := slice - k.newest; {
	case k.sum == 0 || gap >= floodSlices:
		k.buckets = [floodSlices]uint32{}
		k.sum = 0
		k.newest = slice
	case gap > 0:
		for next := k.newest + 1; next <= slice; next++ {
			k.sum -= k.buckets[next%floodSlices]
			k.buckets[next%floodSlices] = 0
		}
		k.newest = slice
	}
	// A slice before newest (never with the monotonic clock) counts as newest.
	k.buckets[k.newest%floodSlices]++
	k.sum++
	return k.sum
}

// floodState is one guarded identity's flood counting. Times are nanoseconds
// since scanGuard.base.
type floodState struct {
	started  int64
	cur, old map[scanPair]*floodKey
	peak     floodPeak
}

func newFloodState(now int64) *floodState {
	return &floodState{started: now, cur: make(map[scanPair]*floodKey)}
}

// restart drops every count (after a block); the peak stays for reading.
func (s *floodState) restart(now int64) {
	s.started = now
	s.cur = make(map[scanPair]*floodKey)
	s.old = nil
}

// add counts one dial to pair at now and returns the pair's dials within the
// window, or 0 when the key table is full and pair is not tracked.
func (s *floodState) add(pair scanPair, now, window int64) int {
	if now < 0 {
		now = 0
	}
	if age := now - s.started; age >= window {
		// Every dial of cur happened before started+window: older than one
		// window once age >= 2 windows, and old's dials before started.
		s.old = nil
		if age < 2*window {
			s.old = s.cur
		}
		s.cur = make(map[scanPair]*floodKey)
		s.started = now
	}
	key := s.cur[pair]
	if key == nil {
		if key = s.old[pair]; key != nil {
			delete(s.old, pair)
		} else if len(s.cur)+len(s.old) >= floodMaxKeys {
			return 0
		} else {
			key = &floodKey{}
		}
		s.cur[pair] = key
	}
	return int(key.add(now / (window / floodSlices)))
}

type floodObserveKey struct {
	identity string
	pair     scanPair
}

// floodDialLocked counts one direct dial of a guarded identity. It returns a
// hit to block in block mode; in observe mode it records the observe hit
// itself and returns false.
func (g *scanGuard) floodDialLocked(tag string, pair scanPair, now int64, wall time.Time) (ScanHit, bool) {
	state, listed := g.floods[tag]
	if !listed {
		return ScanHit{}, false
	}
	if state == nil {
		state = newFloodState(now)
		g.floods[tag] = state
	}
	count := state.add(pair, now, int64(g.flood.windowS)*int64(time.Second))
	if count > state.peak.count {
		state.peak = floodPeak{count: count, pair: pair, at: now}
	}
	if count < g.flood.threshold {
		return ScanHit{}, false
	}
	if g.flood.block {
		return ScanHit{Type: scanFloodType, Count: count, Port: pair.port, Host: pair.host.String(), WindowS: g.flood.windowS}, true
	}
	// Observe: only the dial that crosses the threshold (counts grow by one).
	if count != g.flood.threshold {
		return ScanHit{}, false
	}
	if g.observed.keys == nil {
		g.observed = newScanWindow[floodObserveKey]()
	}
	g.observed.expire(now-floodObserveQuiet, nil)
	if !g.observed.touch(floodObserveKey{identity: tag, pair: pair}, now, math.MaxInt64, floodMaxObserved) {
		return ScanHit{}, false
	}
	g.seq++
	hit := ScanHit{Identity: tag, Type: scanFloodType, Count: count, Port: pair.port, Host: pair.host.String(), WindowS: g.flood.windowS, At: wall.UTC(), Seq: g.seq, Observe: true}
	if len(g.observeHits) < floodObserveRing {
		g.observeHits = append(g.observeHits, hit)
	} else {
		g.observeHits[g.observeNext] = hit
		g.observeNext = (g.observeNext + 1) % floodObserveRing
	}
	return ScanHit{}, false
}
