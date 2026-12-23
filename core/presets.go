package main

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/device"
)

const presetSampleSize = 12
const presetRepeats = 3

var presetIDs = [...]string{"classic", "light", "random"}

type presetResult struct {
	ID       string  `json:"id"`
	Success  int     `json:"success"`
	Attempts int     `json:"attempts"`
	MedianMS float64 `json:"medianMs"`
}

func presetSample(preferred string, candidates []netip.AddrPort, ipv6 bool) []netip.AddrPort {
	sample := make([]netip.AddrPort, 0, presetSampleSize)
	seen := make(map[netip.Addr]bool)
	add := func(endpoint netip.AddrPort) {
		if len(sample) < presetSampleSize && endpoint.IsValid() && endpoint.Port() != 0 &&
			endpoint.Addr().Is6() == ipv6 && !seen[endpoint.Addr()] {
			seen[endpoint.Addr()] = true
			sample = append(sample, endpoint)
		}
	}
	for _, raw := range strings.Split(preferred, ",") {
		if endpoint, err := netip.ParseAddrPort(raw); err == nil {
			add(endpoint)
		}
	}
	for _, endpoint := range candidates {
		add(endpoint)
	}
	return sample
}

func comparePresets(ctx context.Context, sample []netip.AddrPort, private device.NoisePrivateKey, public device.NoisePublicKey, trace scanTrace, sockets probeSocketControl) []presetResult {
	type observation struct {
		id      int
		elapsed time.Duration
		ok      bool
	}
	observations := make(chan observation, len(sample)*len(presetIDs)*presetRepeats)
	var workers sync.WaitGroup
	for _, endpoint := range sample {
		workers.Go(func() {
			engine, err := newHandshakeEngine(private, public)
			if err != nil {
				return
			}
			defer engine.dev.Close()

			// Interleave the profiles on the same endpoint. Allow for the peer's
			// handshake initiation rate limit before the next attempt.
			for attempt := 1; attempt <= presetRepeats; attempt++ {
				for _, index := range rand.Perm(len(presetIDs)) {
					if ctx.Err() != nil {
						return
					}
					p := presetProfile("awg", presetIDs[index])
					start := time.Now()
					_, ok := engine.probe(ctx, endpoint, p, sockets)
					elapsed := time.Since(start)
					observations <- observation{index, elapsed, ok}
					state := "валидного ответа нет"
					if ok {
						state = "хендшейк подтверждён"
					}
					trace.log("%s %s, попытка %d: %s за %d мс", endpoint, presetIDs[index], attempt, state, elapsed.Milliseconds())
					if remaining := 50*time.Millisecond - time.Since(start); remaining > 0 {
						time.Sleep(remaining)
					}
				}
			}
		})
	}
	workers.Wait()
	close(observations)

	results := make([]presetResult, len(presetIDs))
	var times [len(presetIDs)][]time.Duration
	for i, id := range presetIDs {
		results[i].ID = id
	}
	for result := range observations {
		results[result.id].Attempts++
		if result.ok {
			times[result.id] = append(times[result.id], result.elapsed)
		}
	}
	for i, elapsed := range times {
		count := len(elapsed)
		results[i].Success = count
		if count > 0 {
			sort.Slice(elapsed, func(a, b int) bool { return elapsed[a] < elapsed[b] })
			results[i].MedianMS = (float64(elapsed[(count-1)/2]) + float64(elapsed[count/2])) / (2 * float64(time.Millisecond))
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Success != results[j].Success {
			return results[i].Success > results[j].Success
		}
		return results[i].MedianMS < results[j].MedianMS
	})
	return results
}
