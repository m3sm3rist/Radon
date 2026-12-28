//go:build android || radon_route_test

package main

import (
	"context"
	"net/netip"
	"time"
)

func (r *routeDevice) monitorHealth() {
	ip, _ := netip.ParseAddr(r.config.WarpIP)
	warp := warpDialer{ip: ip, register: r.registerSocket}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	var lastSample time.Time
	misses := 0
	warpState, proxyState := "", ""
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-r.control.check:
		case <-timer.C:
		}

		next := 25 * time.Second
		started := time.Now()
		if checkWarp(r.ctx, warp) {
			if time.Since(lastSample) >= 2*time.Minute {
				lastSample = time.Now()
				go r.samplePath(warp, time.Since(started))
			}
			misses = 0
			if warpState != "WARP_UP" {
				if r.control.send("HEALTH WARP_UP") != nil {
					return
				}
				warpState = "WARP_UP"
			}
			if r.proxy != nil {
				ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
				err := r.proxy.verify(ctx)
				cancel()
				result := "PROXY_UP"
				if err != nil {
					result = proxyFailureStage(err)
					next = 12 * time.Second
				}
				if result != proxyState {
					if r.control.send("HEALTH "+result) != nil {
						return
					}
					proxyState = result
				}
			}
		} else {
			misses++
			next = 5 * time.Second
			if misses >= 2 && warpState != "WARP_DOWN" {
				if r.control.send("HEALTH WARP_DOWN") != nil {
					return
				}
				warpState = "WARP_DOWN"
			}
		}
		timer.Reset(next)
	}
}
