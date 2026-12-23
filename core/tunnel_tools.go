//go:build android || radon_route_test

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

func (r *routeDevice) serveTools(warp warpDialer) {
	var cancelLAN context.CancelFunc
	var lanID string
	defer func() {
		if cancelLAN != nil {
			cancelLAN()
		}
	}()
	for {
		select {
		case <-r.ctx.Done():
			return
		case command := <-r.control.tools:
			fields := strings.Fields(command)
			if len(fields) < 2 {
				continue
			}
			id := fields[1]
			switch fields[0] {
			case "EXIT":
				go r.reportExits(id, warp)
			case "LAN_START":
				if len(fields) != 5 || cancelLAN != nil {
					_ = r.control.send("LAN " + id + " ERROR")
					continue
				}
				source, err := netip.ParsePrefix(fields[2])
				if err != nil || !source.Addr().Is4() || !source.Addr().IsPrivate() || source.Bits() < 16 || source.Bits() > 30 || !source.Addr().IsGlobalUnicast() ||
					len(fields[3]) < 22 || !strings.HasPrefix(fields[4], "radon-wifi-") {
					_ = r.control.send("LAN " + id + " ERROR")
					continue
				}
				socketControl := protectedProbeSockets(fields[4])
				if socketControl == nil {
					_ = r.control.send("LAN " + id + " ERROR")
					continue
				}
				ctx, cancel := context.WithCancel(r.ctx)
				listener, err := (&net.ListenConfig{Control: socketControl}).Listen(ctx, "tcp4", netip.AddrPortFrom(source.Addr(), 0).String())
				if err != nil {
					cancel()
					_ = r.control.send("LAN " + id + " ERROR")
					continue
				}
				cancelLAN, lanID = cancel, id
				go serveLANProxy(ctx, listener, source.Masked(), fields[3], lanWarpDial(warp))
				_ = r.control.send(fmt.Sprintf("LAN %s READY %d", id, listener.Addr().(*net.TCPAddr).Port))
			case "LAN_STOP":
				if cancelLAN != nil && lanID == id {
					cancelLAN()
					cancelLAN, lanID = nil, ""
				}
				_ = r.control.send("LAN " + id + " STOPPED")
			}
		}
	}
}

func (r *routeDevice) reportExits(id string, warp warpDialer) {
	ctx, cancel := context.WithTimeout(r.ctx, 9*time.Second)
	defer cancel()
	var proxy toolsDial
	if r.proxy != nil {
		proxy = r.proxy.dial
	}
	result, err := json.Marshal(collectExits(ctx, warp, proxy))
	if err == nil && r.ctx.Err() == nil {
		_ = r.control.send("EXIT " + id + " " + string(result))
	}
}
