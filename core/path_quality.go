//go:build android || radon_route_test

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/dns/dnsmessage"
)

// Send a real DNS question with EDNS padding through the registered WARP socket.
// Size includes IPv4 and UDP headers. This measures outbound delivery only.
func pathQuery(size int, id uint16) []byte {
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("one.one.one.one."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, _ := q.Pack()
	if size < len(b)+43 {
		return b
	}
	binary.BigEndian.PutUint16(b[10:], 1)
	pad := size - 28 - len(b) - 15
	b = append(b, 0, 0, 41, 4, 208, 0, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(pad+4))
	b = binary.BigEndian.AppendUint16(b, 12)
	b = binary.BigEndian.AppendUint16(b, uint16(pad))
	return append(b, make([]byte, pad)...)
}

func (r *routeDevice) samplePath(warp warpDialer, web time.Duration) {
	ctx, cancel := context.WithTimeout(r.ctx, 9*time.Second)
	defer cancel()
	conn, err := warp.DialContext(ctx, "udp", M.ParseSocksaddr("1.1.1.1:53"))
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	probe := func(size int) int {
		id := uint16(rand.Uint32())
		start := time.Now()
		conn.SetDeadline(start.Add(650 * time.Millisecond))
		if _, err := conn.Write(pathQuery(size, id)); err != nil {
			return -1
		}
		var buf [1500]byte
		for {
			n, err := conn.Read(buf[:])
			if err != nil {
				return -1
			}
			var reply dnsmessage.Message
			if reply.Unpack(buf[:n]) == nil && reply.ID == id && reply.Response && reply.RCode == dnsmessage.RCodeSuccess && len(reply.Answers) > 0 {
				return int(time.Since(start).Milliseconds())
			}
		}
	}
	total, hits, prev, jitter, pairs := 0, 0, -1, 0, 0
	for range 6 {
		ms := probe(0)
		if ms >= 0 {
			hits++
			total += ms
			if prev >= 0 {
				jitter += max(prev-ms, ms-prev)
				pairs++
			}
		}
		prev = ms
	}
	safe := 0
	if hits >= 5 && r.config.MSSBudget > 1280 {
		limit := r.config.mtu()
		for _, size := range []int{limit, 1400, 1360, 1320, 1280} {
			if size > limit {
				continue
			}
			limit = size - 1
			if probe(size) >= 0 || probe(size) >= 0 {
				safe = size
				break
			}
		}
	}
	if ctx.Err() == nil {
		r.control.send(fmt.Sprintf("SAMPLE %d %d %d %d %d", web.Milliseconds(), total/max(1, hits), (6-hits)*100/6, jitter/max(1, pairs), safe))
	}
}
