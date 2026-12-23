package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestClampTCPMSS(t *testing.T) {
	for _, test := range []struct {
		name      string
		ipv6      bool
		flags     byte
		fragment  bool
		advertise uint16
		want      uint16
	}{
		{"IPv4 SYN", false, 2, false, 1460, 1240},
		{"IPv6 SYN-ACK with extension header", true, 18, false, 1440, 1220},
		{"already smaller", false, 2, false, 1000, 1000},
		{"data", false, 16, false, 1460, 1460},
		{"fragment", false, 2, true, 1460, 1460},
	} {
		t.Run(test.name, func(t *testing.T) {
			ipSize := 20
			if test.ipv6 {
				ipSize = 48
			}
			packet := make([]byte, ipSize+28)
			if test.ipv6 {
				packet[0], packet[6], packet[40] = 0x60, 60, 6
				binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
			} else {
				packet[0], packet[9] = 0x45, 6
				binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
				if test.fragment {
					packet[6] = 0x20
				}
			}
			tcp := packet[ipSize:]
			tcp[12], tcp[13] = 0x70, test.flags
			copy(tcp[20:], []byte{1, 2, 4, 0, 0, 0}) // NOP makes the MSS value unaligned.
			binary.BigEndian.PutUint16(tcp[23:25], test.advertise)
			// The pseudo-header stays constant, so any nonzero seed suffices.
			binary.BigEndian.PutUint16(tcp[16:18], testTCPChecksum(tcp))
			before := bytes.Clone(packet)
			clampTCPMSS(packet, 1280)
			if got := binary.BigEndian.Uint16(tcp[23:25]); got != test.want {
				t.Fatalf("MSS is %d, want %d", got, test.want)
			}
			if test.advertise == test.want && !bytes.Equal(before, packet) {
				t.Fatal("unexpected packet modification")
			}
			if testTCPChecksum(tcp) != 0 {
				t.Fatal("modified TCP checksum does not validate")
			}
		})
	}
}

func testTCPChecksum(tcp []byte) uint16 {
	sum := uint32(0x257c)
	for i := 0; i < len(tcp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcp[i:]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
