package main

import "encoding/binary"

// clampTCPMSS changes existing MSS options in SYN and SYN-ACK packets.
// Fragmented packets and authenticated TCP headers are left alone.
func clampTCPMSS(packet []byte, mtu int) {
	tcp, ipHeader := tcpSegment(packet)
	if len(tcp) < 20 || tcp[13]&0x02 == 0 {
		return
	}
	end := int(tcp[12]>>4) * 4
	if end < 20 || end > len(tcp) {
		return
	}
	maximum := mtu - ipHeader - 20
	if maximum <= 0 || maximum >= 65535 {
		return
	}
	mssOffset := 0
	for i := 20; i < end; {
		kind := tcp[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= end {
			return
		}
		length := int(tcp[i+1])
		if length < 2 || i+length > end {
			return
		}
		switch kind {
		case 2:
			if length != 4 || mssOffset != 0 {
				return
			}
			mssOffset = i + 2
		case 19, 29: // TCP MD5 or TCP-AO
			return
		}
		i += length
	}
	if mssOffset == 0 {
		return
	}
	field := tcp[mssOffset : mssOffset+2]
	old, next := binary.BigEndian.Uint16(field), uint16(maximum)
	if old <= next {
		return
	}
	binary.BigEndian.PutUint16(field, next)
	if mssOffset%2 != 0 {
		old = old<<8 | old>>8
		next = next<<8 | next>>8
	}
	// RFC 1624, updating the two modified octets in the TCP checksum.
	checksum := uint32(^binary.BigEndian.Uint16(tcp[16:18])) + uint32(^old) + uint32(next)
	checksum = (checksum & 0xffff) + (checksum >> 16)
	checksum = (checksum & 0xffff) + (checksum >> 16)
	binary.BigEndian.PutUint16(tcp[16:18], ^uint16(checksum))
}

func tcpSegment(packet []byte) ([]byte, int) {
	if len(packet) == 0 {
		return nil, 0
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 || packet[9] != 6 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return nil, 0
		}
		offset := int(packet[0]&15) * 4
		length := int(binary.BigEndian.Uint16(packet[2:4]))
		if offset >= 20 && length >= offset && length <= len(packet) {
			return packet[offset:length], 20
		}
	case 6:
		if len(packet) < 40 {
			return nil, 0
		}
		end := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if end > len(packet) {
			return nil, 0
		}
		next, offset := packet[6], 40
		for next != 6 {
			// Skip extension headers with an eight-octet length field.
			// Fragment, ESP and AH headers are deliberately unsupported.
			if (next != 0 && next != 43 && next != 60) || offset+2 > end {
				return nil, 0
			}
			next, offset = packet[offset], offset+8*(int(packet[offset+1])+1)
		}
		if offset <= end {
			return packet[offset:end], 40
		}
	}
	return nil, 0
}
