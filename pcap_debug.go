//go:build pcapdebug

package espradio

import (
	"encoding/binary"
	"machine"
	"time"

	"github.com/soypat/lneto/x/xnet"
)

const pcapdebug = true

var pcap xnet.CapturePrinter
var _ = pcap.Configure(machine.Serial, xnet.CapturePrinterConfig{
	NamespaceWidth: 3, // "IN ", "OUT"
	TimePrecision:  3,
	Now:            time.Now,
})

func printPacket(msg string, frame []byte) {
	if dhcpdebug && !isDHCPFrame(frame) {
		return
	}
	pcap.PrintEthernet(msg, frame)
}

// isDHCPFrame reports whether an Ethernet frame carries IPv4 UDP between the
// DHCP client and server ports. It does not allocate or retain packet data.
func isDHCPFrame(frame []byte) bool {
	if len(frame) < 14+20+8 || binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return false
	}
	ip := frame[14:]
	if ip[0]>>4 != 4 || ip[9] != 17 {
		return false
	}
	headerLen := int(ip[0]&0x0f) * 4
	if headerLen < 20 || len(ip) < headerLen+8 {
		return false
	}
	udp := ip[headerLen:]
	source := binary.BigEndian.Uint16(udp[0:2])
	destination := binary.BigEndian.Uint16(udp[2:4])
	return source == 68 && destination == 67 || source == 67 && destination == 68
}
