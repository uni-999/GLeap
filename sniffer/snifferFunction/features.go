package snifferFunction

import (
	"strconv"
	"strings"
	"time"
)

type PacketFeatures struct {
	Timestamp          time.Time
	SrcIP              string
	DstIP              string
	SrcPort            int
	DstPort            int
	PacketSize         int
	Protocol           string
	HasSYN             bool
	HasACK             bool
	HasFIN             bool
	HasRST             bool
	HasPSH             bool
	HasURG             bool
	TTL                int
	InterPacketDelayMs float64
}

func parsePort(portStr string) int {
	portStr = strings.TrimSpace(portStr)
	if strings.Contains(portStr, "http") {
		return 80
	}
	if strings.Contains(portStr, "https") {
		return 443
	}
	if strings.Contains(portStr, "ssh") {
		return 22
	}
	port, _ := strconv.Atoi(portStr)
	return port
}

func ExtractFeatures(srcIP, dstIP, ports, tcpFlags string, timestamp time.Time, packetSize int) *PacketFeatures {
	portsArr := strings.Split(ports, " → ")
	srcPort := 0
	dstPort := 0
	if len(portsArr) > 0 {
		srcPort = parsePort(portsArr[0])
	}
	if len(portsArr) > 1 {
		dstPort = parsePort(portsArr[1])
	}

	return &PacketFeatures{
		Timestamp:  timestamp,
		SrcIP:      srcIP,
		DstIP:      dstIP,
		SrcPort:    srcPort,
		DstPort:    dstPort,
		PacketSize: packetSize,
		Protocol:   "TCP",
		HasSYN:     strings.Contains(tcpFlags, "SYN"),
		HasACK:     strings.Contains(tcpFlags, "ACK"),
		HasFIN:     strings.Contains(tcpFlags, "FIN"),
		HasRST:     strings.Contains(tcpFlags, "RST"),
		HasPSH:     strings.Contains(tcpFlags, "PSH"),
		HasURG:     strings.Contains(tcpFlags, "URG"),
		TTL:        64,
	}
}
