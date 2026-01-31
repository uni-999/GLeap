package sniffers_utilits

import (
	"strings"
	"time"
)

type ThreatLevel int

const (
	ThreatNone ThreatLevel = iota
	ThreatLow
	ThreatMedium
	ThreatHigh
)

type ThreatAnalysis struct {
	Level      ThreatLevel
	Reason     string
	ThreatType string
}

func AnalyzePacket(srcIP, dstIP, ports, tcpFlags string, timestamp time.Time) ThreatAnalysis {
	if strings.Contains(tcpFlags, "SYN") && !strings.Contains(tcpFlags, "ACK") {
		return ThreatAnalysis{
			Level:      ThreatMedium,
			Reason:     "SYN без ACK",
			ThreatType: "port_scan",
		}
	}

	portsArr := strings.Split(ports, " → ")
	if len(portsArr) == 2 {
		dstPort := portsArr[1]
		if dstPort == "22" || dstPort == "3389" || dstPort == "445" {
			return ThreatAnalysis{
				Level:      ThreatLow,
				Reason:     "Доступ к административному порту: " + dstPort,
				ThreatType: "admin_port_access",
			}
		}
	}

	if strings.Contains(tcpFlags, "RST") && strings.Contains(tcpFlags, "ACK") {
		return ThreatAnalysis{
			Level:      ThreatMedium,
			Reason:     "TCP reset",
			ThreatType: "tcp_reset_attack",
		}
	}

	if strings.Contains(tcpFlags, "FIN") && strings.Contains(tcpFlags, "URG") && strings.Contains(tcpFlags, "PSH") {
		return ThreatAnalysis{
			Level:      ThreatHigh,
			Reason:     "XMAS scan",
			ThreatType: "xmas_scan",
		}
	}

	return ThreatAnalysis{Level: ThreatNone}
}
