package snifferFunction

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

var alertCooldown = make(map[string]time.Time)
var cooldownDuration = 5 * time.Second

func AnalyzePacket(srcIP, dstIP, ports, tcpFlags string, timestamp time.Time) ThreatAnalysis {
	key := srcIP + "-" + dstIP

	if lastAlert, exists := alertCooldown[key]; exists {
		if time.Since(lastAlert) < cooldownDuration {
			detector.Update(srcIP, dstIP,
				strings.Contains(tcpFlags, "SYN"),
				strings.Contains(tcpFlags, "ACK"),
				strings.Contains(tcpFlags, "RST"), 0)
			return ThreatAnalysis{Level: ThreatNone}
		}
	}

	if strings.Contains(tcpFlags, "SYN") && !strings.Contains(tcpFlags, "ACK") {
		anomalyScore := detector.Update(srcIP, dstIP, true, false, false, 0)
		if anomalyScore > 0.5 {
			alertCooldown[key] = time.Now()
			return ThreatAnalysis{
				Level:      ThreatMedium,
				Reason:     "Множественные SYN без ACK (возможно сканирование)",
				ThreatType: "syn_flood",
			}
		}
	}

	portsArr := strings.Split(ports, " → ")
	if len(portsArr) == 2 {
		dstPort := portsArr[1]
		adminPorts := []string{"22", "3389", "445", "23", "5900"}

		for _, adminPort := range adminPorts {
			if dstPort == adminPort {
				if !detector.IsAuthorized(srcIP) {
					alertCooldown[key] = time.Now()
					return ThreatAnalysis{
						Level:      ThreatLow,
						Reason:     "Доступ к административному порту " + dstPort + " с неизвестного устройства",
						ThreatType: "admin_port_access",
					}
				}
			}
		}
	}

	if strings.Contains(tcpFlags, "RST") && strings.Contains(tcpFlags, "ACK") {
		anomalyScore := detector.Update(srcIP, dstIP, false, false, true, 0)
		if anomalyScore > 0.6 {
			alertCooldown[key] = time.Now()
			return ThreatAnalysis{
				Level:      ThreatMedium,
				Reason:     "Множественные TCP Reset",
				ThreatType: "tcp_reset_attack",
			}
		}
	}

	if strings.Contains(tcpFlags, "FIN") &&
		strings.Contains(tcpFlags, "URG") &&
		strings.Contains(tcpFlags, "PSH") {
		alertCooldown[key] = time.Now()
		return ThreatAnalysis{
			Level:      ThreatHigh,
			Reason:     "XMAS scan detected",
			ThreatType: "xmas_scan",
		}
	}

	return ThreatAnalysis{Level: ThreatNone}
}
