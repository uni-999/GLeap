package snifferFunction

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type ARPTracker struct {
	ipToMAC map[string]string
}

var arpTracker = &ARPTracker{
	ipToMAC: make(map[string]string),
}

func DetectARPSpoof(packet gopacket.Packet) ThreatAnalysis {
	arpLayer := packet.Layer(layers.LayerTypeARP)
	if arpLayer == nil {
		return ThreatAnalysis{Level: ThreatNone}
	}

	arp := arpLayer.(*layers.ARP)

	if arp.Operation != 2 {
		return ThreatAnalysis{Level: ThreatNone}
	}

	ipKey := string(arp.SourceProtAddress)
	macValue := string(arp.SourceHwAddress)

	if existingMAC, exists := arpTracker.ipToMAC[ipKey]; exists {
		if existingMAC != macValue {
			return ThreatAnalysis{
				Level:      ThreatHigh,
				Reason:     "ARP Spoofing detected - MAC адрес изменился для IP",
				ThreatType: "arp_spoof",
			}
		}
	} else {
		arpTracker.ipToMAC[ipKey] = macValue
	}

	return ThreatAnalysis{Level: ThreatNone}
}
