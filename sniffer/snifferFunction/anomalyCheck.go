package snifferFunction

import (
	"math/rand"
	"sync"
)

type AnomalyDetector struct {
	sync.RWMutex
	packetCount   int
	synRatio      float64
	portDiversity map[string]int
}

var detector = &AnomalyDetector{
	portDiversity: make(map[string]int),
}

func (d *AnomalyDetector) Update(srcIP string, hasSYN, hasACK bool, dstPort int) float64 {
	d.Lock()
	defer d.Unlock()

	d.packetCount++
	if hasSYN && !hasACK {
		d.synRatio = (d.synRatio*float64(d.packetCount-1) + 1.0) / float64(d.packetCount)
	} else {
		d.synRatio = (d.synRatio*float64(d.packetCount-1) + 0.0) / float64(d.packetCount)
	}
	if d.portDiversity[srcIP] == 0 {
		d.portDiversity[srcIP] = 1
	} else {
		d.portDiversity[srcIP]++
	}
	anomalyScore := 0.0
	if d.synRatio > 0.7 && d.packetCount > 50 {
		anomalyScore += 0.4
	}
	if d.portDiversity[srcIP] > 10 {
		anomalyScore += 0.3
	}
	anomalyScore += rand.Float64() * 0.1

	return anomalyScore
}

func init() {
}
