package snifferFunction

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type ConnectionState int

const (
	ConnNew ConnectionState = iota
	ConnEstablished
	ConnClosing
)

type ConnectionTrack struct {
	State       ConnectionState
	SYNSent     time.Time
	LastSeen    time.Time
	PacketCount int
}

type WhitelistConfig struct {
	AuthorizedIPs []string `json:"authorized_devices"`
}

type AnomalyDetector struct {
	sync.RWMutex
	timeWindow       time.Duration
	windowStart      time.Time
	packetCount      int
	synCount         int
	synWithoutAck    int
	activeConns      map[string]*ConnectionTrack
	baselineSYNRatio float64
	authorizedIPs    map[string]bool
}

var detector = &AnomalyDetector{
	timeWindow:    60 * time.Second,
	windowStart:   time.Now(),
	activeConns:   make(map[string]*ConnectionTrack),
	authorizedIPs: make(map[string]bool),
}

func InitWhitelist() {
	data, err := os.ReadFile("config/whitelist.json")
	if err == nil {
		var config WhitelistConfig
		if err := json.Unmarshal(data, &config); err == nil {
			detector.Lock()
			for _, ip := range config.AuthorizedIPs {
				detector.authorizedIPs[ip] = true
			}
			detector.Unlock()
			fmt.Println("Whitelist загружен:", len(config.AuthorizedIPs), "устройств")
			return
		}
	}
	detector.Lock()
	detector.authorizedIPs["127.0.0.1"] = true
	detector.authorizedIPs["192.168.1.1"] = true
	detector.Unlock()
	fmt.Println("Whitelist: используем значения по умолчанию")
}

func (d *AnomalyDetector) Update(srcIP, dstIP string, hasSYN, hasACK, hasRST bool, dstPort int) float64 {
	d.Lock()
	defer d.Unlock()

	now := time.Now()
	if now.Sub(d.windowStart) > d.timeWindow {
		d.resetWindow()
	}

	d.packetCount++
	connKey := srcIP + ":" + string(rune(dstPort)) + "->" + dstIP
	if hasSYN && !hasACK {
		d.synCount++
		d.synWithoutAck++

		if conn, exists := d.activeConns[connKey]; exists {
			if conn.State == ConnEstablished {
				d.synWithoutAck++
			}
		} else {
			d.activeConns[connKey] = &ConnectionTrack{
				State:    ConnNew,
				SYNSent:  now,
				LastSeen: now,
			}
		}
	}
	if hasSYN && hasACK {
		reverseKey := dstIP + ":" + string(rune(dstPort)) + "->" + srcIP
		if conn, exists := d.activeConns[reverseKey]; exists {
			conn.State = ConnEstablished
			if d.synWithoutAck > 0 {
				d.synWithoutAck--
			}
		}
	}
	if hasACK && !hasSYN {
		if conn, exists := d.activeConns[connKey]; exists {
			conn.State = ConnEstablished
		}
	}
	if hasRST {
		if conn, exists := d.activeConns[connKey]; exists {
			conn.State = ConnClosing
		}
	}

	d.cleanupOldConnections(now)
	return d.calculateAnomalyScore(srcIP, dstPort)
}

func (d *AnomalyDetector) resetWindow() {
	if d.packetCount > 100 {
		d.baselineSYNRatio = float64(d.synCount) / float64(d.packetCount)
	}
	d.windowStart = time.Now()
	d.packetCount = 0
	d.synCount = 0
	d.synWithoutAck = 0
}

func (d *AnomalyDetector) cleanupOldConnections(now time.Time) {
	for key, conn := range d.activeConns {
		if now.Sub(conn.LastSeen) > 30*time.Second {
			delete(d.activeConns, key)
		}
	}
}

func (d *AnomalyDetector) calculateAnomalyScore(srcIP string, dstPort int) float64 {
	anomalyScore := 0.0

	if d.packetCount < 20 {
		return 0.0
	}

	currentSYNRatio := float64(d.synWithoutAck) / float64(d.packetCount)
	adaptiveThreshold := d.baselineSYNRatio + 0.3

	if currentSYNRatio > adaptiveThreshold && d.synWithoutAck > 10 {
		anomalyScore += 0.4
	}

	portScanCount := 0
	for _, conn := range d.activeConns {
		if conn.State == ConnNew && time.Since(conn.SYNSent) < 10*time.Second {
			portScanCount++
		}
	}
	if portScanCount > 5 {
		anomalyScore += 0.3
	}
	if d.authorizedIPs[srcIP] {
		anomalyScore *= 0.5
	}

	return anomalyScore
}

func (d *AnomalyDetector) IsAuthorized(ip string) bool {
	d.RLock()
	defer d.RUnlock()
	return d.authorizedIPs[ip]
}
