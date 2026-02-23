package gui

import (
	"encoding/csv"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/uni-999/gleap/sniffer/snifferFunction"
)

func checkTcpFlags(tcpFlags *layers.TCP) string {
	if tcpFlags == nil {
		return ""
	}
	flags := []string{}
	if tcpFlags.FIN {
		flags = append(flags, "FIN")
	}
	if tcpFlags.SYN {
		flags = append(flags, "SYN")
	}
	if tcpFlags.RST {
		flags = append(flags, "RST")
	}
	if tcpFlags.PSH {
		flags = append(flags, "PSH")
	}
	if tcpFlags.ACK {
		flags = append(flags, "ACK")
	}
	if tcpFlags.URG {
		flags = append(flags, "URG")
	}
	if tcpFlags.ECE {
		flags = append(flags, "ECE")
	}
	if tcpFlags.CWR {
		flags = append(flags, "CWR")
	}
	if tcpFlags.NS {
		flags = append(flags, "NS")
	}
	return strings.Join(flags, ", ")
}
func newPopupMenuButton(window fyne.Window, title string, actions map[string]func()) *widget.Button {
	btn := widget.NewButton(title, func() {})

	btn.OnTapped = func() {
		menuItems := make([]*fyne.MenuItem, 0)
		for itemName, handler := range actions {
			handlerCopy := handler
			menuItems = append(menuItems, fyne.NewMenuItem(itemName, handlerCopy))
		}

		menu := fyne.NewMenu("", menuItems...)
		pop := widget.NewPopUpMenu(menu, window.Canvas())
		pos := fyne.NewPos(btn.Position().X, btn.Position().Y+btn.Size().Height)
		pop.ShowAtPosition(pos)
	}

	return btn
}
func saveFileDialog(window fyne.Window) {
	dialog.ShowFileSave(func(writer fyne.URIWriteCloser, err error) {
		if err != nil || writer == nil {
			return
		}
		defer writer.Close()

		var snapshot [][]string
		dataMu.RLock()
		snapshot = make([][]string, len(DATA))
		for i := range DATA {
			snapshot[i] = make([]string, len(DATA[i]))
			copy(snapshot[i], DATA[i])
		}
		dataMu.RUnlock()

		file, err := os.Create(writer.URI().Path())
		if err != nil {
			dialog.ShowError(err, window)
			return
		}
		defer file.Close()

		w := csv.NewWriter(file)
		if err := w.WriteAll(snapshot); err != nil {
			dialog.ShowError(err, window)
			return
		}
		w.Flush()
		dialog.ShowInformation("Сохранено", "Файл успешно сохранён.", window)
	}, window)
}
func openFileDialog(window fyne.Window, table *widget.Table) {
	dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil || reader == nil {
			return
		}
		defer reader.Close()

		file, err := os.Open(reader.URI().Path())
		if err != nil {
			dialog.ShowError(err, window)
			return
		}
		defer file.Close()

		r := csv.NewReader(file)
		data, err := r.ReadAll()
		if err != nil {
			dialog.ShowError(err, window)
			return
		}

		if len(data) > 0 {
			DATA = data
			table.Refresh()
			dialog.ShowInformation("Загружено", "Данные успешно загружены.", window)
		}
	}, window)
}

func sniffingProcess(stopSniffing *int32, table *widget.Table) {
	snifferFunction.InitWhitelist()

	if networkShell == "" {
		fyne.CurrentApp().SendNotification(&fyne.Notification{
			Title:   "Ошибка",
			Content: "Выберите сетевой интерфейс перед запуском.",
		})
		return
	}
	atomic.StoreInt32(stopSniffing, 0)

	go func() {
		handle := snifferFunction.GetWebInterface(networkShell)
		if handle == nil {
			fmt.Println("ERROR: Не удалось открыть интерфейс", networkShell)
			return
		}
		defer handle.Close()

		if err := handle.SetBPFFilter("ip or arp"); err != nil {
			fmt.Println("WARN: Не удалось установить BPF фильтр:", err)
		}

		packetSource := snifferFunction.CreateNewPackets(handle)
		const MAX_ROWS = 1000

		for packet := range packetSource.Packets() {
			if atomic.LoadInt32(stopSniffing) == 1 {
				break
			}

			if packet.Layer(layers.LayerTypeARP) != nil {
				arpThreat := snifferFunction.DetectARPSpoof(packet)
				if arpThreat.Level != snifferFunction.ThreatNone {
					addARPRowToTable(packet, arpThreat, table, MAX_ROWS)
				}
				continue
			}

			// Обработка IPv4/TCP
			ipLayer := packet.Layer(layers.LayerTypeIPv4)
			tcpLayer := packet.Layer(layers.LayerTypeTCP)

			if ipLayer == nil || tcpLayer == nil {
				continue
			}

			ip := ipLayer.(*layers.IPv4)
			tcp := tcpLayer.(*layers.TCP)

			threat := snifferFunction.AnalyzePacket(
				ip.SrcIP.String(),
				ip.DstIP.String(),
				tcp.SrcPort.String()+" → "+tcp.DstPort.String(),
				checkTcpFlags(tcp),
				packet.Metadata().Timestamp,
			)

			threatLabel := getThreatLabel(threat)
			newRow := []string{
				packet.Metadata().Timestamp.Format("15:04:05"),
				ip.SrcIP.String(),
				ip.DstIP.String(),
				tcp.SrcPort.String() + " → " + tcp.DstPort.String(),
				checkTcpFlags(tcp),
				threatLabel,
			}

			dataMu.Lock()
			DATA = append(DATA, newRow)
			if len(DATA) > MAX_ROWS {
				DATA = append([][]string{DATA[0]}, DATA[len(DATA)-MAX_ROWS+1:]...)
			}
			dataMu.Unlock()
			table.Refresh()
		}
	}()
}

func clearTable(table *widget.Table) {
	var rowCount int
	dataMu.RLock()
	rowCount = len(DATA) - 1
	dataMu.RUnlock()
	dataMu.Lock()
	DATA = [][]string{
		{"Время захвата", "Source IP", "Destination IP", "Порты", "Флаги TCP", "Угроза"},
	}
	dataMu.Unlock()
	table.Refresh()
	dialog.ShowInformation(
		"Таблица очищена",
		fmt.Sprintf("Удалено %d записей", rowCount),
		fyne.CurrentApp().Driver().AllWindows()[0],
	)
}

func addRowToTable(packets interface{}, threat snifferFunction.ThreatAnalysis, table *widget.Table, maxRows int) {
	timestamp := time.Now().Format("15:04:05")
	srcIP := ""
	dstIP := ""
	ports := ""
	flags := ""

	newRow := []string{
		timestamp,
		srcIP,
		dstIP,
		ports,
		flags,
		getThreatLabel(threat),
	}

	dataMu.Lock()
	DATA = append(DATA, newRow)
	if len(DATA) > maxRows {
		DATA = append([][]string{DATA[0]}, DATA[len(DATA)-maxRows+1:]...)
	}
	dataMu.Unlock()
	table.Refresh()
}

func addARPRowToTable(packet gopacket.Packet, threat snifferFunction.ThreatAnalysis, table *widget.Table, maxRows int) {
	arpLayer := packet.Layer(layers.LayerTypeARP)
	if arpLayer == nil {
		return
	}
	arp := arpLayer.(*layers.ARP)

	timestamp := packet.Metadata().Timestamp.Format("15:04:05")
	srcIP := net.IP(arp.SourceProtAddress).String()
	dstIP := net.IP(arp.DstProtAddress).String()
	srcMAC := net.HardwareAddr(arp.SourceHwAddress).String()

	newRow := []string{
		timestamp,
		srcIP + " (" + srcMAC + ")",
		dstIP,
		"ARP",
		fmt.Sprintf("Op:%d", arp.Operation),
		getThreatLabel(threat),
	}

	dataMu.Lock()
	DATA = append(DATA, newRow)
	if len(DATA) > maxRows {
		DATA = append([][]string{DATA[0]}, DATA[len(DATA)-maxRows+1:]...)
	}
	dataMu.Unlock()
	table.Refresh()
}

func getThreatLabel(threat snifferFunction.ThreatAnalysis) string {
	threatLabel := ""
	switch threat.Level {
	case snifferFunction.ThreatLow:
		threatLabel = "⚠️ Низкий"
	case snifferFunction.ThreatMedium:
		threatLabel = "🚨 Средний"
	case snifferFunction.ThreatHigh:
		threatLabel = "🔥 ВЫСОКИЙ"
	}
	return threatLabel + " " + threat.Reason
}
