package gui

import (
	"encoding/csv"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/uni-999/gleap/sniffer/sniffers_utilits"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

var (
	networkShell string
	dataMu       sync.RWMutex
	DATA         = [][]string{
		{"Время захвата", "Source IP", "Destination IP", "Порты", "Флаги TCP", "Угроза"},
	}
)

func BaseInterface() {
	GLEAP := app.New()
	mainWindow := GLEAP.NewWindow("GLEAP")

	interfaces, err := pcap.FindAllDevs()
	if err != nil {
		dialog.ShowError(fmt.Errorf("Ошибка получения списка интерфейсов: %w", err), mainWindow)
		interfaces = []pcap.Interface{}
	}

	var interfaceNames []string
	for _, iface := range interfaces {
		label := iface.Name
		if iface.Description != "" {
			label = fmt.Sprintf("%s (%s)", iface.Name, iface.Description)
		}
		interfaceNames = append(interfaceNames, label)
	}

	selectEthernetShell := widget.NewSelect(interfaceNames, func(selected string) {
		var ifaceName string
		if idx := strings.Index(selected, " ("); idx != -1 {
			ifaceName = selected[:idx]
		} else {
			ifaceName = selected
		}
		networkShell = ifaceName
	})

	if len(interfaceNames) > 0 {
		selectEthernetShell.SetSelected(interfaceNames[0])
		if idx := strings.Index(interfaceNames[0], " ("); idx != -1 {
			networkShell = interfaceNames[0][:idx]
		} else {
			networkShell = interfaceNames[0]
		}
	} else {
		selectEthernetShell.PlaceHolder = "Интерфейсы не найдены"
	}

	table := widget.NewTable(
		func() (int, int) {
			return len(DATA), len(DATA[0])
		},
		func() fyne.CanvasObject {
			lbl := widget.NewLabel("")
			lbl.Wrapping = fyne.TextWrapWord
			lbl.Alignment = fyne.TextAlignCenter
			return container.NewPadded(lbl)
		},
		func(id widget.TableCellID, obj fyne.CanvasObject) {
			label := obj.(*fyne.Container).Objects[0].(*widget.Label)

			dataMu.RLock()
			if id.Row < len(DATA) && id.Col < len(DATA[id.Row]) {
				label.SetText(DATA[id.Row][id.Col])
			} else {
				label.SetText("")
			}
			dataMu.RUnlock()
		},
	)

	table.SetColumnWidth(0, 130)
	table.SetColumnWidth(1, 130)
	table.SetColumnWidth(2, 130)
	table.SetColumnWidth(3, 120)
	table.SetColumnWidth(4, 150)
	table.SetColumnWidth(5, 130)

	var stopSniffing int32
	menuBar := container.NewHBox(
		newPopupMenuButton(mainWindow, "Файл", map[string]func(){
			"Открыть":   func() { openFileDialog(mainWindow, table) },
			"Сохранить": func() { saveFileDialog(mainWindow) },
			"Выход":     func() { GLEAP.Quit() },
		}),
		newPopupMenuButton(mainWindow, "Сниффер", map[string]func(){
			"Запустить": func() {
				sniffingProcess(&stopSniffing, table)
			},
			"Остановить": func() {
				atomic.StoreInt32(&stopSniffing, 1)
			},
		}),
		newPopupMenuButton(mainWindow, "Справка", map[string]func(){
			"О программе": func() {},
		}),
	)

	mainWindow.SetContent(
		container.NewBorder(
			container.NewVBox(
				menuBar,
				selectEthernetShell,
			),
			nil, nil, nil,
			table,
		),
	)

	mainWindow.Resize(fyne.NewSize(700, 500))
	mainWindow.ShowAndRun()
}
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
	if networkShell == "" {
		fyne.CurrentApp().SendNotification(&fyne.Notification{
			Title:   "Ошибка",
			Content: "Выберите сетевой интерфейс перед запуском.",
		})
		return
	}

	atomic.StoreInt32(stopSniffing, 0)
	go func() {
		handle := sniffers_utilits.GetWebInterface(networkShell)
		defer handle.Close()
		packetSource := sniffers_utilits.CreateNewPackets(handle)

		for packets := range packetSource.Packets() {
			if atomic.LoadInt32(stopSniffing) == 1 {
				break
			}

			ipLayer := packets.Layer(layers.LayerTypeIPv4)
			tcpLayer := packets.Layer(layers.LayerTypeTCP)

			if ipLayer == nil || tcpLayer == nil {
				continue
			}

			ip := ipLayer.(*layers.IPv4)
			tcp := tcpLayer.(*layers.TCP)

			threat := sniffers_utilits.AnalyzePacket(
				ip.SrcIP.String(),
				ip.DstIP.String(),
				tcp.SrcPort.String()+" → "+tcp.DstPort.String(),
				checkTcpFlags(tcp),
				packets.Metadata().Timestamp,
			)

			threatLabel := ""
			switch threat.Level {
			case sniffers_utilits.ThreatLow:
				threatLabel = "⚠️ Низкий"
			case sniffers_utilits.ThreatMedium:
				threatLabel = "🚨 Средний"
			case sniffers_utilits.ThreatHigh:
				threatLabel = "🔥 ВЫСОКИЙ"
			}

			newRow := []string{
				packets.Metadata().Timestamp.Format("15:04:05"),
				ip.SrcIP.String(),
				ip.DstIP.String(),
				tcp.SrcPort.String() + " → " + tcp.DstPort.String(),
				checkTcpFlags(tcp),
				threatLabel + " " + threat.Reason,
			}

			dataMu.Lock()
			DATA = append(DATA, newRow)
			dataMu.Unlock()
			table.Refresh()
		}
	}()
}
