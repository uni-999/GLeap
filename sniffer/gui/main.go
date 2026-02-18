package gui

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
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
			"Очистить":  func() { clearTable(table) },
			// "Экспорт в CSV": func() {exportTableToCSV(mainWindow)},
			"Выход": func() { GLEAP.Quit() },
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
