// ime-switcher: 检测到指定程序启动时切换英文键盘，程序关闭后切回原输入法。
// 带 Win32 原生配置面板（可直接在窗口里填目标程序与选项，保存即热重载）。
// 仅使用 Go 标准库 syscall 调用 Win32 API，无第三方依赖。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------------------
// Win32 常量
// ---------------------------------------------------------------------------

const (
	th32csSnapProcess      = 0x00000002
	wmInputLangChangeReq   = 0x0050
	klfActivate            = 0x00000001
	smtoAbortIfHung        = 0x0002
	maxPath                = 260
	inputLangChangeTimeout = 800 // ms

	// GUI 消息
	wmCommand = 0x0111
	wmClose   = 0x0010
	wmDestroy = 0x0002
	wmSetFont = 0x0030

	bmSetCheck = 0x00F1
	bmGetCheck = 0x00F0

	lbAddString     = 0x0180
	lbInsertString  = 0x0181
	lbDeleteString  = 0x0182
	lbResetContent  = 0x0184
	lbGetCurSel     = 0x0188
	lbSetCurSel     = 0x0186
	lbSetTopIndex   = 0x0197
	lbSetItemHeight = 0x01A0
	lbnSelChange    = 1

	lbsNotify = 0x0001 // ListBox 必须加此样式才会发送 LBN_SELCHANGE 通知

	// 窗口样式
	wsOverlappedWindow = 0x00CF0000
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsBorder           = 0x00800000
	wsVScroll          = 0x00200000
	wsTabStop          = 0x00010000
	esAutoHScroll      = 0x00000080
	bsPushButton       = 0x00000000
	bsAutoCheckBox     = 0x00000003
	swShow             = 5
	idcArrow           = 32512
	defaultGuiFont     = 17 // DEFAULT_GUI_FONT
	colorWindow        = 5
	cwUseDefault       = 0x80000000

	// 控件 ID
	idTargetList   = 100
	idProcEdit     = 101
	idAddBtn       = 102
	idDelBtn       = 103
	idStartChk     = 104
	idKeepChk      = 105
	idPollEdit     = 106
	idHklEdit      = 107
	idRestoreEdit  = 108
	idExitChk      = 109
	idSaveBtn      = 110
	idReloadBtn    = 111
	idQuitBtn      = 112
	idDumpBtn      = 113
	idStatusText   = 114
	idNameEdit     = 115
	idRunningCombo = 116
	idRefreshBtn   = 117
	idAddRunBtn    = 118
)

// ---------------------------------------------------------------------------
// Win32 API
// ---------------------------------------------------------------------------

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")

	procLoadKeyboardLayoutW    = user32.NewProc("LoadKeyboardLayoutW")
	procPostMessageW           = user32.NewProc("PostMessageW")
	procSendMessageW           = user32.NewProc("SendMessageW")
	procSendMessageTimeoutW    = user32.NewProc("SendMessageTimeoutW")
	procEnumWindows            = user32.NewProc("EnumWindows")
	procGetWindowThreadProcess = user32.NewProc("GetWindowThreadProcessId")
	procIsWindowVisible        = user32.NewProc("IsWindowVisible")
	procGetForegroundWindow    = user32.NewProc("GetForegroundWindow")
	procAttachThreadInput      = user32.NewProc("AttachThreadInput")
	procActivateKeyboardLayout = user32.NewProc("ActivateKeyboardLayout")
	procGetKeyboardLayout      = user32.NewProc("GetKeyboardLayout")

	// GUI
	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procShowWindow           = user32.NewProc("ShowWindow")
	procUpdateWindow         = user32.NewProc("UpdateWindow")
	procGetWindowTextLengthW = user32.NewProc("GetWindowTextLengthW")
	procGetWindowTextW       = user32.NewProc("GetWindowTextW")
	procSetWindowTextW       = user32.NewProc("SetWindowTextW")
	procLoadCursorW          = user32.NewProc("LoadCursorW")
	procMessageBoxW          = user32.NewProc("MessageBoxW")

	procGetConsoleWindow     = kernel32.NewProc("GetConsoleWindow")
	procGetCurrentThreadId   = kernel32.NewProc("GetCurrentThreadId")
	procCreateToolhelp32Snap = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW      = kernel32.NewProc("Process32FirstW")
	procProcess32NextW       = kernel32.NewProc("Process32NextW")
	procCloseHandle          = kernel32.NewProc("CloseHandle")
	procGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")

	procGetStockObject = gdi32.NewProc("GetStockObject")
)

// ---------------------------------------------------------------------------
// Win32 结构
// ---------------------------------------------------------------------------

type processEntry32W struct {
	size            uint32
	usage           uint32
	processID       uint32
	defaultHeapID   uintptr
	moduleID        uint32
	threads         uint32
	parentProcessID uint32
	priClassBase    int32
	flags           uint32
	exeFile         [maxPath]uint16
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	x int32
	y int32
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

type target struct {
	Name          string `json:"name,omitempty"` // 游戏中文名（可选），列表显示为 名称(进程名)
	Process       string `json:"process"`
	SwitchOnStart bool   `json:"switch_on_start"`
	KeepEnglish   bool   `json:"keep_english"`
}

// 列表显示文本：有中文名则「中文名(进程名)」，否则只显示进程名
func displayLabel(t target) string {
	name := strings.TrimSpace(t.Name)
	proc := strings.TrimSpace(t.Process)
	if name == "" {
		return proc
	}
	return name + "(" + proc + ")"
}

type config struct {
	Targets       []target `json:"targets"`
	PollMS        int      `json:"poll_ms"`
	HKL           string   `json:"hkl"`
	RestoreHKL    string   `json:"restore_hkl"`
	RestoreOnExit bool     `json:"restore_on_exit"`
}

func defaultConfig() config {
	return config{
		Targets:       []target{{Process: "notepad.exe", SwitchOnStart: true, KeepEnglish: false}},
		PollMS:        500,
		HKL:           "00000409",
		RestoreHKL:    "",
		RestoreOnExit: true,
	}
}

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(p)
}

func configPath() string {
	return filepath.Join(exeDir(), "config.json")
}

func loadConfig(path string) config {
	b, err := os.ReadFile(path)
	if err != nil {
		c := defaultConfig()
		if data, e := json.MarshalIndent(c, "", "  "); e == nil {
			_ = os.WriteFile(path, data, 0644)
		}
		return c
	}
	c := defaultConfig() // 用默认值填充，兼容缺少新字段的旧配置
	if err := json.Unmarshal(b, &c); err != nil {
		fmt.Printf("配置文件解析失败(%v)，改用默认配置\n", err)
		return defaultConfig()
	}
	return c
}

func saveConfig(path string, c config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// ---------------------------------------------------------------------------
// 键盘布局工具
// ---------------------------------------------------------------------------

func loadKeyboardLayout(name string) uintptr {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	hkl, _, _ := procLoadKeyboardLayoutW.Call(uintptr(unsafe.Pointer(p)), klfActivate)
	return hkl
}

func currentThreadHKL() uintptr {
	hkl, _, _ := procGetKeyboardLayout.Call(0)
	return hkl
}

func hklOfWindow(hwnd uintptr) uintptr {
	tid, _, _ := procGetWindowThreadProcess.Call(hwnd, 0)
	if tid == 0 {
		return 0
	}
	hkl, _, _ := procGetKeyboardLayout.Call(tid)
	return hkl
}

func hklToString(hkl uintptr) string {
	return fmt.Sprintf("%08X", hkl)
}

func parseHKL(s string) uintptr {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
	if err != nil {
		v2, e2 := strconv.ParseUint(s, 10, 64)
		if e2 != nil {
			return 0
		}
		v = v2
	}
	return uintptr(v)
}

// ---------------------------------------------------------------------------
// 进程/窗口工具
// ---------------------------------------------------------------------------

func listProcesses() map[string][]uint32 {
	result := make(map[string][]uint32)
	snap, _, _ := procCreateToolhelp32Snap.Call(th32csSnapProcess, 0)
	if snap == uintptr(syscall.InvalidHandle) || snap == 0 {
		return result
	}
	defer procCloseHandle.Call(snap)

	var e processEntry32W
	e.size = uint32(unsafe.Sizeof(e))
	ret, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&e)))
	if ret == 0 {
		return result
	}
	for {
		name := strings.ToLower(syscall.UTF16ToString(e.exeFile[:]))
		if name != "" {
			result[name] = append(result[name], e.processID)
		}
		e.size = uint32(unsafe.Sizeof(e))
		ret, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&e)))
		if ret == 0 {
			break
		}
	}
	return result
}

var (
	enumTargetPID uint32
	enumHWNDs     []uintptr
)

var enumWindowsCB = syscall.NewCallback(func(hwnd uintptr, lParam uintptr) uintptr {
	var pid uint32
	procGetWindowThreadProcess.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == enumTargetPID {
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if vis != 0 {
			enumHWNDs = append(enumHWNDs, hwnd)
		}
	}
	return 1
})

func findVisibleWindows(pid uint32) []uintptr {
	enumTargetPID = pid
	enumHWNDs = nil
	procEnumWindows.Call(enumWindowsCB, 0)
	return enumHWNDs
}

// ---------------------------------------------------------------------------
// 枚举当前有可见窗口的运行程序（供面板下拉选择）
// ---------------------------------------------------------------------------

type runningApp struct {
	pid   uint32
	proc  string
	title string
}

var runningAppEntries []runningApp

var enumRunningCB = syscall.NewCallback(func(hwnd uintptr, lParam uintptr) uintptr {
	vis, _, _ := procIsWindowVisible.Call(hwnd)
	if vis == 0 {
		return 1
	}
	var pid uint32
	procGetWindowThreadProcess.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return 1
	}
	n, _, _ := procGetWindowTextLengthW.Call(hwnd)
	if n == 0 {
		return 1
	}
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	title := strings.TrimSpace(syscall.UTF16ToString(buf))
	if title == "" {
		return 1
	}
	// 同一个进程可能有多个可见窗口，保留标题最长的那个
	for i := range runningAppEntries {
		if runningAppEntries[i].pid == pid {
			if len(title) > len(runningAppEntries[i].title) {
				runningAppEntries[i].title = title
			}
			return 1
		}
	}
	runningAppEntries = append(runningAppEntries, runningApp{pid: pid, title: title})
	return 1
})

// 扫描当前正在运行、且有可见标题窗口的程序，按进程名排序
func scanRunningApps() []runningApp {
	runningAppEntries = nil
	procEnumWindows.Call(enumRunningCB, 0)

	// 建立 pid -> 进程名 映射
	pidToProc := make(map[uint32]string)
	for name, pids := range listProcesses() {
		for _, pid := range pids {
			pidToProc[pid] = name
		}
	}

	seen := make(map[string]bool)
	var result []runningApp
	for _, e := range runningAppEntries {
		proc := pidToProc[e.pid]
		if proc == "" || strings.EqualFold(proc, "ime-switcher.exe") {
			continue
		}
		low := strings.ToLower(proc)
		if seen[low] {
			continue
		}
		seen[low] = true
		result = append(result, runningApp{pid: e.pid, proc: proc, title: e.title})
	}
	sort.Slice(result, func(i, j int) bool {
		return strings.ToLower(result[i].proc) < strings.ToLower(result[j].proc)
	})
	return result
}

// 下拉框显示文本：窗口标题 (进程名)，过长截断
func runningAppLabel(a runningApp) string {
	title := a.title
	runes := []rune(title)
	if len(runes) > 36 {
		title = string(runes[:36]) + "…"
	}
	if title == "" {
		return a.proc
	}
	return title + " (" + a.proc + ")"
}

func switchLayout(hwnd uintptr, hkl uintptr) {
	if hwnd == 0 || hkl == 0 {
		return
	}
	res := uintptr(0)
	procSendMessageTimeoutW.Call(hwnd, wmInputLangChangeReq, 0, hkl, smtoAbortIfHung, inputLangChangeTimeout, uintptr(unsafe.Pointer(&res)))
	procPostMessageW.Call(hwnd, wmInputLangChangeReq, 0, hkl)

	tid, _, _ := procGetWindowThreadProcess.Call(hwnd, 0)
	curTid, _, _ := procGetCurrentThreadId.Call()
	if tid != 0 && curTid != 0 && tid != curTid {
		ok, _, _ := procAttachThreadInput.Call(curTid, tid, 1)
		if ok != 0 {
			procActivateKeyboardLayout.Call(hkl, 0)
			procAttachThreadInput.Call(curTid, tid, 0)
		}
	}
}

func waitAndSwitch(pid uint32, hkl uintptr) {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		hwnds := findVisibleWindows(pid)
		if len(hwnds) > 0 {
			switchLayout(hwnds[0], hkl)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func pidOfWindow(hwnd uintptr) uint32 {
	var pid uint32
	procGetWindowThreadProcess.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	return pid
}

// ---------------------------------------------------------------------------
// 守护逻辑（支持热重载）
// ---------------------------------------------------------------------------

var reloadRequested int32 // atomic：GUI 保存后置 1，守护循环检测并重载

type daemonState struct {
	cfg         config
	englishHKL  uintptr
	restoreHKL  uintptr
	autoRestore bool
	known       []map[uint32]bool
}

func (d *daemonState) reload() {
	d.cfg = loadConfig(configPath())
	hklStr := strings.TrimSpace(d.cfg.HKL)
	if hklStr == "" {
		hklStr = "00000409"
	}
	d.englishHKL = loadKeyboardLayout(hklStr)

	d.restoreHKL = parseHKL(d.cfg.RestoreHKL)
	d.autoRestore = d.restoreHKL == 0
	if d.autoRestore {
		front0, _, _ := procGetForegroundWindow.Call()
		if front0 != 0 {
			d.restoreHKL = hklOfWindow(front0)
		}
		if d.restoreHKL == 0 {
			d.restoreHKL = currentThreadHKL()
		}
	}

	d.known = make([]map[uint32]bool, len(d.cfg.Targets))
	for i := range d.known {
		d.known[i] = make(map[uint32]bool)
	}
}

func (d *daemonState) tick(lastFront *uintptr) {
	procs := listProcesses()
	front, _, _ := procGetForegroundWindow.Call()
	frontPID := uint32(0)
	if front != 0 {
		frontPID = pidOfWindow(front)
	}

	for i, t := range d.cfg.Targets {
		name := strings.ToLower(strings.TrimSpace(t.Process))
		if name == "" {
			continue
		}
		pids := procs[name]

		alive := make(map[uint32]bool, len(pids))
		for _, pid := range pids {
			alive[pid] = true
		}
		had := len(d.known[i]) > 0
		for pid := range d.known[i] {
			if !alive[pid] {
				delete(d.known[i], pid)
			}
		}
		nowEmpty := len(d.known[i]) == 0

		// 程序关闭：切回之前的输入法
		if d.cfg.RestoreOnExit && had && nowEmpty {
			fmt.Printf("[%s] 程序关闭，切回输入法 %s...\n", t.Process, hklToString(d.restoreHKL))
			time.Sleep(300 * time.Millisecond)
			newFront, _, _ := procGetForegroundWindow.Call()
			if newFront != 0 {
				switchLayout(newFront, d.restoreHKL)
			} else {
				procActivateKeyboardLayout.Call(d.restoreHKL, klfActivate)
			}
		}

		// 启动切换
		for _, pid := range pids {
			if !d.known[i][pid] {
				d.known[i][pid] = true
				if t.SwitchOnStart {
					if d.autoRestore {
						if h := currentThreadHKL(); h != 0 && h != d.englishHKL {
							d.restoreHKL = h
							fmt.Printf("已记住当前输入法: %s\n", hklToString(d.restoreHKL))
						} else if front != 0 && frontPID != pid {
							if h := hklOfWindow(front); h != 0 && h != d.englishHKL {
								d.restoreHKL = h
								fmt.Printf("已记住当前输入法: %s\n", hklToString(d.restoreHKL))
							}
						}
					}
					fmt.Printf("[%s] 启动 (PID %d)，切换到英文键盘...\n", t.Process, pid)
					go waitAndSwitch(pid, d.englishHKL)
				}
			}
		}

		// 前台保持
		if t.KeepEnglish && front != 0 && front != *lastFront && frontPID != 0 {
			for _, pid := range pids {
				if frontPID == pid {
					switchLayout(front, d.englishHKL)
					break
				}
			}
		}
	}
	*lastFront = front
}

func runDaemon() {
	var d daemonState
	d.reload()
	interval := time.Duration(d.cfg.PollMS) * time.Millisecond
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastFront := uintptr(0)

	fmt.Printf("守护已启动：监控 %d 个程序，轮询 %dms，英文布局 %s\n",
		len(d.cfg.Targets), d.cfg.PollMS, hklToString(d.englishHKL))
	fmt.Printf("退出后恢复输入法: %s\n", hklToString(d.restoreHKL))

	for range ticker.C {
		if atomic.CompareAndSwapInt32(&reloadRequested, 1, 0) {
			d.reload()
			fmt.Println("[配置] 已热重载")
		}
		d.tick(&lastFront)
	}
}

// ---------------------------------------------------------------------------
// GUI 面板
// ---------------------------------------------------------------------------

var (
	guiCfg      config
	guiTargets  []target
	selectedIdx = -1
	hInst       uintptr
	hGuiFont    uintptr
)

var (
	hTargetList  uintptr
	hNameEdit    uintptr
	hProcEdit    uintptr
	hAddBtn      uintptr
	hDelBtn      uintptr
	hStartChk    uintptr
	hKeepChk     uintptr
	hPollEdit    uintptr
	hHklEdit     uintptr
	hRestoreEdit uintptr
	hExitChk     uintptr
	hSaveBtn     uintptr
	hReloadBtn   uintptr
	hQuitBtn     uintptr
	hDumpBtn     uintptr
	hStatusText  uintptr
	hRunningList uintptr
	hRefreshBtn  uintptr
	hAddRunBtn   uintptr
)

var currentRunning []runningApp // 与下拉框条目一一对应

func utf16Ptr(s string) uintptr {
	p, _ := syscall.UTF16PtrFromString(s)
	return uintptr(unsafe.Pointer(p))
}

func sendMsg(hwnd uintptr, umsg uint32, wParam, lParam uintptr) uintptr {
	r, _, _ := procSendMessageW.Call(hwnd, uintptr(umsg), wParam, lParam)
	return r
}

func setText(hwnd uintptr, s string) {
	if hwnd != 0 {
		procSetWindowTextW.Call(hwnd, utf16Ptr(s))
	}
}

func getText(hwnd uintptr) string {
	if hwnd == 0 {
		return ""
	}
	n, _, _ := procGetWindowTextLengthW.Call(hwnd)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf)
}

func setChecked(hwnd uintptr, checked bool) {
	wp := uintptr(0)
	if checked {
		wp = 1
	}
	sendMsg(hwnd, bmSetCheck, wp, 0)
}

func isChecked(hwnd uintptr) bool {
	return sendMsg(hwnd, bmGetCheck, 0, 0) == 1
}

func setStatus(s string) {
	setText(hStatusText, s)
}

func createControl(class, text string, style uint32, x, y, w, h int32, parent uintptr, id int) uintptr {
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		utf16Ptr(class),
		utf16Ptr(text),
		uintptr(style),
		uintptr(uint32(x)), uintptr(uint32(y)), uintptr(w), uintptr(h),
		parent,
		uintptr(id),
		hInst,
		0,
	)
	if hwnd != 0 && hGuiFont != 0 {
		sendMsg(hwnd, wmSetFont, hGuiFont, 1)
	}
	return hwnd
}

var syncingList bool // 防止刷新列表文字时重入 LBN_SELCHANGE

// 把当前编辑框的内容写回选中项，并在显示文字变化时刷新列表项
func syncCurrentItem() {
	if selectedIdx < 0 || selectedIdx >= len(guiTargets) {
		return
	}
	t := &guiTargets[selectedIdx]
	oldLabel := displayLabel(*t)
	t.Name = strings.TrimSpace(getText(hNameEdit))
	t.Process = strings.TrimSpace(getText(hProcEdit))
	t.SwitchOnStart = isChecked(hStartChk)
	t.KeepEnglish = isChecked(hKeepChk)
	newLabel := displayLabel(*t)
	if newLabel != oldLabel {
		syncingList = true
		sendMsg(hTargetList, lbDeleteString, uintptr(selectedIdx), 0)
		sendMsg(hTargetList, lbInsertString, uintptr(selectedIdx), utf16Ptr(newLabel))
		sendMsg(hTargetList, lbSetCurSel, uintptr(selectedIdx), 0)
		syncingList = false
	}
}

func selectItem(idx int) {
	selectedIdx = idx
	if idx >= 0 && idx < len(guiTargets) {
		t := guiTargets[idx]
		setText(hNameEdit, t.Name)
		setText(hProcEdit, t.Process)
		setChecked(hStartChk, t.SwitchOnStart)
		setChecked(hKeepChk, t.KeepEnglish)
	} else {
		setText(hNameEdit, "")
		setText(hProcEdit, "")
	}
}

// 从控件收集配置（当前选中项 + 全局字段）
func collectFromUI(writeCurrentTarget bool) config {
	if writeCurrentTarget {
		syncCurrentItem()
	}
	poll, err := strconv.Atoi(strings.TrimSpace(getText(hPollEdit)))
	if err != nil || poll <= 0 {
		poll = 500
	}
	return config{
		Targets:       append([]target(nil), guiTargets...),
		PollMS:        poll,
		HKL:           strings.TrimSpace(getText(hHklEdit)),
		RestoreHKL:    strings.TrimSpace(getText(hRestoreEdit)),
		RestoreOnExit: isChecked(hExitChk),
	}
}

func fillUI() {
	syncingList = true
	sendMsg(hTargetList, lbResetContent, 0, 0)
	guiTargets = append([]target(nil), guiCfg.Targets...)
	for _, t := range guiTargets {
		sendMsg(hTargetList, lbAddString, 0, utf16Ptr(displayLabel(t)))
	}
	if len(guiTargets) > 0 {
		sendMsg(hTargetList, lbSetCurSel, 0, 0)
		sendMsg(hTargetList, lbSetTopIndex, 0, 0)
		selectItem(0)
	} else {
		selectItem(-1)
	}
	syncingList = false
	setText(hPollEdit, strconv.Itoa(guiCfg.PollMS))
	setText(hHklEdit, guiCfg.HKL)
	setText(hRestoreEdit, guiCfg.RestoreHKL)
	setChecked(hExitChk, guiCfg.RestoreOnExit)
}

func onListSelChange() {
	if syncingList {
		return
	}
	// 先保存当前项控件里的修改
	syncCurrentItem()
	idx := int(sendMsg(hTargetList, lbGetCurSel, 0, 0))
	selectItem(idx)
}

func onSave() {
	c := collectFromUI(true)
	if err := saveConfig(configPath(), c); err != nil {
		setStatus("保存失败: " + err.Error())
		return
	}
	guiCfg = c
	atomic.StoreInt32(&reloadRequested, 1)
	setStatus(fmt.Sprintf("已保存并应用（%d 个目标程序）", len(c.Targets)))
}

func onReload() {
	guiCfg = loadConfig(configPath())
	fillUI()
	atomic.StoreInt32(&reloadRequested, 1)
	setStatus("已从 config.json 重新载入")
}

func onDumpHKL() {
	front, _, _ := procGetForegroundWindow.Call()
	hkl := uintptr(0)
	if front != 0 {
		hkl = hklOfWindow(front)
	}
	if hkl == 0 {
		setStatus("未获取到输入法 HKL")
		return
	}
	setText(hRestoreEdit, hklToString(hkl))
	setStatus("当前输入法 HKL: " + hklToString(hkl) + "（已填入，点保存生效）")
}

// 刷新「当前运行程序」列表
func onRefreshRunning() {
	currentRunning = scanRunningApps()
	sendMsg(hRunningList, lbResetContent, 0, 0)
	for _, a := range currentRunning {
		sendMsg(hRunningList, lbAddString, 0, utf16Ptr(runningAppLabel(a)))
	}
	if len(currentRunning) > 0 {
		sendMsg(hRunningList, lbSetCurSel, 0, 0)
		sendMsg(hRunningList, lbSetTopIndex, 0, 0)
		setStatus(fmt.Sprintf("已列出 %d 个当前运行的程序，选中后点「加入目标」", len(currentRunning)))
	} else {
		setStatus("未检测到带窗口的运行程序")
	}
}

// 把列表中选中的运行程序加入目标列表
func onAddRunning() {
	idx := int(sendMsg(hRunningList, lbGetCurSel, 0, 0))
	if idx < 0 || idx >= len(currentRunning) {
		setStatus("请先在「当前运行程序」列表中选中一项")
		return
	}
	a := currentRunning[idx]
	for _, t := range guiTargets {
		if strings.EqualFold(t.Process, a.proc) {
			setStatus(a.proc + " 已在目标列表中")
			return
		}
	}
	// 窗口标题作为默认中文名（截断），方便识别
	cn := []rune(strings.TrimSpace(a.title))
	if len(cn) > 24 {
		cn = cn[:24]
	}
	t := target{
		Name:          string(cn),
		Process:       a.proc,
		SwitchOnStart: true,
		KeepEnglish:   true,
	}
	guiTargets = append(guiTargets, t)
	selectedIdx = len(guiTargets) - 1
	sendMsg(hTargetList, lbAddString, 0, utf16Ptr(displayLabel(t)))
	sendMsg(hTargetList, lbSetCurSel, uintptr(selectedIdx), 0)
	selectItem(selectedIdx)
	setStatus("已加入: " + displayLabel(t) + "（记得点「保存并应用」）")
}

var wndProcCB = syscall.NewCallback(func(hwnd uintptr, umsg uint32, wParam, lParam uintptr) uintptr {
	switch umsg {
	case wmCommand:
		id := int(wParam & 0xFFFF)
		code := int(wParam >> 16)
		switch id {
		case idTargetList:
			if code == lbnSelChange {
				onListSelChange()
			}
		case idAddBtn:
			proc := strings.TrimSpace(getText(hProcEdit))
			if proc == "" {
				setStatus("请先填进程名，如 game.exe")
				return 0
			}
			gameName := strings.TrimSpace(getText(hNameEdit))
			t := target{Name: gameName, Process: proc, SwitchOnStart: isChecked(hStartChk), KeepEnglish: isChecked(hKeepChk)}
			guiTargets = append(guiTargets, t)
			selectedIdx = len(guiTargets) - 1
			sendMsg(hTargetList, lbAddString, 0, utf16Ptr(displayLabel(t)))
			sendMsg(hTargetList, lbSetCurSel, uintptr(selectedIdx), 0)
			setStatus("已添加: " + displayLabel(t) + "（记得点保存）")
			// 清空输入，方便继续添加
			setText(hNameEdit, "")
			setText(hProcEdit, "")
		case idDelBtn:
			if selectedIdx >= 0 && selectedIdx < len(guiTargets) {
				sendMsg(hTargetList, lbDeleteString, uintptr(selectedIdx), 0)
				guiTargets = append(guiTargets[:selectedIdx], guiTargets[selectedIdx+1:]...)
				if len(guiTargets) > 0 {
					if selectedIdx >= len(guiTargets) {
						selectedIdx = len(guiTargets) - 1
					}
					sendMsg(hTargetList, lbSetCurSel, uintptr(selectedIdx), 0)
					selectItem(selectedIdx)
				} else {
					selectItem(-1)
				}
				setStatus("已删除（记得点保存）")
			}
		case idSaveBtn:
			onSave()
		case idReloadBtn:
			onReload()
		case idDumpBtn:
			onDumpHKL()
		case idRefreshBtn:
			onRefreshRunning()
		case idAddRunBtn:
			onAddRunning()
		case idQuitBtn:
			procPostQuitMessage.Call(0)
		}
		return 0
	case wmClose:
		procPostQuitMessage.Call(0)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(umsg), wParam, lParam)
	return r
})

func runGUI() {
	hInst, _, _ = procGetModuleHandleW.Call(0)
	hGuiFont, _, _ = procGetStockObject.Call(defaultGuiFont)
	hCursor, _, _ := procLoadCursorW.Call(0, idcArrow)

	className, _ := syscall.UTF16PtrFromString("IMESwitcherConfigClass")
	wc := wndClassExW{}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	wc.lpfnWndProc = wndProcCB
	wc.hInstance = hInst
	wc.hCursor = hCursor
	wc.hbrBackground = uintptr(colorWindow + 1)
	wc.lpszClassName = className
	atom, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 {
		fmt.Println("窗口类注册失败")
		return
	}

	title, _ := syscall.UTF16PtrFromString("IME 切换器 - 配置面板")
	hMain, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		wsOverlappedWindow,
		cwUseDefault, cwUseDefault,
		560, 650,
		0, 0, hInst, 0,
	)
	if hMain == 0 {
		fmt.Println("窗口创建失败")
		return
	}

	// 控件布局（客户区约 544x610）
	createControl("Static", "目标游戏（显示：中文名(进程名)，选中可修改）:", wsChild|wsVisible, 12, 12, 520, 20, hMain, 0)
	hTargetList = createControl("ListBox", "", wsChild|wsVisible|wsBorder|wsVScroll|wsTabStop|lbsNotify,
		12, 38, 330, 190, hMain, idTargetList)

	createControl("Static", "游戏中文名(可选，如 影之刃零):", wsChild|wsVisible, 352, 30, 180, 18, hMain, 0)
	hNameEdit = createControl("Edit", "", wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll,
		352, 48, 180, 22, hMain, idNameEdit)
	createControl("Static", "进程名(如 bf4.exe):", wsChild|wsVisible, 352, 76, 180, 18, hMain, 0)
	hProcEdit = createControl("Edit", "", wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll,
		352, 94, 180, 22, hMain, idProcEdit)
	hAddBtn = createControl("Button", "添加", wsChild|wsVisible|wsTabStop|bsPushButton,
		352, 124, 84, 28, hMain, idAddBtn)
	hDelBtn = createControl("Button", "删除选中", wsChild|wsVisible|wsTabStop|bsPushButton,
		448, 124, 84, 28, hMain, idDelBtn)
	hStartChk = createControl("Button", "启动时切英文", wsChild|wsVisible|wsTabStop|bsAutoCheckBox,
		352, 158, 180, 22, hMain, idStartChk)
	hKeepChk = createControl("Button", "保持英文", wsChild|wsVisible|wsTabStop|bsAutoCheckBox,
		352, 182, 180, 22, hMain, idKeepChk)

	createControl("Static", "全局设置:", wsChild|wsVisible, 12, 240, 520, 20, hMain, 0)
	createControl("Static", "轮询间隔(ms):", wsChild|wsVisible, 12, 268, 100, 20, hMain, 0)
	hPollEdit = createControl("Edit", "", wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll,
		112, 265, 70, 24, hMain, idPollEdit)
	createControl("Static", "英文布局:", wsChild|wsVisible, 196, 268, 70, 20, hMain, 0)
	hHklEdit = createControl("Edit", "", wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll,
		266, 265, 90, 24, hMain, idHklEdit)
	createControl("Static", "恢复布局(留空=自动记忆):", wsChild|wsVisible, 12, 300, 180, 20, hMain, 0)
	hRestoreEdit = createControl("Edit", "", wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll,
		190, 297, 110, 24, hMain, idRestoreEdit)
	hDumpBtn = createControl("Button", "取当前输入法", wsChild|wsVisible|wsTabStop|bsPushButton,
		312, 296, 120, 26, hMain, idDumpBtn)
	hExitChk = createControl("Button", "程序关闭后切回原输入法", wsChild|wsVisible|wsTabStop|bsAutoCheckBox,
		12, 332, 300, 22, hMain, idExitChk)

	hSaveBtn = createControl("Button", "保存并应用", wsChild|wsVisible|wsTabStop|bsPushButton,
		12, 372, 120, 32, hMain, idSaveBtn)
	hReloadBtn = createControl("Button", "重新载入", wsChild|wsVisible|wsTabStop|bsPushButton,
		142, 372, 100, 32, hMain, idReloadBtn)
	hQuitBtn = createControl("Button", "退出", wsChild|wsVisible|wsTabStop|bsPushButton,
		252, 372, 80, 32, hMain, idQuitBtn)
	createControl("Static", "从当前运行程序选择（刷新 → 选中 → 加入目标）:", wsChild|wsVisible, 12, 418, 520, 20, hMain, 0)
	sendMsg(hTargetList, lbSetItemHeight, 0, 20) // 中文行高，避免文字挤在一起
	hRunningList = createControl("ListBox", "", wsChild|wsVisible|wsBorder|wsVScroll|wsTabStop|lbsNotify,
		12, 442, 380, 130, hMain, idRunningCombo)
	sendMsg(hRunningList, lbSetItemHeight, 0, 20)
	hRefreshBtn = createControl("Button", "刷新进程", wsChild|wsVisible|wsTabStop|bsPushButton,
		400, 442, 68, 28, hMain, idRefreshBtn)
	hAddRunBtn = createControl("Button", "加入目标", wsChild|wsVisible|wsTabStop|bsPushButton,
		400, 478, 68, 28, hMain, idAddRunBtn)
	hStatusText = createControl("Static", "就绪", wsChild|wsVisible, 12, 578, 520, 24, hMain, idStatusText)

	guiCfg = loadConfig(configPath())
	fillUI()
	setStatus("就绪：填好目标程序后点「保存并应用」")

	procShowWindow.Call(hMain, swShow)
	procUpdateWindow.Call(hMain)

	// 窗口显示后再校准一次选中项与滚动位置，避免初始化期间的通知打乱状态
	syncingList = true
	sendMsg(hTargetList, lbSetCurSel, 0, 0)
	sendMsg(hTargetList, lbSetTopIndex, 0, 0)
	selectItem(0)
	syncingList = false
	onRefreshRunning()

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if ret == 0 || ret == ^uintptr(0) {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

// 无控制台时把日志写到 exe 同目录的 ime-switcher.log，避免输出丢失
func setupOutput() {
	console, _, _ := procGetConsoleWindow.Call()
	if console != 0 {
		return // 从命令行运行时保留控制台输出
	}
	f, err := os.OpenFile(filepath.Join(exeDir(), "ime-switcher.log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err == nil {
		os.Stdout = f
		os.Stderr = f
	}
}

func messageBox(text, caption string) {
	procMessageBoxW.Call(0, utf16Ptr(text), utf16Ptr(caption), 0) // MB_OK
}

func main() {
	// GUI 必须在主线程运行，锁住 OS 线程避免 Go 调度器换线程
	runtime.LockOSThread()
	setupOutput()

	if len(os.Args) > 1 && (os.Args[1] == "-dump-hkl" || os.Args[1] == "--dump-hkl") {
		front, _, _ := procGetForegroundWindow.Call()
		if front == 0 {
			msg := "未获取到前台窗口"
			fmt.Println(msg)
			messageBox(msg, "IME 切换器")
			return
		}
		hkl := hklOfWindow(front)
		text := fmt.Sprintf("当前输入法 HKL: %s (十进制 %d)\n\n可填入面板的「恢复布局」，或在 config.json 中设置 restore_hkl。",
			hklToString(hkl), hkl)
		fmt.Println(text)
		messageBox(text, "IME 切换器 - 当前输入法")
		return
	}

	go runDaemon()
	runGUI()
}
