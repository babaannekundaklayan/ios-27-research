import SwiftUI
import UIKit
import Combine
import Darwin

// MARK: - Tasarım dili
// Gece mürekkebi zemin, kehribar vurgu. Yeşil ve kırmızı yalnızca durum bildirir.

enum Theme {
    static let ink     = Color(hex: 0x0E1120)
    static let panel   = Color(hex: 0x181C30)
    static let panelHi = Color(hex: 0x262B49)
    static let amber   = Color(hex: 0xFFB44A)
    static let mint    = Color(hex: 0x62E6B4)
    static let coral   = Color(hex: 0xFF6479)
    static let text    = Color(hex: 0xEDF1FF)
    static let muted   = Color(hex: 0x8D95B5)
}

extension Color {
    init(hex: UInt32) {
        self.init(.sRGB,
                  red: Double((hex >> 16) & 0xFF) / 255,
                  green: Double((hex >> 8) & 0xFF) / 255,
                  blue: Double(hex & 0xFF) / 255,
                  opacity: 1)
    }
}

extension String {
    var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }
}

// MARK: - Modeller

enum ChainPhase {
    case idle, running, success, failure
}

enum DockTab: CaseIterable, Identifiable {
    case chain, tweaks, log

    var id: DockTab { self }

    var title: String {
        switch self {
        case .chain:  return "Zincir"
        case .tweaks: return "Tweakler"
        case .log:    return "Günlük"
        }
    }

    var icon: String {
        switch self {
        case .chain:  return "link"
        case .tweaks: return "puzzlepiece.extension"
        case .log:    return "text.alignleft"
        }
    }
}

enum InstallMode: CaseIterable, Identifiable {
    case installOnly, inject

    var id: InstallMode { self }

    var title: String {
        switch self {
        case .installOnly: return "Sadece kur"
        case .inject:      return "Sürece ekle"
        }
    }

    var hint: String {
        switch self {
        case .installOnly: return "Dylib kurulur, hiçbir sürece eklenmez."
        case .inject:      return "Dylib kurulur ve girdiğin PID'ye eklenir."
        }
    }
}

struct LogEntry: Identifiable {
    enum Level {
        case info, success, error

        var color: Color {
            switch self {
            case .info:    return Theme.muted
            case .success: return Theme.mint
            case .error:   return Theme.coral
            }
        }
    }

    let id = UUID()
    let time = Date()
    let text: String
    let level: Level

    private static let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var timeString: String { Self.formatter.string(from: time) }

    init(_ text: String) {
        self.text = text
        let l = text.lowercased(with: Locale(identifier: "tr_TR"))
        let errorWords = ["hata", "başarısız", "error", "fail", "kaldırılamadı", "geçerli bir"]
        let successWords = ["başarılı", "yüklendi", "kaldırıldı", "temizlendi", "success"]
        if errorWords.contains(where: { l.contains($0) }) {
            level = .error
        } else if successWords.contains(where: { l.contains($0) }) {
            level = .success
        } else {
            level = .info
        }
    }
}

// MARK: - CoreEngine köprüsü (ambiguous shared() çözümleyicisi)

private func safePerformClassSelector(_ cls: AnyClass, selector: Selector) -> AnyObject? {
    guard selector != sel_registerName("") else { return nil }
    guard (cls as AnyObject).responds(to: selector) else { return nil }
    guard let method = class_getClassMethod(cls, selector) else { return nil }

    let imp = method_getImplementation(method)
    typealias FactoryIMP = @convention(c) (AnyClass, Selector) -> Unmanaged<AnyObject>?
    let fn = unsafeBitCast(imp, to: FactoryIMP.self)

    return autoreleasepool {
        guard let unmanaged = fn(cls, selector) else { return nil }
        return unmanaged.takeUnretainedValue()
    }
}

@MainActor
private func engineInstance() -> CoreEngine? {
    let sel = NSSelectorFromString("shared")
    guard let obj = safePerformClassSelector(CoreEngine.self, selector: sel) else {
        return nil
    }
    return obj as? CoreEngine
}

// MARK: - Arka plan zincir yürütücüsü

private func executeChainWorker(
    bootstrapPath: String?,
    onLog: @escaping @Sendable (String) -> Void,
    onComplete: @escaping @Sendable (Bool) -> Void
) {
    DispatchQueue.main.async {
        guard let engine = engineInstance() else {
            onLog("CoreEngine.shared() bulunamadı.")
            onComplete(false)
            return
        }
        let copiedPath = bootstrapPath.map { String($0) }
        DispatchQueue.global(qos: .userInitiated).async {
            let callback: CoreLogCallback = { rawMessage in
                guard let rawMessage = rawMessage, !rawMessage.isEmpty else { return }
                let copiedMessage = String(rawMessage)
                DispatchQueue.main.async {
                    onLog(copiedMessage)
                }
            }
            let ok = engine.runFullChain(
                withBootstrapPath: copiedPath,
                entitlements: nil,
                logCallback: callback
            )
            DispatchQueue.main.async {
                onComplete(ok)
            }
        }
    }
}

@MainActor
private final class ChainRunner: ObservableObject {
    @Published var isRunning = false
    private var activeRunID: UUID?

    func isCurrentRun(_ runID: UUID) -> Bool {
        activeRunID == runID
    }

    func invalidateCurrentRun() {
        activeRunID = nil
        isRunning = false
    }

    func start(
        bootstrapPath: String?,
        onLog: @escaping @Sendable (String) -> Void,
        onComplete: @escaping @Sendable (Bool) -> Void
    ) {
        guard !isRunning else { return }
        let runID = UUID()
        activeRunID = runID
        isRunning = true

        executeChainWorker(
            bootstrapPath: bootstrapPath,
            onLog: { [weak self] msg in
                Task { @MainActor in
                    guard let self, self.isCurrentRun(runID) else { return }
                    onLog(msg)
                }
            },
            onComplete: { [weak self] succeeded in
                Task { @MainActor in
                    guard let self, self.isCurrentRun(runID) else { return }
                    self.activeRunID = nil
                    self.isRunning = false
                    onComplete(succeeded)
                }
            }
        )
    }
}

// MARK: - Ana ekran

struct ContentView: View {
    @StateObject private var runner = ChainRunner()
    @State private var logs: [LogEntry] = []
    @State private var phase: ChainPhase = .idle
    @State private var bootstrapPath: String = "/var/mobile/Media/Downloads/bootstrap.tar"
    @State private var transportModelPath: String = "/var/mobile/Media/Downloads/model.mlmodelc"
    @State private var dylibPath: String = "/var/mobile/Media/Downloads/tweak.dylib"
    @State private var plistPath: String = "/var/mobile/Media/Downloads/tweak.plist"
    @State private var targetPidText: String = "0"
    @State private var tweakName: String = "tweak"
    @State private var memoryMB: UInt64 = 0
    @State private var mockProviderEnabled: Bool = false
    @State private var didSyncInitialMockState: Bool = false

    @State private var tab: DockTab = .chain
    @State private var installMode: InstallMode = .installOnly
    @State private var seenCount: Int = 0
    @State private var confirmRemove = false
    @State private var copied = false
    @Namespace private var dockNS

    private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
    private let memoryCeilingMB: Double = 1024

    private var isRunning: Bool { phase == .running || runner.isRunning }

    var body: some View {
        ZStack {
            Backdrop(phase: phase)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .ignoresSafeArea()

            Group {
                switch tab {
                case .chain:  chainScreen
                case .tweaks: tweaksScreen
                case .log:    logScreen
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .transition(.opacity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .animation(.easeInOut(duration: 0.2), value: tab)
        .safeAreaInset(edge: .bottom, spacing: 0) { dock }
        .preferredColorScheme(.dark)
        .confirmationDialog("“\(tweakName.trimmed)” kaldırılsın mı?",
                            isPresented: $confirmRemove,
                            titleVisibility: .visible) {
            Button("Kaldır", role: .destructive) { removeTweak() }
            Button("Vazgeç", role: .cancel) {}
        }
        .onAppear {
            mockProviderEnabled = krw_is_mock_provider_enabled()
            didSyncInitialMockState = true
            refreshMemory()
        }
        .onReceive(ticker) { _ in
            if isRunning { refreshMemory() }
        }
        .onChange(of: logs.count) { _, newValue in
            if tab == .log { seenCount = newValue }
        }
        .onChange(of: tab) { _, newTab in
            if newTab == .log { seenCount = logs.count }
        }
    }

    // MARK: Zincir ekranı

    private var chainScreen: some View {
        ScrollView {
            VStack(spacing: 22) {
                header("Zincir", subtitle: "iOS Research Interface")

                DialView(memoryMB: memoryMB, ceilingMB: memoryCeilingMB, isRunning: isRunning)
                    .frame(width: 260, height: 260)
                    .padding(.top, 4)

                ChainView(phase: phase)
                    .frame(height: 26)

                lastLineButton

                HStack(spacing: 12) {
                    Button(action: runChain) {
                        HStack(spacing: 10) {
                            if isRunning {
                                ProgressView()
                                    .progressViewStyle(CircularProgressViewStyle(tint: Theme.ink))
                            }
                            Text(isRunning ? "Çalışıyor…" : "Zinciri başlat")
                        }
                    }
                    .buttonStyle(FilledButtonStyle(dimsWhenDisabled: false))
                    .disabled(isRunning)

                    Button("Temizle") { cleanupState() }
                        .buttonStyle(OutlineButtonStyle(tint: Theme.coral))
                        .frame(width: 112)
                        .disabled(isRunning)
                }

                PathField(title: "Bootstrap arşivi",
                          icon: "shippingbox",
                          placeholder: "/var/mobile/…/bootstrap.tar",
                          text: $bootstrapPath)

                VStack(alignment: .leading, spacing: 12) {
                    Text("KRWTransport köprüsü")
                        .font(.system(size: 15, weight: .bold, design: .rounded))
                        .foregroundColor(Theme.text)

                    PathField(title: "Model yolu (opsiyonel)",
                              icon: "cpu",
                              placeholder: "/var/mobile/…/model.mlmodelc",
                              text: $transportModelPath,
                              fill: Theme.ink.opacity(0.55))

                    Button("Transport kontrolü çalıştır") { runTransportProbe() }
                        .buttonStyle(OutlineButtonStyle(tint: Theme.amber, height: 44))
                        .disabled(isRunning)
                }
                .padding(14)
                .background(Theme.panel, in: RoundedRectangle(cornerRadius: 16, style: .continuous))

                VStack(alignment: .leading, spacing: 6) {
                    Toggle(isOn: $mockProviderEnabled) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Mock KRW sağlayıcısı")
                                .font(.system(size: 14, weight: .semibold, design: .rounded))
                                .foregroundColor(Theme.text)
                            Text(mockProviderEnabled
                                 ? "Açık: krw_provider_t test yolu aktif."
                                 : "Kapalı: gerçek/gözlem telemetri modu.")
                                .font(.system(size: 12))
                                .foregroundColor(Theme.muted)
                        }
                    }
                    .tint(Theme.amber)
                    .disabled(isRunning)
                    .onChange(of: mockProviderEnabled) { _, enabled in
                        guard didSyncInitialMockState else { return }
                        krw_set_mock_provider_enabled(enabled)
                        appendLog(enabled
                                  ? "Mock KRW sağlayıcısı açıldı."
                                  : "Mock KRW sağlayıcısı kapatıldı.")
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .background(Theme.panel, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 24)
            .contentShape(Rectangle())
            .onTapGesture { hideKeyboard() }
        }
    }

    private var lastLineButton: some View {
        Button {
            tab = .log
        } label: {
            HStack(spacing: 10) {
                Circle()
                    .fill(logs.last?.level.color ?? Theme.muted.opacity(0.5))
                    .frame(width: 8, height: 8)

                Text(logs.last?.text ?? "Henüz kayıt yok. Zinciri başlatınca çıktılar burada görünür.")
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundColor(logs.isEmpty ? Theme.muted : Theme.text)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 0)

                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(Theme.muted)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 13)
            .background(Theme.panel, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Son kayıt")
        .accessibilityHint("Günlüğü açar")
    }

    // MARK: Tweak ekranı

    private var tweaksScreen: some View {
        ScrollView {
            VStack(spacing: 18) {
                header("Tweakler")

                VStack(alignment: .leading, spacing: 16) {
                    Text("Tweak yükle")
                        .font(.system(size: 20, weight: .bold, design: .rounded))
                        .foregroundColor(Theme.text)

                    PathField(title: "Dylib dosyası",
                              icon: "puzzlepiece.extension",
                              placeholder: "/var/mobile/…/tweak.dylib",
                              text: $dylibPath,
                              fill: Theme.ink.opacity(0.55))

                    PathField(title: "Filtre plist'i (isteğe bağlı)",
                              icon: "slider.horizontal.3",
                              placeholder: "/var/mobile/…/tweak.plist",
                              text: $plistPath,
                              fill: Theme.ink.opacity(0.55))

                    VStack(alignment: .leading, spacing: 8) {
                        ModeSwitch(mode: $installMode)
                        Text(installMode.hint)
                            .font(.system(size: 12))
                            .foregroundColor(Theme.muted)
                    }

                    if installMode == .inject {
                        PathField(title: "Hedef PID",
                                  icon: "number",
                                  placeholder: "Örn. 1234",
                                  text: $targetPidText,
                                  keyboard: .numberPad,
                                  fill: Theme.ink.opacity(0.55))
                            .transition(.opacity)
                    }

                    Button("Tweak yükle") { installTweak() }
                        .buttonStyle(FilledButtonStyle())
                        .disabled(isRunning || dylibPath.trimmed.isEmpty)
                }
                .padding(18)
                .background(Theme.panel, in: RoundedRectangle(cornerRadius: 26, style: .continuous))
                .animation(.easeInOut(duration: 0.2), value: installMode)

                VStack(alignment: .leading, spacing: 14) {
                    Text("Tweak kaldır")
                        .font(.system(size: 17, weight: .bold, design: .rounded))
                        .foregroundColor(Theme.text)

                    HStack(alignment: .bottom, spacing: 10) {
                        PathField(title: "Tweak adı",
                                  icon: "trash",
                                  placeholder: "tweak",
                                  text: $tweakName,
                                  fill: Theme.ink.opacity(0.55))

                        Button("Kaldır") { confirmRemove = true }
                            .buttonStyle(OutlineButtonStyle(tint: Theme.coral, height: 44))
                            .frame(width: 96)
                            .disabled(isRunning || tweakName.trimmed.isEmpty)
                    }
                }
                .padding(16)
                .background(Theme.panel.opacity(0.7), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 24)
            .contentShape(Rectangle())
            .onTapGesture { hideKeyboard() }
        }
    }

    // MARK: Günlük ekranı

    private var logScreen: some View {
        VStack(spacing: 16) {
            header("Günlük")

            VStack(spacing: 0) {
                HStack {
                    Text(logs.isEmpty ? "Kayıt yok" : "\(logs.count) kayıt")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(Theme.muted)

                    Spacer()

                    Button(action: copyLogs) {
                        Image(systemName: copied ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundColor(copied ? Theme.mint : Theme.text)
                            .frame(width: 40, height: 36)
                    }
                    .disabled(logs.isEmpty)
                    .accessibilityLabel("Günlüğü kopyala")

                    Button {
                        logs.removeAll()
                        seenCount = 0
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundColor(Theme.text)
                            .frame(width: 40, height: 36)
                    }
                    .disabled(logs.isEmpty || isRunning)
                    .accessibilityLabel("Günlüğü sil")
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)

                Rectangle().fill(Color.white.opacity(0.06)).frame(height: 1)

                if logs.isEmpty {
                    emptyLog
                } else {
                    ScrollViewReader { proxy in
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 10) {
                                ForEach(logs) { entry in
                                    logRow(entry)
                                }
                            }
                            .padding(16)
                        }
                        .onChange(of: logs.count) { _, _ in
                            if let last = logs.last {
                                withAnimation(.easeOut(duration: 0.2)) {
                                    proxy.scrollTo(last.id, anchor: .bottom)
                                }
                            }
                        }
                    }
                }
            }
            .frame(maxHeight: .infinity)
            .background(Theme.panel, in: RoundedRectangle(cornerRadius: 26, style: .continuous))
            .padding(.bottom, 12)
        }
        .padding(.horizontal, 20)
    }

    private func logRow(_ entry: LogEntry) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(entry.timeString)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundColor(Theme.muted)
            Text(entry.text)
                .font(.system(size: 13, design: .monospaced))
                .foregroundColor(entry.level == .info ? Theme.text : entry.level.color)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.leading, 12)
        .overlay(alignment: .leading) {
            RoundedRectangle(cornerRadius: 1.5, style: .continuous)
                .fill(entry.level.color.opacity(entry.level == .info ? 0.35 : 1))
                .frame(width: 3)
        }
    }

    private var emptyLog: some View {
        VStack(spacing: 12) {
            Image(systemName: "terminal")
                .font(.system(size: 34, weight: .semibold))
                .foregroundColor(Theme.muted)
            Text("Henüz kayıt yok")
                .font(.system(size: 17, weight: .bold, design: .rounded))
                .foregroundColor(Theme.text)
            Text("Zinciri başlat ya da bir tweak yükle. Çıktılar burada akar.")
                .font(.system(size: 14))
                .foregroundColor(Theme.muted)
                .multilineTextAlignment(.center)
            Button("Zincire git") { tab = .chain }
                .buttonStyle(OutlineButtonStyle(tint: Theme.amber))
                .frame(width: 150)
                .padding(.top, 6)
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: Ortak parçalar

    private func header(_ title: String, subtitle: String? = nil) -> some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 32, weight: .heavy, design: .rounded))
                    .foregroundColor(Theme.text)
                if let subtitle = subtitle {
                    Text(subtitle)
                        .font(.system(size: 13))
                        .foregroundColor(Theme.muted)
                }
            }
            Spacer()
            StatusChip(phase: phase)
        }
        .padding(.top, 8)
    }

    private var dock: some View {
        HStack(spacing: 4) {
            ForEach(DockTab.allCases) { item in
                let selected = tab == item
                Button {
                    withAnimation(.spring(response: 0.35, dampingFraction: 0.8)) { tab = item }
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: item.icon)
                            .font(.system(size: 17, weight: .semibold))
                        if selected {
                            Text(item.title)
                                .font(.system(size: 15, weight: .bold, design: .rounded))
                        }
                    }
                    .foregroundColor(selected ? Theme.ink : Theme.muted)
                    .padding(.horizontal, selected ? 18 : 16)
                    .frame(height: 46)
                    .background(
                        ZStack {
                            if selected {
                                Capsule()
                                    .fill(Theme.amber)
                                    .matchedGeometryEffect(id: "dock", in: dockNS)
                            }
                        }
                    )
                    .overlay(alignment: .topTrailing) {
                        if item == .log && tab != .log && logs.count > seenCount {
                            Circle()
                                .fill(logs.last?.level.color ?? Theme.amber)
                                .frame(width: 9, height: 9)
                                .offset(x: -6, y: 8)
                        }
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(item.title)
            }
        }
        .padding(6)
        .background(.ultraThinMaterial, in: Capsule())
        .overlay(Capsule().strokeBorder(Color.white.opacity(0.08), lineWidth: 1))
        .padding(.top, 6)
        .padding(.bottom, 8)
    }

    // MARK: Engine ve Transport işlemleri

    private func runTransportProbe() {
        let clsName = "KRWTransport"
        guard let rawCls = NSClassFromString(clsName) else {
            appendLog("KRWTransport sınıfı bulunamadı (transport.m target'ta değil).")
            return
        }
        let cls: AnyClass = rawCls
        let sharedSel = NSSelectorFromString("sharedTransport")
        guard (cls as AnyObject).responds(to: sharedSel),
              let method = class_getClassMethod(cls, sharedSel) else {
            appendLog("KRWTransport.sharedTransport() seçicisi doğrulanamadı.")
            return
        }

        typealias SharedTransportIMP = @convention(c) (AnyClass, Selector) -> AnyObject?
        let imp = method_getImplementation(method)
        let fn = unsafeBitCast(imp, to: SharedTransportIMP.self)

        let transport: AnyObject? = autoreleasepool {
            fn(cls, sharedSel)
        }

        guard let transport else {
            appendLog("KRWTransport.sharedTransport() nil döndürdü.")
            return
        }

        let path = transportModelPath.trimmed
        if path.isEmpty || !FileManager.default.fileExists(atPath: path) {
            appendLog("KRWTransport hazır (\(type(of: transport))); model dosyası bulunamadı (\(path.isEmpty ? "boş" : path)).")
            return
        }
        appendLog("KRWTransport doğrulandı (\(type(of: transport))); model yolu: \(path)")
    }

    private func appendLog(_ message: String) {
        logs.append(LogEntry(message))
        if logs.count > 2000 { logs.removeFirst(logs.count - 2000) }
        refreshMemory()
    }

    private func refreshMemory() {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
        let kerr: kern_return_t = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: 1) {
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
            }
        }
        if kerr == KERN_SUCCESS {
            memoryMB = UInt64(info.resident_size) / (1024 * 1024)
        } else {
            memoryMB = 0
        }
    }

    private func runChain() {
        guard !runner.isRunning else { return }
        phase = .running
        logs.removeAll()
        seenCount = 0
        let rawPath = bootstrapPath.trimmed
        let bootstrapArg: String? = rawPath.isEmpty ? nil : rawPath

        runner.start(
            bootstrapPath: bootstrapArg,
            onLog: { message in
                Task { @MainActor in
                    appendLog(message)
                }
            },
            onComplete: { succeeded in
                Task { @MainActor in
                    appendLog(succeeded ? "Durum: Başarılı" : "Durum: Hata ile durdu")
                    phase = succeeded ? .success : .failure
                    let generator = UINotificationFeedbackGenerator()
                    generator.notificationOccurred(succeeded ? .success : .error)
                }
            }
        )
    }

    private func installTweak() {
        var pid: Int32 = 0
        if installMode == .inject {
            guard let parsed = Int32(targetPidText.trimmed), parsed > 0 else {
                appendLog("Geçerli bir PID gir.")
                UINotificationFeedbackGenerator().notificationOccurred(.error)
                return
            }
            pid = parsed
        }

        guard let engine = engineInstance() else {
            appendLog("CoreEngine.shared() bulunamadı.")
            return
        }

        let dylib = dylibPath.trimmed
        let plist = plistPath.trimmed
        let plistArg: String? = plist.isEmpty ? nil : plist
        let ok: Bool = engine.installTweak(
            atPath: dylib,
            plistPath: plistArg,
            targetPid: pid
        )
        appendLog(ok ? "Tweak yüklendi: \(dylib)" : "Tweak yükleme başarısız.")
        UINotificationFeedbackGenerator().notificationOccurred(ok ? .success : .error)
    }

    private func removeTweak() {
        let name = tweakName.trimmed
        guard !name.isEmpty else { return }
        guard let engine = engineInstance() else {
            appendLog("CoreEngine.shared() bulunamadı.")
            return
        }
        let ok: Bool = engine.removeTweakNamed(name)
        appendLog(ok ? "Tweak kaldırıldı: \(name)" : "Tweak kaldırılamadı.")
        UINotificationFeedbackGenerator().notificationOccurred(ok ? .success : .error)
    }

    private func cleanupState() {
        runner.invalidateCurrentRun()
        engineInstance()?.shutdownAndCleanup()
        logs.removeAll()
        seenCount = 0
        phase = .idle
        refreshMemory()
        appendLog("Kaynaklar temizlendi.")
    }

    private func copyLogs() {
        let text = logs.map { "[\($0.timeString)] \($0.text)" }.joined(separator: "\n")
        UIPasteboard.general.string = text
        copied = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
    }

    private func hideKeyboard() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder),
                                        to: nil, from: nil, for: nil)
    }
}

// MARK: - Kadran: bellek footprint'i

struct DialView: View {
    let memoryMB: UInt64
    let ceilingMB: Double
    let isRunning: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    static let tickCount = 72

    private var fraction: Double { min(max(Double(memoryMB) / ceilingMB, 0), 1) }
    private var litCount: Int { Int((fraction * Double(Self.tickCount)).rounded()) }
    private var accent: Color { fraction > 0.85 ? Theme.coral : Theme.amber }

    var body: some View {
        Group {
            if isRunning && !reduceMotion {
                TimelineView(.periodic(from: Date(), by: 0.1)) { ctx in
                    gauge(sweep: Int(ctx.date.timeIntervalSinceReferenceDate / 0.1) % Self.tickCount)
                }
            } else {
                gauge(sweep: nil)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Anlık footprint")
        .accessibilityValue("\(memoryMB) megabayt")
    }

    private func gauge(sweep: Int?) -> some View {
        ZStack {
            ForEach(0..<Self.tickCount, id: \.self) { i in
                let major = i % 6 == 0
                Capsule()
                    .fill(tickColor(i, sweep: sweep))
                    .frame(width: major ? 4 : 3, height: major ? 24 : 15)
                    .frame(maxHeight: .infinity, alignment: .top)
                    .rotationEffect(.degrees(Double(i) / Double(Self.tickCount) * 360))
            }

            VStack(spacing: 0) {
                Text("\(memoryMB)")
                    .font(.system(size: 68, weight: .heavy, design: .rounded))
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.5)
                    .foregroundColor(Theme.text)
                Text("MB")
                    .font(.system(size: 18, weight: .semibold, design: .rounded))
                    .foregroundColor(accent)
                Text("Anlık footprint")
                    .font(.system(size: 13))
                    .foregroundColor(Theme.muted)
                    .padding(.top, 8)
            }
            .padding(.horizontal, 44)
        }
        .animation(.easeOut(duration: 0.4), value: memoryMB)
    }

    private func tickColor(_ i: Int, sweep: Int?) -> Color {
        let lit = i < litCount
        var color: Color = lit ? accent : Theme.panelHi
        if let s = sweep {
            let d = (s - i + Self.tickCount) % Self.tickCount
            if d < 10 {
                let fade = 1 - Double(d) * 0.08
                color = lit ? Theme.text.opacity(fade) : accent.opacity(0.75 * fade)
            }
        }
        return color
    }
}

// MARK: - Zincir halkaları: durum göstergesi

struct ChainView: View {
    let phase: ChainPhase

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private let count = 9

    var body: some View {
        Group {
            if phase == .running && !reduceMotion {
                TimelineView(.periodic(from: Date(), by: 0.16)) { ctx in
                    links(lit: Int(ctx.date.timeIntervalSinceReferenceDate / 0.16) % (count + 4))
                }
            } else {
                links(lit: nil)
            }
        }
        .animation(.spring(response: 0.5, dampingFraction: 0.6), value: phase)
        .accessibilityHidden(true)
    }

    private func color(_ i: Int, lit: Int?) -> Color {
        switch phase {
        case .success: return Theme.mint
        case .failure: return Theme.coral
        case .idle:    return Theme.muted.opacity(0.45)
        case .running:
            guard let lit = lit else { return Theme.amber }
            return abs(i - lit) <= 1 ? Theme.amber : Theme.muted.opacity(0.35)
        }
    }

    private func links(lit: Int?) -> some View {
        HStack(spacing: -7) {
            ForEach(0..<count, id: \.self) { i in
                let broken = phase == .failure && i == count / 2
                link(i, color: color(i, lit: lit))
                    .rotationEffect(.degrees(broken ? 26 : 0))
                    .offset(y: broken ? 6 : 0)
            }
        }
    }

    @ViewBuilder
    private func link(_ i: Int, color: Color) -> some View {
        if i % 2 == 0 {
            Capsule()
                .strokeBorder(color, lineWidth: 3)
                .frame(width: 38, height: 22)
        } else {
            Capsule()
                .fill(color)
                .frame(width: 22, height: 7)
        }
    }
}

// MARK: - Küçük bileşenler

struct Backdrop: View {
    let phase: ChainPhase

    private var glow: Color {
        switch phase {
        case .idle, .running: return Theme.amber
        case .success:        return Theme.mint
        case .failure:        return Theme.coral
        }
    }

    var body: some View {
        ZStack {
            Theme.ink
            RadialGradient(colors: [glow.opacity(0.14), .clear],
                           center: .top, startRadius: 0, endRadius: 440)
        }
        .animation(.easeInOut(duration: 0.8), value: phase)
    }
}

struct StatusChip: View {
    let phase: ChainPhase

    private var label: String {
        switch phase {
        case .idle:    return "Hazır"
        case .running: return "Çalışıyor"
        case .success: return "Başarılı"
        case .failure: return "Hata"
        }
    }

    private var tint: Color {
        switch phase {
        case .idle:    return Theme.muted
        case .running: return Theme.amber
        case .success: return Theme.mint
        case .failure: return Theme.coral
        }
    }

    var body: some View {
        HStack(spacing: 6) {
            Circle().fill(tint).frame(width: 8, height: 8)
            Text(label).font(.system(size: 13, weight: .semibold))
        }
        .foregroundColor(tint)
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(tint.opacity(0.14), in: Capsule())
        .animation(.easeInOut(duration: 0.25), value: phase)
    }
}

struct PathField: View {
    let title: String
    let icon: String
    let placeholder: String
    @Binding var text: String
    var keyboard: UIKeyboardType = .default
    var fill: Color = Theme.panel

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(Theme.muted)

            HStack(spacing: 10) {
                Image(systemName: icon)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(Theme.amber)
                    .frame(width: 20)

                TextField("", text: $text,
                          prompt: Text(placeholder).foregroundColor(Theme.muted.opacity(0.6)))
                    .font(.system(size: 14, design: .monospaced))
                    .foregroundColor(Theme.text)
                    .textInputAutocapitalization(.never)
                    .disableAutocorrection(true)
                    .keyboardType(keyboard)

                if !text.isEmpty {
                    Button { text = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundColor(Theme.muted.opacity(0.7))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Temizle")
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 13)
            .background(fill, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
    }
}

struct ModeSwitch: View {
    @Binding var mode: InstallMode
    @Namespace private var ns

    var body: some View {
        HStack(spacing: 0) {
            ForEach(InstallMode.allCases) { m in
                Button {
                    withAnimation(.spring(response: 0.3, dampingFraction: 0.85)) { mode = m }
                } label: {
                    Text(m.title)
                        .font(.system(size: 14, weight: .bold, design: .rounded))
                        .foregroundColor(mode == m ? Theme.ink : Theme.muted)
                        .frame(maxWidth: .infinity)
                        .frame(height: 38)
                        .background(
                            ZStack {
                                if mode == m {
                                    Capsule()
                                        .fill(Theme.amber)
                                        .matchedGeometryEffect(id: "modePill", in: ns)
                                }
                            }
                        )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(4)
        .background(Theme.ink.opacity(0.65), in: Capsule())
    }
}

// MARK: - Buton stilleri

struct FilledButtonStyle: ButtonStyle {
    var tint: Color = Theme.amber
    var dimsWhenDisabled: Bool = true

    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 16, weight: .bold, design: .rounded))
            .foregroundColor(Theme.ink)
            .frame(maxWidth: .infinity)
            .frame(height: 50)
            .background(
                RoundedRectangle(cornerRadius: 15, style: .continuous)
                    .fill(tint.opacity(isEnabled || !dimsWhenDisabled ? 1.0 : 0.45))
            )
            .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
            .animation(.easeOut(duration: 0.15), value: configuration.isPressed)
    }
}

struct OutlineButtonStyle: ButtonStyle {
    var tint: Color = Theme.amber
    var height: CGFloat = 50

    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 15, weight: .bold, design: .rounded))
            .foregroundColor(tint.opacity(isEnabled ? 1.0 : 0.45))
            .frame(maxWidth: .infinity)
            .frame(height: height)
            .background(
                RoundedRectangle(cornerRadius: 15, style: .continuous)
                    .fill(tint.opacity(0.1))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 15, style: .continuous)
                    .strokeBorder(tint.opacity(isEnabled ? 0.45 : 0.2), lineWidth: 1.5)
            )
            .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
            .animation(.easeOut(duration: 0.15), value: configuration.isPressed)
    }
}
