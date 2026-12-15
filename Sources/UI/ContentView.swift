import SwiftUI

struct ContentView: View {
    @State private var logs: [String] = []
    @State private var isRunning: Bool = false
    @State private var bootstrapPath: String = "/var/mobile/Media/Downloads/bootstrap.tar"
    @State private var dylibPath: String = "/var/mobile/Media/Downloads/tweak.dylib"
    @State private var plistPath: String = "/var/mobile/Media/Downloads/tweak.plist"
    @State private var targetPidText: String = "0"
    @State private var tweakName: String = "tweak"
    @State private var memoryMB: UInt64 = 0

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Zincir ve Bootstrap")) {
                    TextField("Bootstrap Arşiv Yolu (.tar)", text: $bootstrapPath)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    HStack {
                        Button(action: runChain) {
                            HStack {
                                if isRunning {
                                    ProgressView()
                                }
                                Text(isRunning ? "Çalışıyor..." : "Zinciri Başlat")
                            }
                        }
                        .disabled(isRunning)

                        Spacer()

                        Button("Temizle", role: .destructive) {
                            cleanupState()
                        }
                        .disabled(isRunning)
                    }

                    HStack {
                        Text("Anlık Footprint")
                        Spacer()
                        Text("\(memoryMB) MB")
                            .foregroundColor(.secondary)
                    }
                }

                Section(header: Text("Tweak Yönetimi")) {
                    TextField("Dylib Yolu", text: $dylibPath)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    TextField("Filter Plist Yolu (Opsiyonel)", text: $plistPath)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    TextField("Hedef PID (0 = Sadece Kur)", text: $targetPidText)
                        .keyboardType(.numberPad)

                    Button("Tweak Yükle") {
                        installTweak()
                    }
                    .disabled(isRunning)

                    HStack {
                        TextField("Kaldırılacak Tweak Adı", text: $tweakName)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()

                        Button("Kaldır", role: .destructive) {
                            removeTweak()
                        }
                        .disabled(isRunning)
                    }
                }

                Section(header: Text("Log Çıktısı")) {
                    if logs.isEmpty {
                        Text("Henüz kayıt yok.")
                            .foregroundColor(.secondary)
                    } else {
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 6) {
                                ForEach(Array(logs.enumerated()), id: \.offset) { _, line in
                                    Text(line)
                                        .font(.system(.footnote, design: .monospaced))
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                            }
                        }
                        .frame(minHeight: 180, maxHeight: 260)
                    }
                }
            }
            .navigationTitle("iOS Research Interface")
        }
        .onAppear {
            refreshMemory()
        }
    }

    private func appendLog(_ message: String) {
        logs.append(message)
        refreshMemory()
    }

    private func refreshMemory() {
        memoryMB = po_get_resident_memory_bytes() / (1024 * 1024)
    }

    private func runChain() {
        isRunning = true
        logs.removeAll()
        let pathArg = bootstrapPath.trimmingCharacters(in: .whitespacesAndNewlines)

        DispatchQueue.global(qos: .userInitiated).async {
            let ok = CoreEngine.shared().runFullChain(
                withBootstrapPath: pathArg.isEmpty ? nil : pathArg,
                entitlements: nil
            ) { msg in
                if let msg = msg {
                    appendLog(msg)
                }
            }

            DispatchQueue.main.async {
                appendLog(ok ? "Durum: Başarılı" : "Durum: Hata ile durdu")
                refreshMemory()
                isRunning = false
            }
        }
    }

    private func installTweak() {
        let pid = Int32(targetPidText.trimmingCharacters(in: .whitespaces)) ?? 0
        let ok = CoreEngine.shared().installTweak(
            atPath: dylibPath,
            plistPath: plistPath.isEmpty ? nil : plistPath,
            targetPid: pid
        )
        appendLog(ok ? "Tweak yüklendi: \(dylibPath)" : "Tweak yükleme başarısız.")
    }

    private func removeTweak() {
        let ok = CoreEngine.shared().removeTweakNamed(tweakName)
        appendLog(ok ? "Tweak kaldırıldı: \(tweakName)" : "Tweak kaldırılamadı.")
    }

    private func cleanupState() {
        CoreEngine.shared().shutdownAndCleanup()
        logs.removeAll()
        refreshMemory()
        appendLog("Kaynaklar temizlendi.")
    }
}