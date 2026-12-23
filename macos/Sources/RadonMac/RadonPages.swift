import AppKit
import Charts
import CoreImage.CIFilterBuiltins
import SwiftUI

struct RoutesPage: View {
    @ObservedObject var model: RadonModel
    @RadonState private var adding = false
    @RadonState private var input = ""
    @RadonState private var appSearch = ""
    var body: some View {
        Panel {
            CardTitle(title: "Multi-Hop", icon: "point.3.connected.trianglepath.dotted")
            Toggle("WARP → прокси", isOn: $model.preferences.multiHop)
                .toggleStyle(.switch).disabled(model.phase != .idle)
            Text("Multi-Hop доступен через локальный SOCKS5 с паролем. Системный SOCKS без авторизации отключён.")
                .foregroundStyle(Paint.muted)
            if let local = model.localProxy {
                Credentials(uri: local, copy: model.copy)
            }
        }
        appRouting
        Panel {
            HStack {
                CardTitle(title: "Профили прокси", icon: "link")
                Spacer()
                Button("Добавить", systemImage: "plus") { adding = true }.disabled(model.phase != .idle)
            }
            if model.profiles.isEmpty {
                Text("Добавьте ссылку ss:// или vless:// с TLS.").foregroundStyle(Paint.muted)
            }
            ForEach(model.profiles) { profile in
                Divider()
                HStack(spacing: 12) {
                    Button {
                        model.preferences.activeProxy = profile.id
                    } label: {
                        Image(systemName: model.preferences.activeProxy == profile.id ? "largecircle.fill.circle" : "circle")
                            .foregroundStyle(model.preferences.activeProxy == profile.id ? Paint.accent : Paint.muted)
                    }.buttonStyle(.plain)
                        .accessibilityLabel("Выбрать \(profile.title)")
                        .disabled(model.phase != .idle)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(profile.title).fontWeight(.medium)
                        Text("\(profile.kind) · \(profile.host):\(profile.port)").font(.caption).foregroundStyle(Paint.muted)
                    }
                    Spacer()
                    Text("Проверяется при подключении").font(.caption).foregroundStyle(Paint.muted)
                    Button("Удалить", systemImage: "trash", role: .destructive) { model.removeProxy(profile) }
                        .labelStyle(.iconOnly).disabled(model.phase != .idle)
                }
            }
        }
        .sheet(isPresented: $adding) {
            VStack(alignment: .leading, spacing: 15) {
                Text("Добавить прокси").font(.title2.bold())
                SecureField("ss:// или vless:// с TLS", text: $input).textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                HStack {
                    Spacer()
                    Button("Отмена", role: .cancel) { input = ""; adding = false }
                    Button("Сохранить") {
                        Task { if await model.addProxy(input) { input = ""; adding = false } }
                    }.keyboardShortcut(.defaultAction).disabled(input.isEmpty)
                }
            }.padding(24).frame(width: 500)
        }
    }

    private var appRouting: some View {
        Panel {
            HStack {
                CardTitle(title: "Приложения", icon: "square.grid.2x2")
                Spacer()
                Button("Обновить", systemImage: "arrow.clockwise") { model.reloadApps() }
            }
            Text(appRoutingHint)
                .foregroundStyle(Paint.muted)
            TextField("Поиск приложения", text: $appSearch).textFieldStyle(.roundedBorder)
            if model.apps.isEmpty {
                Text("Приложения не найдены").foregroundStyle(Paint.muted)
            }
            ForEach(filteredApps) { app in
                Divider()
                HStack(spacing: 11) {
                    if let icon = app.icon {
                        Image(nsImage: icon).resizable().frame(width: 27, height: 27)
                    } else {
                        Image(systemName: "app").frame(width: 27, height: 27).foregroundStyle(Paint.muted)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(app.name).fontWeight(.medium)
                        Text(app.detail).font(.caption).foregroundStyle(Paint.muted).lineLimit(1)
                    }
                    Spacer()
                    Picker("Маршрут \(app.name)", selection: Binding(
                        get: { model.route(for: app) },
                        set: { model.setRoute($0, for: app) }
                    )) {
                        ForEach(AppRoute.allCases) { Text($0.title).tag($0) }
                    }
                    .labelsHidden().frame(width: 160)
                    if model.route(for: app) == .proxy && !(model.proxyEnabled && model.proxy != nil) {
                        Text("прокси выкл.").font(.caption2).foregroundStyle(Paint.muted)
                    }
                    Button(model.route(for: app) == .proxy || (model.route(for: app) == .warp && model.preferences.transport == .masque) ? "Копировать SOCKS5" : "Запустить") { model.launchApp(app) }
                        .disabled(!model.canLaunchApp(app))
                }
            }
        }
        .onAppear { model.loadApps() }
    }

    private var filteredApps: [InstalledApp] {
        let query = appSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return model.apps }
        return model.apps.filter { ($0.name + " " + $0.detail).lowercased().contains(query) }
    }

    private var appRoutingHint: String {
        if model.preferences.transport == .masque {
            return "MASQUE не является системным VPN. Для WARP и Multi-Hop скопируйте SOCKS5 и настройте его вручную. Без этого трафик приложения пойдёт напрямую. Маршрут «Вне VPN» запускает приложение без прокси."
        }
        return "WireGuard и AmneziaWG работают системно. Для второго узла укажите в приложении SOCKS5 с паролем. Запуск с секретами в переменных окружения отключён."
    }
}

struct DNSPage: View {
    @ObservedObject var model: RadonModel
    var body: some View {
        Panel {
            CardTitle(title: "Резолвер Radon", icon: "shield")
            Text("Выбранный DNS применяется при следующем подключении. Для провайдеров без фиксированного IP, включая DNS для ИИ, IPv4-адрес определяется через системный резолвер и передаётся проверке DoT/DoH и туннелю.")
                .foregroundStyle(Paint.muted)
        }
        group("Стандартные", ai: false)
        group("Для доступа к ИИ-сервисам", ai: true)
    }

    private func group(_ title: String, ai: Bool) -> some View {
        Panel {
            CardTitle(title: title, icon: ai ? "sparkles" : "network")
            ForEach(DNSProvider.all.filter { $0.ai == ai }) { provider in
                Divider()
                HStack(spacing: 11) {
                    Button {
                        model.preferences.dns = provider.id
                    } label: {
                        Image(systemName: model.dns.id == provider.id ? "largecircle.fill.circle" : "circle")
                            .foregroundStyle(model.dns.id == provider.id ? Paint.accent : Paint.muted)
                    }.buttonStyle(.plain).accessibilityLabel("Выбрать \(provider.name)").disabled(model.phase != .idle)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(provider.name).fontWeight(.medium)
                        Text(provider.host).font(.caption).foregroundStyle(Paint.muted)
                    }
                    Spacer()
                    if let result = model.dnsChecks[provider.id] {
                        Text(result).foregroundStyle(result.hasPrefix("Do") ? Paint.accent : Paint.muted)
                    }
                    Button("Проверить") { model.probeDNS(provider) }.disabled(!model.canProbeDNS || model.dnsChecks[provider.id] == "Проверяем…")
                }
            }
        }
    }
}

struct StatsPage: View {
    @ObservedObject var model: RadonModel
    var body: some View {
        Panel {
            CardTitle(title: "Трафик за последнюю минуту", icon: "chart.xyaxis.line")
            Chart {
                ForEach(model.traffic) { item in
                    LineMark(x: .value("Time", item.time), y: .value("Download", item.download), series: .value("Type", "down"))
                        .foregroundStyle(Paint.accent)
                    LineMark(x: .value("Time", item.time), y: .value("Upload", item.upload), series: .value("Type", "up"))
                        .foregroundStyle(Paint.upload)
                }
            }
            .chartXAxis(.hidden)
            .frame(height: 195)
            .overlay {
                if model.traffic.isEmpty { Text("Данные появятся после подключения").foregroundStyle(Paint.muted) }
            }
            HStack(spacing: 25) {
                volume("Получено", icon: "arrow.down", value: model.downloaded, tint: Paint.accent)
                volume("Отправлено", icon: "arrow.up", value: model.uploaded, tint: Paint.upload)
                Spacer()
                VStack(alignment: .leading, spacing: 4) {
                    Text("Время сессии").foregroundStyle(Paint.muted)
                    Text(model.uptime).font(.title3.bold().monospacedDigit())
                }
            }
        }
    }

    private func volume(_ title: String, icon: String, value: UInt64, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: icon).foregroundStyle(tint)
            Text(ByteCountFormatter.string(fromByteCount: Int64(clamping: value), countStyle: .file))
                .font(.title3.bold().monospacedDigit())
        }
    }
}

struct DiagnosticsPage: View {
    @ObservedObject var model: RadonModel
    @RadonState private var confirmOrphans = false
    var body: some View {
        Panel {
            HStack {
                CardTitle(title: "Журнал", icon: "terminal")
                Spacer()
                Button("Копировать", systemImage: "doc.on.doc") { model.copy(model.journal) }.disabled(model.entries.isEmpty)
                Button("Очистить") { model.clearLog() }.disabled(model.entries.isEmpty)
            }
            ScrollView {
                Text(model.entries.isEmpty ? "Здесь появятся события подключения." : model.journal)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(11)
                    .id("end")
            }
            .defaultScrollAnchor(.bottom)
            .frame(height: 240)
            .background(Paint.canvas, in: RoundedRectangle(cornerRadius: 9))
        }
        if !model.orphans.isEmpty {
            Panel {
                CardTitle(title: "Оставшиеся туннели Radon", icon: "exclamationmark.triangle")
                Text(model.orphans.map(\.name).joined(separator: ", "))
                    .font(.caption.monospaced()).foregroundStyle(Paint.muted).textSelection(.enabled)
                Button("Остановить оставшиеся туннели…") { confirmOrphans = true }
                    .disabled(model.phase != .idle)
                    .confirmationDialog("Остановить оставшиеся туннели Radon?", isPresented: $confirmOrphans) {
                        Button("Остановить", role: .destructive) { model.stopOrphanTunnels() }
                    } message: {
                        Text("Будут остановлены только туннели Radon из списка. Если помощник Radon не установлен, macOS запросит права администратора.")
                    }
            }
        }
        Panel {
            CardTitle(title: "Текущий маршрут", icon: "network")
            LabeledContent("Состояние", value: model.phase.rawValue)
            LabeledContent("Интерфейс", value: model.interface ?? (model.localWarp != nil ? "Локальный SOCKS5" : "—"))
            LabeledContent("Эндпоинт", value: model.shownEndpoint?.address ?? "—")
            LabeledContent("Транспорт", value: model.preferences.transport.title)
            LabeledContent("MTU", value: model.mtuText)
            LabeledContent("Система", value: ProcessInfo.processInfo.operatingSystemVersionString)
            HStack {
                Button("Проверить выходной IP") { model.inspectExit() }.disabled(!model.toolsReady || model.exitChecking)
                if model.exitChecking { ProgressView().controlSize(.small) }
            }
            ExitResults(model: model)
        }
    }
}

private struct ExitResults: View {
    @ObservedObject var model: RadonModel
    var body: some View {
        ForEach(model.measured) { route in
            Divider()
            Text(route.route == "proxy" ? "WARP → прокси" : "WARP").fontWeight(.semibold)
            family("IPv4", route.v4)
            family("IPv6", route.v6)
        }
    }
    private func family(_ label: String, _ result: ExitRoute.Result) -> some View {
        HStack {
            Text(label).font(.caption.monospaced()).foregroundStyle(Paint.muted)
            if let ip = result.ip {
                Text(ip).monospaced().textSelection(.enabled)
                Spacer()
                Text([result.countryName, "HTTPS \(result.ms) мс"].compactMap { $0 }.joined(separator: "  ·  "))
                    .foregroundStyle(Paint.accent)
            } else {
                Text(result.status == "disabled" ? "Multi-Hop выключен" :
                     result.status == "unavailable" ? "Без IPv6" : "HTTPS не подтвердился").foregroundStyle(Paint.muted)
            }
        }
    }
}

struct ToolsPage: View {
    @ObservedObject var model: RadonModel
    @RadonState private var tool = "Telegram"
    var body: some View {
        Picker("Инструмент", selection: $tool) {
            ForEach(["Telegram", "Выходной IP", "Сравнение DNS", "Раздать WARP"], id: \.self) { Text($0) }
        }.pickerStyle(.segmented).labelsHidden()
        switch tool {
        case "Выходной IP":
            Panel {
                CardTitle(title: "Проверка выходного IP", icon: "globe.europe.africa")
                if !model.toolsReady { Text("Подключите WARP, чтобы проверить маршруты.").foregroundStyle(Paint.muted) }
                Button(model.exitChecking ? "Проверяем…" : "Проверить") { model.inspectExit() }
                    .buttonStyle(AccentButton()).disabled(!model.toolsReady || model.exitChecking)
                ExitResults(model: model)
            }
        case "Сравнение DNS": dnsComparison
        case "Раздать WARP":
            Panel {
                CardTitle(title: "Раздать WARP по Wi-Fi", icon: "wifi")
                Text("TCP через WARP для устройств в текущей подсети Wi-Fi. При смене сети прокси закрывается.")
                    .foregroundStyle(Paint.muted)
                Button(model.shareAddress == nil ? "Запустить SOCKS5" : "Остановить SOCKS5") { model.share() }
                    .buttonStyle(AccentButton()).disabled(!model.toolsReady || model.sharePending)
                if let share = model.shareAddress { Credentials(uri: share, copy: model.copy, allowQR: true) }
            }
        default: telegram
        }
    }

    private var telegram: some View {
        Group {
            Panel {
                CardTitle(title: "Прокси Telegram", icon: "paperplane")
                HStack {
                    Text("127.0.0.1:\(model.preferences.telegramPort)").monospaced()
                    Text(model.telegramRunning ? "Включён" : "Выключен")
                        .foregroundStyle(model.telegramRunning ? Paint.accent : Paint.muted)
                    Spacer()
                    Button(model.telegramRunning ? "Остановить" : "Запустить") { model.toggleTelegram() }
                        .buttonStyle(AccentButton()).disabled(model.telegramBusy)
                }
                if !model.telegramRoute.isEmpty { Text("Маршрут DC\(model.telegramRoute)").foregroundStyle(Paint.muted) }
                HStack {
                    Button("Добавить в Telegram", systemImage: "paperplane") { model.telegramLink(open: true) }
                        .disabled(!model.telegramRunning)
                    Button("Скопировать ссылку") { model.telegramLink(open: false) }
                        .disabled(model.telegramBusy || !model.telegramRunning)
                }
            }
            Panel {
                CardTitle(title: "Маршрут Telegram", icon: "point.3.connected.trianglepath.dotted")
                Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 9) {
                    GridRow {
                        Text("Локальный порт")
                        TextField("1443", value: $model.preferences.telegramPort, format: .number.grouping(.never))
                            .textFieldStyle(.roundedBorder)
                    }
                    GridRow { Text("Прямой DC2"); TextField("Авто", text: $model.preferences.telegramDC2).textFieldStyle(.roundedBorder) }
                    GridRow { Text("Прямой DC4"); TextField("Авто", text: $model.preferences.telegramDC4).textFieldStyle(.roundedBorder) }
                    GridRow { Text("Домен CDN"); TextField("Свой домен", text: $model.preferences.telegramDomain).textFieldStyle(.roundedBorder) }
                }
                Toggle("Cloudflare CDN", isOn: $model.preferences.telegramCDN).toggleStyle(.switch)
                Text("CDN работает только через WSS (TLS) на вашем домене.")
                Toggle("Сначала CDN для медиа", isOn: $model.preferences.telegramMedia).disabled(!model.preferences.telegramCDN)
            }.disabled(model.telegramRunning || model.telegramBusy)
        }
    }

    private var dnsComparison: some View {
        Group {
            Panel {
                CardTitle(title: "Сравнение DNS", icon: "text.magnifyingglass")
                Text("\(model.dns.name) · эталон Cloudflare 1.1.1.1").foregroundStyle(Paint.muted)
                HStack {
                    TextField("example.com", text: $model.domain).textFieldStyle(.roundedBorder)
                        .onSubmit { if !model.comparingDNS { model.compareDNS() } }
                    Button(model.comparingDNS ? "Проверяем…" : "Сравнить") { model.compareDNS() }
                        .buttonStyle(AccentButton()).disabled(!model.canProbeDNS || model.comparingDNS)
                }
            }
            if let result = model.dnsComparison {
                resolver(model.dnsComparisonName, result.selected)
                resolver("Cloudflare · эталон", result.reference)
            }
        }
    }

    private func resolver(_ name: String, _ result: DNSComparison.Resolver) -> some View {
        Panel {
            CardTitle(title: name, icon: "shield")
            records("A", result.A)
            records("AAAA", result.AAAA)
        }
    }

    private func records(_ kind: String, _ value: DNSComparison.Records) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("\(kind) · \(value.status.replacingOccurrences(of: "RCode", with: "")) · \(value.ms) мс").foregroundStyle(Paint.muted)
            ForEach(value.records ?? [], id: \.self) { Text($0).monospaced().textSelection(.enabled) }
        }
    }
}

struct Credentials: View {
    let uri: String
    let copy: (String) -> Void
    var allowQR = false
    @RadonState private var showQR = false
    @RadonState private var reveal = false

    var body: some View {
        let url = URLComponents(string: uri)
        VStack(alignment: .leading, spacing: 7) {
            Text("\(url?.host ?? "127.0.0.1"):\(url?.port ?? 0)").foregroundStyle(Paint.accent)
            if reveal { Text("radon · \(url?.password ?? "")").font(.caption) }
            Button(reveal ? "Скрыть пароль" : "Показать пароль") { reveal.toggle() }
        }.monospaced()
        HStack {
            Button("Скопировать SOCKS5", systemImage: "doc.on.doc") { copy(uri) }
            if allowQR { Button("QR-код", systemImage: "qrcode") { showQR = true } }
        }
        .sheet(isPresented: $showQR) {
            VStack(spacing: 14) {
                Text("Настройка SOCKS5").font(.headline)
                if let image = Self.qr(uri) {
                    Image(nsImage: image).interpolation(.none).resizable().frame(width: 232, height: 232)
                        .padding(8).background(Color.white)
                }
                Button("Закрыть") { showQR = false }
            }.padding(21).frame(minWidth: 295)
        }
    }

    private static func qr(_ value: String) -> NSImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(value.utf8)
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let pixels = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return NSImage(cgImage: pixels, size: output.extent.size)
    }
}

struct SettingsPage: View {
    @ObservedObject var model: RadonModel
    @RadonState private var confirmHelper = false
    var body: some View {
        Panel {
            CardTitle(title: "Звуки Radon", icon: "speaker.wave.2")
            Toggle("Звук соединения и ошибки", isOn: $model.preferences.connectionSounds)
                .toggleStyle(.switch)
                .onChange(of: model.preferences.connectionSounds) { _, enabled in
                    if !enabled { RadonSound.stop() }
                }
        }
        Panel {
            CardTitle(title: "Профили WARP", icon: "person.crop.circle")
            Text(model.availableProfiles.isEmpty ? "Профиль создаётся при первом поиске." : model.availableProfiles)
                .foregroundStyle(Paint.muted)
            HStack {
                Button("Зарегистрировать") { model.register() }.disabled(model.phase != .idle)
                Button("Импорт JSON…") { model.importProfile() }.disabled(model.phase != .idle)
                Button("Импорт старого профиля") { model.importProfile(legacy: true) }.disabled(model.phase != .idle)
            }
            HStack {
                Button("Экспорт JSON…") { model.exportProfile(config: false) }.disabled(!model.hasWG && !model.hasMasque)
                Button("Экспорт .conf…") { model.exportProfile(config: true) }
                    .disabled(model.shownEndpoint == nil || model.preferences.transport == .masque)
            }
        }
        Panel {
            CardTitle(title: "Помощник без пароля", icon: "lock.shield")
            HStack(spacing: 9) {
                Image(systemName: model.helperReady ? "checkmark.seal.fill" : "seal")
                    .foregroundStyle(model.helperReady ? Paint.accent : Paint.muted)
                Text(model.helperReady ? "Установлен · включение и выключение VPN проходят без пароля"
                                       : "Требуется установка или обновление · MASQUE работает без него")
                    .foregroundStyle(Paint.muted)
            }
            Text("Помощник устанавливается один раз и работает как системная служба. Только подписанная сборка Radon может управлять туннелем. После обновления приложения помощника нужно обновить.")
                .font(.caption).foregroundStyle(Paint.muted)
            HStack {
                if model.helperBusy {
                    ProgressView().controlSize(.small)
                }
                if model.helperReady {
                    Button("Удалить помощник…", role: .destructive) { confirmHelper = true }
                        .disabled(model.phase != .idle)
                } else {
                    Button("Установить / обновить…") { model.installHelper() }
                        .disabled(model.phase != .idle || model.helperBusy)
                }
            }
            .confirmationDialog("Удалить помощник Radon?", isPresented: $confirmHelper) {
                Button("Удалить", role: .destructive) { model.removeHelper() }
            } message: {
                Text("Без помощника WireGuard и AmneziaWG недоступны. MASQUE работает без него.")
            }
            .onAppear { Task { await model.refreshHelper() } }
        }
        if let route = model.localWarp {
            Panel {
                CardTitle(title: "MASQUE · локальный SOCKS5", icon: "square.3.layers.3d")
                Credentials(uri: route, copy: model.copy)
            }
        }
        if let route = model.localProxy {
            Panel {
                CardTitle(title: "WARP с прокси · локальный SOCKS5", icon: "arrow.triangle.branch")
                Credentials(uri: route, copy: model.copy)
            }
        }
    }


}
