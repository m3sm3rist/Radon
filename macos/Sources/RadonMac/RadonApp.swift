import AppKit
import Charts
import CoreImage.CIFilterBuiltins
import SwiftUI

// Use the property wrapper on SDKs whose SwiftUI macros require full Xcode.
typealias RadonState<Value> = SwiftUI.State<Value>

enum Paint {
    static let canvas = Color(red: 0.058, green: 0.071, blue: 0.067)
    static let card = Color(red: 0.108, green: 0.127, blue: 0.119)
    static let border = Color.white.opacity(0.10)
    static let accent = Color(red: 0.53, green: 0.94, blue: 0.61)
    static let muted = Color(red: 0.65, green: 0.70, blue: 0.68)
    static let upload = Color(red: 0.76, green: 0.72, blue: 0.98)
}

private enum MenuIconTone {
    case idle, connected, failed

    var nsColor: NSColor {
        switch self {
        case .idle: NSColor(srgbRed: 0.95, green: 0.96, blue: 0.95, alpha: 0.96)
        case .connected: NSColor(srgbRed: 0.56, green: 0.91, blue: 0.65, alpha: 1.0)
        case .failed: NSColor(srgbRed: 0.95, green: 0.57, blue: 0.57, alpha: 1.0)
        }
    }

    var swiftUIColor: Color { Color(nsColor: nsColor) }
}

private let radonBaseMark: NSImage? = {
    guard let url = Bundle.main.url(forResource: "RadonMenu", withExtension: "png"),
          let image = NSImage(contentsOf: url) else { return nil }
    image.size = NSSize(width: 17, height: 17)
    return image
}()

private func tintedMenuMark(_ tone: MenuIconTone) -> NSImage? {
    guard let base = radonBaseMark else { return nil }
    let size = NSSize(width: 17, height: 17)
    let tinted = NSImage(size: size, flipped: false) { rect in
        base.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1.0)
        tone.nsColor.setFill()
        rect.fill(using: .sourceAtop)
        return true
    }
    tinted.isTemplate = false
    return tinted
}

private let radonIdleMark = tintedMenuMark(.idle)
private let radonConnectedMark = tintedMenuMark(.connected)
private let radonFailedMark = tintedMenuMark(.failed)

final class RadonAppDelegate: NSObject, NSApplicationDelegate {
    static weak var model: RadonModel?

    func applicationWillTerminate(_ notification: Notification) {
        Self.model?.prepareForTermination()
    }
}

@main
struct RadonApp: App {
    @NSApplicationDelegateAdaptor(RadonAppDelegate.self) private var appDelegate
    @StateObject private var model = RadonModel()

    init() { signal(SIGPIPE, SIG_IGN) }

    var body: some Scene {
        Window("Radon", id: "main") {
            RadonWindow(model: model)
                .frame(minWidth: 820, minHeight: 580)
                .preferredColorScheme(.dark)
                .tint(Paint.accent)
        }
        .defaultSize(width: 1080, height: 740)
        .windowToolbarStyle(.unified)
        .commands {
            SidebarCommands()
            CommandMenu("Соединение") {
                Button(model.connected ? "Отключить" : "Подключить") { model.power() }
                    .keyboardShortcut(.return, modifiers: [.command, .shift])
                    .disabled(model.busy)
                Button("Поиск эндпоинтов") { model.searchEndpoints() }
                    .keyboardShortcut("r", modifiers: .command)
                    .disabled(model.phase != .idle)
            }
        }

        Settings {
            ScrollView { SettingsPage(model: model).padding(24) }
                .frame(width: 540, height: 460)
                .background(Paint.canvas)
                .preferredColorScheme(.dark)
                .tint(Paint.accent)
        }

        MenuBarExtra {
            MenuPanel(model: model)
        } label: {
            let tone: MenuIconTone = model.connectionFailed ? .failed : model.connected ? .connected : .idle
            let mark: NSImage? = switch tone {
            case .connected: radonConnectedMark
            case .failed: radonFailedMark
            case .idle: radonIdleMark
            }
            if let mark {
                Image(nsImage: mark)
                    .renderingMode(.original)
                    .accessibilityLabel("Radon: " + (model.connectionFailed ? "Ошибка соединения" : model.phase.rawValue))
            } else {
                Image(systemName: "shield.lefthalf")
                    .foregroundStyle(tone.swiftUIColor)
                    .accessibilityLabel("Radon: " + (model.connectionFailed ? "Ошибка соединения" : model.phase.rawValue))
            }
        }
    }
}

private struct MenuPanel: View {
    @Environment(\.openWindow) private var open
    @ObservedObject var model: RadonModel
    var body: some View {
        Text(model.phase.rawValue)
        Button("Открыть Radon") {
            open(id: "main")
            NSApp.activate()
        }
        Divider()
        Button(model.connected ? "Отключить" : "Подключить") { model.power() }.disabled(model.busy)
        if let route = model.localProxy ?? model.localWarp {
            Button("Скопировать SOCKS5") { model.copy(route) }
        }
        Button("Завершить Radon") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }
}

enum Page: String, CaseIterable, Identifiable {
    case overview = "Главная"
    case endpoints = "Эндпоинты"
    case routes = "Маршрутизация"
    case dns = "DNS"
    case stats = "Статистика"
    case diagnostics = "Диагностика"
    case tools = "Инструменты"
    case settings = "Настройки"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .overview: "house"
        case .endpoints: "dot.radiowaves.left.and.right"
        case .routes: "point.3.connected.trianglepath.dotted"
        case .dns: "shield"
        case .stats: "chart.xyaxis.line"
        case .diagnostics: "waveform.path.ecg"
        case .tools: "wrench.and.screwdriver"
        case .settings: "gearshape"
        }
    }
}

private struct RadonWindow: View {
    @ObservedObject var model: RadonModel
    @RadonState private var page: Page? = .overview

    var body: some View {
        NavigationSplitView {
            List(selection: $page) {
                Section("Подключение") {
                    ForEach([Page.overview, .endpoints, .routes, .dns]) { item($0) }
                }
                Section("Radon") {
                    ForEach([Page.stats, .diagnostics, .tools, .settings]) { item($0) }
                }
            }
            .listStyle(.sidebar)
            .safeAreaInset(edge: .bottom) {
                HStack(spacing: 8) {
                    StatusDot(active: model.connected)
                    Text(model.phase.rawValue).font(.caption).lineLimit(1)
                    Spacer()
                }
                .foregroundStyle(Paint.muted)
                .padding(.horizontal, 18)
                .padding(.vertical, 12)
            }
            .navigationSplitViewColumnWidth(min: 186, ideal: 214, max: 270)
        } detail: {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text((page ?? .overview).rawValue)
                        .font(.system(size: 28, weight: .semibold)).accessibilityAddTraits(.isHeader)
                    switch page ?? .overview {
                    case .overview: Overview(model: model) { page = $0 }
                    case .endpoints: EndpointsPage(model: model)
                    case .routes: RoutesPage(model: model)
                    case .dns: DNSPage(model: model)
                    case .stats: StatsPage(model: model)
                    case .diagnostics: DiagnosticsPage(model: model)
                    case .tools: ToolsPage(model: model)
                    case .settings: SettingsPage(model: model)
                    }
                }
                .padding(.horizontal, 29)
                .padding(.vertical, 25)
                .frame(maxWidth: 1100, alignment: .leading)
                .frame(maxWidth: .infinity)
                .id(page)
            }
            .background(Paint.canvas)
            .navigationTitle("Radon")
        }
        .navigationSplitViewStyle(.balanced)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { model.power() } label: {
                    Label(model.connected ? "Отключить" : "Подключить", systemImage: "power")
                }
                .disabled(model.busy)
            }
        }
        .alert("Radon", isPresented: Binding(get: { model.message != nil }, set: { if !$0 { model.message = nil } })) {
            Button("Закрыть", role: .cancel) { model.message = nil }
        } message: { Text(model.message ?? "") }
    }

    private func item(_ page: Page) -> some View {
        Label(page.rawValue, systemImage: page.symbol).tag(page)
    }
}

struct Panel<Content: View>: View {
    var padding: CGFloat = 17
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 12) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(padding)
            .background(Paint.card, in: RoundedRectangle(cornerRadius: 18))
            .overlay { RoundedRectangle(cornerRadius: 18).strokeBorder(Paint.border) }
    }
}

struct CardTitle: View {
    let title: String
    let icon: String
    var body: some View {
        Label(title, systemImage: icon)
            .font(.system(size: 15, weight: .semibold))
            .labelStyle(.titleAndIcon)
            .accessibilityAddTraits(.isHeader)
    }
}

private struct StatusDot: View {
    let active: Bool
    var body: some View {
        Circle().fill(active ? Paint.accent : Paint.muted.opacity(0.45)).frame(width: 7, height: 7)
    }
}

struct AccentButton: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Paint.accent)
            .padding(.horizontal, 13).padding(.vertical, 7)
            .background(Paint.accent.opacity(configuration.isPressed ? 0.22 : 0.12), in: RoundedRectangle(cornerRadius: 8))
            .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(Paint.accent.opacity(0.25)) }
    }
}

private struct Overview: View {
    @ObservedObject var model: RadonModel
    let navigate: (Page) -> Void

    var body: some View {
        Hero(model: model)
        if model.busy {
            Panel {
                HStack {
                    Label(model.phase.rawValue, systemImage: "circle.dotted.circle.fill")
                    Spacer()
                    ProgressView().controlSize(.small)
                }.foregroundStyle(Paint.accent)
            }
        }
        if let hint = model.statusHint {
            Panel { Label(hint, systemImage: "info.circle").foregroundStyle(Paint.muted) }
        }
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 14) { quick.frame(minWidth: 300); scan.frame(minWidth: 250) }
            VStack(spacing: 14) { quick; scan }
        }
        if model.preferences.transport == .awg {
            Panel {
                HStack {
                    CardTitle(title: "Пресеты AmneziaWG", icon: "shield.lefthalf.filled")
                    Spacer()
                    Button("Сравнить") { model.comparePresets() }.disabled(model.phase != .idle)
                }
                Picker("Пресет", selection: Binding(get: { model.preferences.preset }, set: { model.choosePreset($0) })) {
                    ForEach(Preset.allCases) { Text($0.title).tag($0) }
                }.pickerStyle(.segmented).labelsHidden().disabled(model.phase != .idle)
                if !model.presets.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(model.presets) { row in
                            HStack {
                                Text(Preset(rawValue: row.id)?.title ?? row.id)
                                Spacer()
                                Text("\(row.success)/\(row.attempts) · \(row.medianMs.formatted(.number.precision(.fractionLength(0)))) мс")
                                    .foregroundStyle(Paint.muted)
                            }.font(.caption.monospacedDigit())
                        }
                    }
                }
            }
        }
        Panel(padding: 6) {
            ForEach([Page.routes, .dns, .stats, .tools]) { page in
                Button { navigate(page) } label: {
                    HStack {
                        Image(systemName: page.symbol).foregroundStyle(Paint.accent).frame(width: 22)
                        Text(page.rawValue)
                        Spacer()
                        Image(systemName: "chevron.right").font(.caption).foregroundStyle(Paint.muted)
                    }.padding(.horizontal, 12).padding(.vertical, 7).contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
        }
    }

    private var quick: some View {
        Panel {
            CardTitle(title: "Быстрые настройки", icon: "slider.horizontal.3")
            Picker("Транспорт", selection: Binding(get: { model.preferences.transport }, set: { model.choose($0) })) {
                ForEach(Transport.allCases) { Text($0.title).tag($0) }
            }.pickerStyle(.segmented).labelsHidden().disabled(model.phase != .idle)
            Divider()
            if model.preferences.transport == .masque {
                Text("Только локальный SOCKS5. MASQUE не защищает весь Mac. Настройте прокси в каждом приложении.")
                    .font(.callout).foregroundStyle(.orange)
            }
            Toggle(isOn: $model.preferences.adaptiveMTU) {
                Label("Adaptive MTU", systemImage: "gauge.with.dots.needle.67percent")
            }.toggleStyle(.switch).disabled(model.phase != .idle || model.preferences.transport == .masque)
        }
    }

    private var scan: some View {
        Panel {
            CardTitle(title: "Поиск WARP", icon: "dot.radiowaves.left.and.right")
            Text(model.selected?.address ?? "Выберите или найдите эндпоинт")
                .font(.callout.monospacedDigit()).foregroundStyle(Paint.muted)
                .lineLimit(1)
            HStack {
                Button("Сканировать") { model.searchEndpoints() }.buttonStyle(AccentButton()).disabled(model.phase != .idle)
                Button("Эндпоинты") { navigate(.endpoints) }
            }
        }
    }
}

private struct SignalWave: Shape {
    var shift: CGFloat
    var animatableData: CGFloat {
        get { shift }
        set { shift = newValue }
    }
    func path(in rect: CGRect) -> Path {
        let w = rect.width, h = rect.height
        var path = Path()
        path.move(to: CGPoint(x: 0, y: h))
        path.addCurve(to: CGPoint(x: w * 0.62, y: h * 0.49),
                      control1: CGPoint(x: w * 0.36, y: h), control2: CGPoint(x: w * 0.43, y: h * (0.25 + 0.17 * shift)))
        path.addCurve(to: CGPoint(x: w, y: h * (0.08 + 0.08 * shift)),
                      control1: CGPoint(x: w * 0.77, y: h * (0.75 - 0.24 * shift)), control2: CGPoint(x: w * 0.89, y: h * 0.17))
        path.addLine(to: CGPoint(x: w, y: h))
        path.closeSubpath()
        return path
    }
}

private struct Hero: View {
    @ObservedObject var model: RadonModel
    @Environment(\.accessibilityReduceMotion) var reduceMotion
    @RadonState private var tintShift = 0.0
    @RadonState private var waveTask: Task<Void, Never>?

    var body: some View {
        VStack(spacing: 0) {
            ZStack(alignment: .bottomTrailing) {
                SignalWave(shift: tintShift)
                    .fill(.linearGradient(colors: [(model.connected ? Paint.accent : Paint.muted).opacity(0.40), .clear],
                                          startPoint: .topTrailing, endPoint: .bottomLeading))
                    .accessibilityHidden(true)
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 7) {
                        Text("WARP").font(.system(size: 13, weight: .semibold, design: .monospaced))
                            .tracking(1).foregroundStyle(Paint.muted)
                        HStack(spacing: 11) {
                            Text(model.phase.rawValue).font(.system(size: 29, weight: .semibold))
                            StatusDot(active: model.connected)
                        }
                        Text([model.preferences.transport.title, model.shownEndpoint?.address].compactMap { $0 }.joined(separator: "  ·  "))
                            .font(.callout.monospacedDigit()).foregroundStyle(Paint.muted)
                    }
                    Spacer()
                    Button { model.power() } label: {
                        Image(systemName: "power")
                            .font(.system(size: 25, weight: .medium))
                            .frame(width: 85, height: 52)
                            .foregroundStyle(model.connected ? Color.black.opacity(0.82) : Paint.accent)
                            .background(model.connected ? Paint.accent : Paint.accent.opacity(0.08), in: Capsule())
                            .overlay { Capsule().strokeBorder(Paint.accent.opacity(model.busy ? 0.22 : 0.55)) }
                    }.buttonStyle(.plain).disabled(model.busy)
                        .accessibilityLabel(model.connected ? "Отключить WARP" : "Подключить WARP")
                }.padding(.horizontal, 21).padding(.vertical, 20)
            }.frame(minHeight: 119)
            Divider().padding(.horizontal, 20)
            HStack(spacing: 0) {
                metric(model.connected ? "Ping" : "RTT эндпоинта", "arrow.left.arrow.right",
                       milliseconds(model.connected ? model.quality?.ping
                                                    : model.shownEndpoint.flatMap { $0.isDefault ? nil : $0.rttMS }))
                Divider().frame(height: 37)
                metric("Jitter", "waveform.path", milliseconds(model.quality?.jitter))
                Divider().frame(height: 37)
                metric("Packet loss", "square.3.layers.3d",
                       model.quality.map { ($0.loss / 100).formatted(.percent.precision(.fractionLength(0...1))) } ?? "—")
            }.padding(.vertical, 14)
        }
        .background(Paint.card, in: RoundedRectangle(cornerRadius: 19))
        .clipShape(RoundedRectangle(cornerRadius: 19))
        .overlay { RoundedRectangle(cornerRadius: 19).strokeBorder(Paint.border) }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.30), value: model.connected)
        .onChange(of: model.connected) { _, _ in
            guard !reduceMotion else { return }
            waveTask?.cancel()
            waveTask = Task {
                withAnimation(.easeOut(duration: 0.38)) { tintShift = 1 }
                try? await Task.sleep(for: .milliseconds(380))
                if !Task.isCancelled {
                    withAnimation(.easeInOut(duration: 0.6)) { tintShift = 0 }
                }
            }
        }
        .onDisappear { waveTask?.cancel() }
    }

    private func milliseconds(_ value: Double?) -> String {
        value.map { "\($0.formatted(.number.precision(.fractionLength(0)))) мс" } ?? "—"
    }

    private func metric(_ title: String, _ symbol: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Label(title, systemImage: symbol).font(.caption).foregroundStyle(Paint.muted)
            Text(value).font(.system(size: 19, weight: .semibold, design: .rounded)).monospacedDigit()
        }.frame(maxWidth: .infinity, alignment: .leading).padding(.leading, 20)
    }
}

private struct EndpointsPage: View {
    @ObservedObject var model: RadonModel
    var body: some View {
        Panel {
            HStack {
                CardTitle(title: model.preferences.transport.title, icon: model.preferences.transport.symbol)
                Spacer()
                Button("Сканировать") { model.searchEndpoints() }.buttonStyle(AccentButton())
                    .disabled(model.phase != .idle)
            }
            HStack {
                if model.preferences.transport != .masque {
                    TextField("IP или CIDR, если нужен свой диапазон", text: $model.search)
                        .textFieldStyle(.roundedBorder)
                }
                Toggle("Расширенный поиск", isOn: $model.expanded)
            }.disabled(model.phase != .idle)
            if let time = model.scanTime {
                Text("Найдено \(model.endpoints.count) · \(time.formatted(.number.precision(.fractionLength(1)))) с")
                    .foregroundStyle(Paint.muted)
            }
        }
        if !model.defaultEndpoints.isEmpty {
            Panel {
                CardTitle(title: "Стандартные адреса", icon: "link")
                Text("Engage Cloudflare · основной и резервные UDP-порты")
                    .font(.caption).foregroundStyle(Paint.muted)
                VStack(spacing: 0) {
                    ForEach(Array(model.defaultEndpoints.enumerated()), id: \.element.id) { index, endpoint in
                        if index > 0 { Divider() }
                        HStack(spacing: 11) {
                            Button {
                                model.selectEndpoint(endpoint)
                            } label: {
                                Image(systemName: model.endpointID == endpoint.id ? "largecircle.fill.circle" : "circle")
                                    .foregroundStyle(model.endpointID == endpoint.id ? Paint.accent : Paint.muted)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Выбрать \(endpoint.address)")
                            .disabled(model.phase != .idle)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(endpoint.address).font(.system(.body, design: .monospaced))
                                Text((model.endpointID == endpoint.id ? "Выбран · " : "") + (endpoint.defaultDetail ?? "UDP"))
                                    .font(.caption).foregroundStyle(Paint.muted)
                            }
                            Spacer()
                            if model.endpointID == endpoint.id {
                                Text("Выбран").foregroundStyle(Paint.accent)
                            }
                        }
                        .padding(.vertical, 5)
                    }
                }
            }
        }
        if model.endpoints.isEmpty {
            Panel {
                Label(model.defaultEndpoints.isEmpty ? "Результаты появятся после поиска"
                                                     : "Результаты поиска появятся после сканирования",
                      systemImage: "dot.radiowaves.left.and.right")
                    .foregroundStyle(Paint.muted)
            }
        } else {
            Table(model.endpoints, selection: $model.endpointID) {
                TableColumn("Эндпоинт") { Text($0.address).monospaced() }
                TableColumn("Транспорт") { Text($0.title) }.width(90)
                TableColumn("RTT") { Text($0.isDefault ? "—" : "\(Int($0.rttMS.rounded())) мс").monospacedDigit() }.width(85)
            }
            .frame(minHeight: 240, idealHeight: CGFloat(min(11, model.endpoints.count + 2)) * 29)
            .clipShape(RoundedRectangle(cornerRadius: 13))
            .disabled(model.phase != .idle)
        }
    }
}
