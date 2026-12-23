import AppKit
import Darwin
import Security
import CryptoKit
import Foundation
import UniformTypeIdentifiers

struct Preferences: Codable {
    var transport = Transport.awg
    var preset = Preset.classic
    var adaptiveMTU = true
    var dns = "cloudflare"
    var multiHop = false
    var connectionSounds = true
    var activeProxy: UUID?
    var telegramPort = 1443
    var telegramCDN = false
    var telegramMedia = false
    var telegramDomain = ""
    var telegramDC2 = "149.154.167.220"
    var telegramDC4 = "149.154.167.220"
    var helperOptOut: Bool?

    init() {}

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        transport = try values.decodeIfPresent(Transport.self, forKey: .transport) ?? .awg
        preset = try values.decodeIfPresent(Preset.self, forKey: .preset) ?? .classic
        adaptiveMTU = try values.decodeIfPresent(Bool.self, forKey: .adaptiveMTU) ?? true
        dns = try values.decodeIfPresent(String.self, forKey: .dns) ?? "cloudflare"
        multiHop = try values.decodeIfPresent(Bool.self, forKey: .multiHop) ?? false
        connectionSounds = try values.decodeIfPresent(Bool.self, forKey: .connectionSounds) ?? true
        activeProxy = try values.decodeIfPresent(UUID.self, forKey: .activeProxy)
        telegramPort = try values.decodeIfPresent(Int.self, forKey: .telegramPort) ?? 1443
        telegramCDN = try values.decodeIfPresent(Bool.self, forKey: .telegramCDN) ?? false
        telegramMedia = try values.decodeIfPresent(Bool.self, forKey: .telegramMedia) ?? false
        telegramDomain = try values.decodeIfPresent(String.self, forKey: .telegramDomain) ?? ""
        telegramDC2 = try values.decodeIfPresent(String.self, forKey: .telegramDC2) ?? "149.154.167.220"
        telegramDC4 = try values.decodeIfPresent(String.self, forKey: .telegramDC4) ?? "149.154.167.220"
        helperOptOut = try values.decodeIfPresent(Bool.self, forKey: .helperOptOut)
    }
}

struct PresetResult: Decodable, Identifiable {
    let id: String
    let success: Int
    let attempts: Int
    let medianMs: Double
}

struct RadonLog: Identifiable {
    let id = UUID()
    let time = Date()
    let category: String
    let text: String
}

struct TrafficPoint: Identifiable {
    let id = UUID()
    let time = Date()
    let download: Double
    let upload: Double
}

struct TunnelQuality: Decodable {
    let ping: Double?
    let jitter: Double?
    let loss: Double
}

@MainActor
final class RadonModel: ObservableObject {
    enum Phase: String {
        case idle = "Отключено"
        case registration = "Регистрация WARP"
        case scan = "Поиск эндпоинтов"
        case warp = "Подключаем WARP"
        case proxy = "Подключаем прокси"
        case connected = "Подключено"
        case disconnect = "Отключение"
    }

    private let folder = URL.applicationSupportDirectory.appending(path: "Radon", directoryHint: .isDirectory)
    private let commandPath = Bundle.main.url(forAuxiliaryExecutable: "radon-core")?.path
    @Published var preferences = Preferences() { didSet { try? store(preferences, as: "settings.json") } }
    @Published private(set) var phase: Phase = .idle
    @Published private(set) var endpoints: [Endpoint] = []
    @Published var endpointID: String?
    @Published var expanded = false
    @Published var search = ""
    @Published private(set) var scanTime: TimeInterval?
    @Published private(set) var presets: [PresetResult] = []
    @Published private(set) var profiles: [ProxyProfile] = []
    @Published private(set) var apps: [InstalledApp] = []
    @Published private(set) var appRoutes: [String: AppRoute] = [:]
    @Published private(set) var entries: [RadonLog] = []
    @Published var message: String?
    @Published private(set) var statusHint: String?
    @Published private(set) var interface: String?
    @Published private(set) var connectedAt: Date?
    @Published private(set) var clock = Date()
    @Published private(set) var measured: [ExitRoute] = []
    @Published private(set) var exitChecking = false
    @Published private(set) var dnsChecks: [String: String] = [:]
    @Published private(set) var dnsComparison: DNSComparison?
    @Published private(set) var dnsComparisonName = ""
    @Published var domain = ""
    @Published private(set) var comparingDNS = false
    @Published private(set) var telegramRunning = false
    @Published private(set) var telegramBusy = false
    @Published private(set) var telegramRoute = ""
    @Published private(set) var shareAddress: String?
    @Published private(set) var sharePending = false
    @Published private(set) var localWarp: String?
    @Published private(set) var localProxy: String?
    @Published private(set) var traffic: [TrafficPoint] = []
    @Published private(set) var downloaded: UInt64 = 0
    @Published private(set) var uploaded: UInt64 = 0
    @Published private(set) var hasWG = false
    @Published private(set) var hasMasque = false
    @Published private(set) var quality: TunnelQuality?
    @Published private(set) var orphans: [MacTunnel.Runtime] = []
    @Published private(set) var helperReady = false
    @Published private(set) var helperBusy = false
    @Published private(set) var connectionFailed = false

    private var recorded: RecordedTunnel?
    private var playConnectSound = false
    private var connection: StreamTool?
    private var connectionID: UUID?
    private var connectionIssue: String?
    private var telegram: StreamTool?
    private var telegramID: UUID?
    private var wifi: WiFiAddress?
    private var wifiSecret: String?
    private var localSecret = ""
    private var activeEndpoint: Endpoint?
    private var counterSample: (UInt64, UInt64)?
    private var timer: Timer?
    private var scanSignature: String?

    var busy: Bool { phase != .idle && phase != .connected }
    var connected: Bool { phase == .connected }
    var availableProfiles: String {
        [hasWG ? "WireGuard / AmneziaWG" : nil, hasMasque ? "MASQUE" : nil].compactMap { $0 }.joined(separator: " · ")
    }
    var defaultEndpoints: [Endpoint] { preferences.transport == .masque ? [] : Endpoint.defaults }
    var allEndpoints: [Endpoint] {
        let defaults = defaultEndpoints
        return defaults + endpoints.filter { candidate in !defaults.contains { $0.address == candidate.address } }
    }
    var selected: Endpoint? { allEndpoints.first { $0.id == endpointID } }
    var shownEndpoint: Endpoint? { activeEndpoint ?? selected }
    var dns: DNSProvider { DNSProvider.all.first { $0.id == preferences.dns } ?? DNSProvider.all[0] }
    var proxy: ProxyProfile? { profiles.first { $0.id == preferences.activeProxy } }
    var proxyRouteSelected: Bool { appRoutes.values.contains(.proxy) }
    var proxyEnabled: Bool { preferences.multiHop || proxyRouteSelected }
    var mtuText: String { recorded.map { String($0.mtu) } ?? (preferences.transport == .masque ? "1280" : preferences.adaptiveMTU ? "Авто" : "1280") }
    var uptime: String {
        guard let connectedAt else { return "—" }
        let seconds = max(0, Int(clock.timeIntervalSince(connectedAt)))
        return String(format: "%d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60)
    }

    init() {
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            preferences = load(Preferences.self, "settings.json") ?? Preferences()
            for name in ["warp-account.json", "masque-account.json", "proxies.json", "telegram-secret"] {
                do { try RadonKeychain.migrate(name, from: folder.appending(path: name)) }
                catch { statusHint = "Проверьте доступ к Связке ключей: перенос или обновление защиты не завершено. Исходные файлы сохранены." }
            }
            if let saved = try RadonKeychain.read("proxies.json") {
                profiles = try JSONDecoder().decode([ProxyProfile].self, from: saved)
            }
            appRoutes = load([String: AppRoute].self, "app-routes.json") ?? [:]
            if !preferences.multiHop, appRoutes.values.contains(.proxy),
               profiles.contains(where: { $0.id == preferences.activeProxy }) {
                preferences.multiHop = true
            }
            refreshProfiles()
            // A previous crash can leave macOS pointed at a dead loopback
            // port. Restore the user's original proxy settings before any
            // new session can install its own snapshot.
            RadonHelper.clearSystemProxySync()
            if let stored = load(RecordedTunnel.self, "session.json"),
               stored.name.range(of: "^rn[a-f0-9]{10}$", options: .regularExpression) != nil,
               stored.interface.range(of: "^utun[0-9]+$", options: .regularExpression) != nil,
               stored.runtimeFolder == MacTunnel.nativeFolder, stored.marker != nil {
                recorded = stored
                interface = stored.interface
                activeEndpoint = stored.endpoint
                preferences.transport = stored.transport
                phase = .connected
                connectedAt = Date()
                let dnsAddress = dns.ip.isEmpty ? ((try? EndpointResolver.ipv4(host: dns.host))?.first ?? "") : dns.ip
                attachTools(.init(transport: stored.transport, endpoint: stored.endpoint, interface: stored.interface), dnsAddress: dnsAddress)
            }
        } catch { message = error.localizedDescription }
        refreshOrphans()
        RadonAppDelegate.model = self
        Task { await refreshHelper() }
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.tick() }
        }
    }

    func choose(_ transport: Transport) {
        guard phase == .idle, preferences.transport != transport else { return }
        preferences.transport = transport
        endpointID = nil
        endpoints = []
        scanTime = nil
    }

    func choosePreset(_ preset: Preset) {
        guard phase == .idle, preferences.preset != preset else { return }
        preferences.preset = preset
    }

    func selectEndpoint(_ endpoint: Endpoint) {
        guard phase == .idle, endpoint.isDefault || endpoints.contains(where: { $0.id == endpoint.id }) else { return }
        endpointID = endpoint.id
        message = nil
        if let detail = endpoint.defaultDetail {
            record("Эндпоинты", "Выбран \(endpoint.address) · \(detail)")
        }
    }

    func searchEndpoints() {
        guard phase == .idle else { return }
        phase = .scan
        Task {
            defer { phase = .idle }
            do { try await scan() }
            catch { fail(error, "Поиск") }
        }
    }

    func power() {
        if connected { disconnect(); return }
        guard !comparingDNS, !dnsChecks.values.contains("Проверяем…") else { message = "Дождитесь завершения проверки DNS"; return }
        guard phase == .idle else { return }
        if preferences.transport != .masque {
            refreshOrphans()
            guard orphans.isEmpty else {
                connectionFailed = true
                playFailureCue()
                fail(RadonError("Завершите оставшиеся туннели Radon в разделе «Диагностика»."), "Туннель")
                return
            }
        }
        connectionFailed = false
        playConnectSound = true
        phase = .warp
        Task {
            do {
                let mode = preferences.transport
                if selected?.isDefault != true, selected == nil || scanSignature != signature { try await scan() }
                guard let endpoint = selected else { throw RadonError("Выберите рабочий эндпоинт WARP.") }
                if proxyEnabled && proxy == nil { throw RadonError("Выберите прокси для маршрута WARP с прокси.") }
                if proxyEnabled && !preferences.multiHop { preferences.multiHop = true }
                let dnsAddress = await resolvedDNSAddress()
                guard !dnsAddress.isEmpty else { throw RadonError("Не удалось определить публичный IP выбранного DNS.") }
                try await ensureProfile(for: mode)
                phase = .warp
                activeEndpoint = endpoint
                statusHint = nil
                if mode == .masque {
                    try launchTools(.init(transport: mode, endpoint: endpoint, interface: ""), dnsAddress: dnsAddress)
                } else {
                    guard await prepareHelper() else {
                        throw RadonError("Для WireGuard и AmneziaWG установите актуальный помощник Radon в настройках.")
                    }
                    refreshOrphans()
                    if !orphans.isEmpty {
                        throw RadonError("Найдены оставшиеся туннели Radon (\(orphans.count)). Завершите их в разделе «Диагностика» и подключитесь снова.")
                    }
                    try await startSystemTunnel(mode: mode, endpoint: endpoint, dnsAddress: dnsAddress)
                }
            } catch {
                if recorded == nil { activeEndpoint = nil }
                phase = recorded == nil ? .idle : .connected
                playConnectSound = false
                connectionFailed = recorded == nil
                playFailureCue()
                fail(error, "Туннель")
            }
        }
    }

    private var signature: String { preferences.transport.rawValue + ":" + preferences.preset.rawValue }

    private func scan() async throws {
        let mode = preferences.transport
        try await ensureProfile(for: mode)
        phase = .scan
        let now = Date()
        var args = ["-protocol", mode.rawValue, "-awg-preset", preferences.preset.rawValue,
                    "-account", "-", "-hits-only", "-diagnostics"]
        if expanded { args.append("-expanded") }
        let filter = search.trimmingCharacters(in: .whitespacesAndNewlines)
        if mode != .masque, !filter.isEmpty { args += ["-target", filter] }
        struct Response: Decodable { let hits: [Endpoint]? }
        let report = try await scannerReport(Response.self, args, category: "Поиск", input: try profileData(mode))
        endpoints = (report.hits ?? []).filter { $0.rttMS.isFinite && $0.rttMS >= 0 }
        endpointID = endpoints.first?.id
        scanSignature = signature
        scanTime = Date().timeIntervalSince(now)
        record("Поиск", "Найдено: \(endpoints.count)")
        if endpoints.isEmpty { throw RadonError("Ни один эндпоинт не подтвердил соединение.") }
    }

    func comparePresets() {
        guard phase == .idle, preferences.transport == .awg else { return }
        phase = .scan
        Task {
            defer { phase = .idle }
            do {
                try await ensureProfile(for: .awg)
                phase = .scan
                presets = try await scannerReport([PresetResult].self,
                    ["-account", "-", "-protocol", "awg", "-compare-awg", "-diagnostics",
                     "-sample-endpoints", endpoints.map(\.address).joined(separator: ",")], category: "AmneziaWG", input: try profileData(.awg))
                record("AmneziaWG", "Проверено пресетов: \(presets.count)")
            } catch { fail(error, "AmneziaWG") }
        }
    }

    func register() {
        guard phase == .idle else { return }
        phase = .registration
        Task {
            defer { phase = .idle }
            do { try await ensureProfile(for: preferences.transport) }
            catch { fail(error, "Аккаунт") }
        }
    }

    private func startSystemTunnel(mode: Transport, endpoint: Endpoint, dnsAddress: String) async throws {
        let resolvedAddress = try EndpointResolver.resolve(endpoint.address)
        let mtu = preferences.adaptiveMTU ? await MacTunnel.automaticMTU(for: resolvedAddress) : 1280
        let name = "rn" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(10)
        let configDNS = dnsAddress
        let config = try await renderConfig(mode, endpoint, mtu, dnsAddress: configDNS)
        let result = try await MacTunnel.start(name: name, config: config)
        guard result.status == 0, let created = result.interface, result.directory == MacTunnel.nativeFolder else {
            throw RadonError("Помощник не подтвердил запуск интерфейса utun.")
        }
        record("WARP", "Системный интерфейс \(created)")
        let session = RecordedTunnel(name: name, transport: mode, endpoint: endpoint, preset: preferences.preset,
                                     mtu: mtu, interface: created, runtimeFolder: result.directory)
        recorded = session
        interface = created
        do {
            try store(session, as: "session.json")
            try launchTools(.init(transport: mode, endpoint: endpoint, interface: created), dnsAddress: dnsAddress)
        } catch {
            if (try? await MacTunnel.stop(session)) != nil {
                recorded = nil
                interface = nil
                try? FileManager.default.removeItem(at: folder.appending(path: "session.json"))
            } else {
                disconnect(unexpected: true)
                return
            }
            throw error
        }
    }

    private func refreshOrphans() {
        orphans = MacTunnel.activeMarkers().filter { $0.name != recorded?.name }
    }

    func stopOrphanTunnels() {
        guard phase == .idle else { return }
        refreshOrphans()
        guard !orphans.isEmpty else { return }
        let snapshot = orphans
        phase = .disconnect
        Task {
            defer {
                refreshOrphans()
                phase = .idle
            }
            do {
                if snapshot.contains(where: { $0.directory == MacTunnel.nativeFolder }) {
                    try await MacTunnel.stopOrphans()
                }
                let remaining = Set(MacTunnel.activeMarkers().map(\.id))
                if snapshot.contains(where: { remaining.contains($0.id) }) {
                    throw RadonError("Старые туннели вне помощника нужно остановить в приложении, которое их запустило, или перезагрузить Mac.")
                }
            } catch { fail(error, "Очистка") }
        }
    }

    private struct ToolsTarget {
        let transport: Transport
        let endpoint: Endpoint
        let interface: String
    }

    private func attachTools(_ target: ToolsTarget, dnsAddress: String) {
        phase = .warp
        do { try launchTools(target, dnsAddress: dnsAddress) }
        catch { disconnect(unexpected: true, detail: error.localizedDescription) }
    }

    private func playFailureCue() {
        if preferences.connectionSounds { RadonSound.playFailed() }
    }

    private func launchTools(_ target: ToolsTarget, dnsAddress: String) throws {
        localSecret = try Self.secret()
        connectionIssue = nil
        let id = UUID()
        let endpoint = try EndpointResolver.resolve(target.endpoint.address)
        let account = target.transport == .masque ? try profileData(.masque).base64EncodedString() : ""
        let config = try JSONSerialization.data(withJSONObject: [
            "Protocol": target.transport.rawValue, "AccountJSON": account,
            "Interface": target.interface, "Endpoint": endpoint, "Variant": target.endpoint.variant ?? "",
            "Proxy": proxyEnabled ? proxy?.uri ?? "" : "", "Password": localSecret, "DNS": dnsAddress,
            "SystemProxy": false
        ])
        connectionID = id
        connection = try StreamTool(executable: core(), arguments: ["-mac-session"], config: config, receive: { [weak self] in
            guard let self, self.connectionID == id else { return }
            self.handleTools($0)
        }, finish: { [weak self] code in
            guard let self, self.connectionID == id else { return }
            self.connection = nil
            self.connectionID = nil
            guard self.phase != .disconnect else { return }
            let detail = self.connectionIssue
            self.disconnect(unexpected: true, detail: detail ?? "Движок соединения завершился (\(code)).")
        })
    }

    private func handleTools(_ line: String) {
        let parts = line.split(separator: " ", maxSplits: 1)
        let payload = Data((parts.count == 2 ? String(parts[1]) : "").utf8)
        switch parts.first {
        case "STAGE":
            if let detail = try? JSONDecoder().decode(String.self, from: payload) {
                if detail == "Подключаем прокси" { phase = .proxy }
                record("Движок", detail)
            }
        case "PROXY_ERROR":
            if let detail = try? JSONDecoder().decode(String.self, from: payload) {
                statusHint = detail
                record("Multi-Hop", detail)
            }
        case "READY":
            let ports = (try? JSONDecoder().decode([String: Int].self, from: payload)) ?? [:]
            localWarp = ports["warp"].map { socks(host: "127.0.0.1", port: $0, secret: localSecret) }
            localProxy = ports["proxy"].map { socks(host: "127.0.0.1", port: $0, secret: localSecret) }
            phase = .connected
            connectionFailed = false
            connectedAt = Date()
            counterSample = nil
            traffic = []
            downloaded = 0
            uploaded = 0
            if playConnectSound {
                playConnectSound = false
                if preferences.connectionSounds { RadonSound.playConnected() }
            }
            if preferences.transport == .masque { statusHint = "MASQUE: только SOCKS5. Системный трафик не защищён." }
            record("WARP", "Соединение готово")
        case "EXIT":
            measured = (try? JSONDecoder().decode([ExitRoute].self, from: payload)) ?? []
            exitChecking = false
        case "STATS":
            if let sample = try? JSONDecoder().decode([UInt64].self, from: payload), sample.count == 2 {
                appendTraffic(sample[0], sample[1])
            }
        case "TUNNEL_LOST":
            let detail = try? JSONDecoder().decode(String.self, from: payload)
            disconnect(unexpected: true, detail: detail)
        case "QUALITY":
            quality = try? JSONDecoder().decode(TunnelQuality.self, from: payload)
        case "SHARED":
            if let wifi, let wifiSecret, let port = try? JSONDecoder().decode(Int.self, from: payload) {
                shareAddress = socks(host: wifi.host, port: port, secret: wifiSecret)
                record("Wi-Fi", "Локальный SOCKS5 запущен")
            } else {
                try? connection?.send("unshare")
            }
            sharePending = false
        case "UNSHARED":
            sharePending = false
            record("Wi-Fi", "Раздача остановлена")
        case "SHARE_ERROR":
            shareAddress = nil
            sharePending = false
            wifi = nil
            wifiSecret = nil
            message = try? JSONDecoder().decode(String.self, from: payload)
        default:
            if let detail = try? JSONDecoder().decode(String.self, from: payload) { record("Движок", detail) }
            else {
                connectionIssue = line
                record("Движок", line)
            }
        }
    }

    private func disconnect(unexpected: Bool = false, detail: String? = nil) {
        guard phase != .disconnect else { return }
        phase = .disconnect
        playConnectSound = false
        connectionFailed = unexpected
        if unexpected { playFailureCue() } else { RadonSound.stop() }
        clearTools()
        connectionID = nil
        connection?.stop()
        connection = nil
        Task {
            do {
                if let recorded, recorded.marker != nil || if_nametoindex(recorded.interface) != 0 {
                    let output = try await MacTunnel.stop(recorded)
                    for line in output.split(whereSeparator: \.isNewline) { record("CLI", String(line)) }
                    guard recorded.marker == nil else {
                        throw RadonError("Интерфейс \(recorded.interface) остался активен.")
                    }
                }
                self.recorded = nil
                refreshOrphans()
                try? FileManager.default.removeItem(at: folder.appending(path: "session.json"))
                interface = nil
                activeEndpoint = nil
                connectedAt = nil
                phase = .idle
                statusHint = unexpected ? detail : nil
                record("WARP", detail ?? "Туннель отключён")
            } catch {
                phase = .connected
                fail(error, "Туннель")
            }
        }
    }

    private func clearTools() {
        quality = nil
        localWarp = nil
        localProxy = nil
        localSecret = ""
        shareAddress = nil
        sharePending = false
        wifi = nil
        wifiSecret = nil
        measured = []
        exitChecking = false
    }

    var toolsReady: Bool { connection != nil && connected }

    func inspectExit() {
        guard toolsReady, !exitChecking else { return }
        do {
            try connection?.send("exit")
            exitChecking = true
        } catch { fail(error, "Выходной IP") }
    }

    func share() {
        guard toolsReady, !sharePending else { return }
        if wifi != nil { finishSharing(); return }
        guard let selected = WiFiAddress.current() else {
            message = "Подключите Mac к Wi-Fi с локальным адресом IPv4."
            return
        }
        do {
            let password = try Self.secret()
            try connection?.send("share \(selected.prefix) \(selected.device) \(password)")
            wifi = selected
            wifiSecret = password
            sharePending = true
        } catch { fail(error, "Wi-Fi") }
    }

    private func finishSharing() {
        shareAddress = nil
        wifi = nil
        wifiSecret = nil
        sharePending = true
        do { try connection?.send("unshare") } catch { sharePending = false }
    }

    var canProbeDNS: Bool { phase == .idle || (connected && preferences.transport != .masque) }
    func probeDNS(_ provider: DNSProvider) {
        guard canProbeDNS else { message = "Проверка DNS недоступна в этом режиме"; return }
        guard dnsChecks[provider.id] != "Проверяем…" else { return }
        dnsChecks[provider.id] = "Проверяем…"
        Task {
            let addresses = await dnsAddresses(provider)
            do {
                let reply = try await runCore(["-check-dns", provider.host, "-dns-ip", addresses])
                    .split(whereSeparator: \.isWhitespace)
                guard reply.count == 2 else { throw RadonError("Ответ не распознан.") }
                dnsChecks[provider.id] = "\(reply[0]) · \(reply[1]) мс"
            } catch {
                let detail = error.localizedDescription
                dnsChecks[provider.id] = addresses.isEmpty || detail.contains("bootstrap:") ? "Не удалось найти IP" : "Нет ответа"
            }
        }
    }

    func compareDNS() {
        guard canProbeDNS else { message = "Сравнение DNS недоступно в этом режиме"; return }
        let value = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard value.count <= 253, value.range(of: #"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\.?$"#,
                                             options: .regularExpression) != nil else {
            message = "Введите домен, например example.com."
            return
        }
        let provider = dns
        comparingDNS = true
        Task {
            defer { comparingDNS = false }
            do {
                let addresses = await dnsAddresses(provider)
                let result = try await runCore(["-compare-dns-domain", value, "-dns-provider", provider.host, "-dns-ip", addresses])
                dnsComparison = try decodeLast(DNSComparison.self, from: result)
                dnsComparisonName = provider.name
            } catch { fail(error, "DNS") }
        }
    }

    private func dnsAddresses(_ provider: DNSProvider) async -> String {
        if !provider.ip.isEmpty { return provider.ip }
        return ((try? EndpointResolver.ipv4(host: provider.host)) ?? []).prefix(4).joined(separator: ",")
    }

    private func resolvedDNSAddress() async -> String {
        if !dns.ip.isEmpty { return dns.ip }
        return (try? EndpointResolver.ipv4(host: dns.host))?.first ?? ""
    }

    func addProxy(_ source: String) async -> Bool {
        guard phase == .idle else { return false }
        let input = source.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !input.isEmpty, input.utf8.count < 8192 else { return false }
        struct Validated: Decodable { let host: String; let port: Int }
        do {
            let result = try await runCore(["-check-proxy", "-"], input: Data(input.utf8))
            let info = try decodeLast(Validated.self, from: result)
            let item = ProxyProfile(uri: input, host: info.host, port: info.port)
            try RadonKeychain.store(JSONEncoder().encode(profiles + [item]), as: "proxies.json")
            profiles.append(item)
            preferences.activeProxy = item.id
            return true
        } catch { message = "Проверьте ссылку Shadowsocks или VLESS с TLS."; return false }
    }

    func removeProxy(_ item: ProxyProfile) {
        guard phase == .idle else { return }
        let remaining = profiles.filter { $0.id != item.id }
        do {
            try RadonKeychain.store(JSONEncoder().encode(remaining), as: "proxies.json")
            profiles = remaining
            if preferences.activeProxy == item.id { preferences.activeProxy = remaining.first?.id }
        } catch { fail(error, "Прокси") }
    }


    func loadApps() {
        guard apps.isEmpty else { return }
        apps = InstalledApps.scan()
    }

    func reloadApps() {
        apps = InstalledApps.scan()
    }

    func route(for app: InstalledApp) -> AppRoute {
        appRoutes[app.id] ?? .warp
    }

    func setRoute(_ route: AppRoute, for app: InstalledApp) {
        var updated = appRoutes
        if route == .warp { updated.removeValue(forKey: app.id) } else { updated[app.id] = route }
        do {
            try store(updated, as: "app-routes.json")
            appRoutes = updated
            record("Маршруты", "\(app.name) · \(route.title)")
        } catch { fail(error, "Маршруты") }
    }

    func canLaunchApp(_ app: InstalledApp) -> Bool {
        guard phase == .connected else { return false }
        switch route(for: app) {
        case .warp: return preferences.transport == .masque ? localWarp != nil : true
        case .proxy:
            return localProxy != nil
        case .bypass: return preferences.transport == .masque
        }
    }

    func launchApp(_ app: InstalledApp) {
        guard phase == .connected else {
            message = "Подключите VPN, чтобы запустить приложение с выбранным маршрутом."
            return
        }
        let route = route(for: app)
        let proxy: String?
        let effective = route.title
        switch route {
        case .warp:
            if preferences.transport == .masque {
                guard let warp = localWarp else { message = "Локальный SOCKS5 WARP ещё не готов."; return }
                proxy = warp
            } else {
                proxy = nil
            }
        case .proxy:
            if let chained = localProxy {
                proxy = chained
            } else {
                message = self.proxy == nil
                    ? "Выберите прокси в Multi-Hop, чтобы использовать маршрут WARP с прокси."
                    : "Переподключите VPN, чтобы Radon запустил локальный SOCKS5 с прокси для этого приложения."
                return
            }
        case .bypass:
            guard preferences.transport == .masque else {
                message = "Маршрут «Вне VPN» доступен только в MASQUE. В WireGuard и AmneziaWG системный туннель обслуживает все приложения."
                return
            }
            proxy = nil
        }
        if let proxy {
            // Never put credentials in a child process environment or start it unprotected.
            copy(proxy)
            message = "Скопирован SOCKS5 для выбранного маршрута на 30 секунд. Настройте его в приложении перед использованием. Автозапуск с паролем отключён."
            return
        }
        let configuration = NSWorkspace.OpenConfiguration()
        NSWorkspace.shared.openApplication(at: app.url, configuration: configuration) { [weak self] running, error in
            Task { @MainActor in
                guard let self else { return }
                if let error { self.fail(error, "Приложения") }
                else if running != nil { self.record("Маршруты", "Запущено \(app.name) · \(effective)") }
            }
        }
        record("Маршруты", "Открываем \(app.name) · \(effective)")
    }

    func toggleTelegram() {
        if telegramRunning {
            telegramBusy = true
            telegram?.stop()
            return
        }
        if preferences.telegramCDN && preferences.telegramDomain.isEmpty {
            message = "Укажите свой домен CDN или выключите CDN. Для CDN требуется WSS."
            return
        }
        guard !telegramBusy, (1024...65535).contains(preferences.telegramPort) else {
            message = "Введите порт Telegram от 1024 до 65535."
            return
        }
        do {
            let secret = try telegramSecret()
            let config = try JSONSerialization.data(withJSONObject: [
                "port": preferences.telegramPort, "secret": secret, "dc2": preferences.telegramDC2,
                "dc4": preferences.telegramDC4, "cdn": preferences.telegramCDN, "cdn_tls": true,
                "cdn_media_first": preferences.telegramMedia, "cdn_domain": preferences.telegramDomain.lowercased()
            ])
            let id = UUID()
            telegramID = id
            telegramBusy = true
            telegram = try StreamTool(executable: core(), arguments: ["-telegram-proxy"], config: config, receive: { [weak self] status in
                guard let self, self.telegramID == id else { return }
                if status == "READY" { self.telegramRunning = true; self.telegramBusy = false }
                else if status.hasPrefix("ROUTE ") { self.telegramRoute = String(status.dropFirst(6)) }
                else { self.record("Telegram", status) }
            }, finish: { [weak self] code in
                guard let self, self.telegramID == id else { return }
                self.telegramBusy = false
                self.telegramRunning = false
                self.telegramRoute = ""
                self.telegram = nil
                if code != 0 { self.message = "Telegram-прокси завершился. Проверьте порт и настройки." }
            })
        } catch { telegramBusy = false; fail(error, "Telegram") }
    }

    func telegramLink(open: Bool) {
        guard let secret = try? telegramSecret() else { return }
        var link = URLComponents()
        link.scheme = open ? "tg" : "https"
        link.host = open ? "proxy" : "t.me"
        if !open { link.path = "/proxy" }
        link.queryItems = [.init(name: "server", value: "127.0.0.1"),
                           .init(name: "port", value: String(preferences.telegramPort)),
                           .init(name: "secret", value: "dd" + secret)]
        guard let url = link.url else { return }
        if open { NSWorkspace.shared.open(url) } else { copy(url.absoluteString) }
    }

    func prepareForTermination() {
        RadonHelper.clearSystemProxySync()
    }

    func refreshHelper() async {
        helperReady = await RadonHelper.isCurrent()
    }

    func installHelper() {
        guard phase == .idle, !helperBusy else { return }
        helperBusy = true
        Task {
            defer { helperBusy = false }
            do {
                record("Помощник", "Установка: macOS запросит пароль один раз")
                try await RadonHelper.install()
                preferences.helperOptOut = nil
                helperReady = true
                record("Помощник", "Готов · пароль больше не нужен")
            } catch {
                helperReady = false
                fail(error, "Помощник")
            }
        }
    }

    func removeHelper() {
        guard phase == .idle, !helperBusy else { return }
        helperBusy = true
        Task {
            defer { helperBusy = false }
            do {
                try await RadonHelper.remove()
                preferences.helperOptOut = true
                helperReady = false
                record("Помощник", "Удалён · MASQUE доступен без помощника")
            } catch {
                fail(error, "Помощник")
            }
        }
    }

    private func prepareHelper() async -> Bool {
        if await RadonHelper.isCurrent() {
            helperReady = true
            return true
        }
        helperReady = false
        guard preferences.helperOptOut != true else { return false }
        let prompt = NSAlert()
        prompt.messageText = "Установить помощник Radon?"
        prompt.informativeText = "macOS запросит пароль администратора один раз. После установки включение и выключение VPN будут проходить без пароля. Установить помощник можно позже в настройках."
        prompt.addButton(withTitle: "Установить")
        prompt.addButton(withTitle: "Не сейчас")
        guard prompt.runModal() == .alertFirstButtonReturn else {
            preferences.helperOptOut = true
            record("Помощник", "Установка отложена")
            return false
        }
        do {
            record("Помощник", "Установка: macOS запросит пароль один раз")
            try await RadonHelper.install()
            helperReady = true
            record("Помощник", "Готов · пароль больше не нужен")
            return true
        } catch {
            preferences.helperOptOut = true
            record("Помощник", "Без помощника: \(error.localizedDescription)")
            return false
        }
    }

    func importProfile(legacy: Bool = false) {
        guard phase == .idle else { return }
        let url: URL?
        if legacy {
            // Migration from the previous app build: its data folder still has the old name.
            url = URL.applicationSupportDirectory.appending(path: "Janus Link/warpscout-account.json")
        } else {
            let panel = NSOpenPanel()
            panel.allowedContentTypes = [.json]
            url = panel.runModal() == .OK ? panel.url : nil
        }
        guard let url else { return }
        do {
            let data = try Data(contentsOf: url)
            guard data.count <= 65536, let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw RadonError("Нужен профиль WARP в формате JSON.")
            }
            var accepted = false
            if validProfile(root, masque: false) {
                try RadonKeychain.store(JSONSerialization.data(withJSONObject: root), as: profileName(.wg))
                accepted = true
            }
            if let masque = root["masque"] as? [String: Any] ?? (validProfile(root, masque: true) ? root : nil),
               validProfile(masque, masque: true) {
                try RadonKeychain.store(JSONSerialization.data(withJSONObject: masque), as: profileName(.masque))
                accepted = true
            }
            guard accepted else { throw RadonError("В JSON нет совместимого профиля WARP.") }
            refreshProfiles()
            endpoints = []
            endpointID = nil
            record("Аккаунт", "Профиль импортирован")
            if legacy, validProfile(root, masque: false), let stored = try RadonKeychain.read(profileName(.wg)),
               let restored = try JSONSerialization.jsonObject(with: stored) as? NSDictionary,
               restored.isEqual(root as NSDictionary) {
                let prompt = NSAlert()
                prompt.messageText = "Удалить старый незашифрованный профиль?"
                prompt.informativeText = url.path
                prompt.addButton(withTitle: "Оставить")
                prompt.addButton(withTitle: "Удалить")
                if prompt.runModal() == .alertSecondButtonReturn, try Data(contentsOf: url) == data {
                    try FileManager.default.removeItem(at: url)
                }
            }
        } catch { fail(error, "Аккаунт") }
    }

    func exportProfile(config: Bool) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = config ? "radon-warp-\(preferences.transport.rawValue).conf" : "warpscout-account.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task {
            do {
                if config {
                    let mode = recorded?.transport ?? preferences.transport
                    guard mode != .masque, let endpoint = shownEndpoint else { throw RadonError("Выберите адрес WireGuard или AmneziaWG.") }
                    let mtu = recorded?.mtu ?? 1280
                    let dnsAddress = await dnsAddresses(dns)
                    try privateWrite(Data(try await renderConfig(mode, endpoint, mtu, dnsAddress: dnsAddress).utf8), to: url)
                } else {
                    var root = (try? profileJSON(.wg)) ?? [:]
                    if let masque = try? profileJSON(.masque) { root["masque"] = masque }
                    guard !root.isEmpty else { throw RadonError("Сохраните профиль WARP.") }
                    try privateWrite(try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted]), to: url)
                }
                record("Экспорт", "Профиль сохранён")
            } catch { fail(error, "Экспорт") }
        }
    }

    func copy(_ text: String) {
        let board = NSPasteboard.general
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        for marker in ["org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType"] {
            item.setData(Data(), forType: NSPasteboard.PasteboardType(marker))
        }
        board.clearContents()
        guard board.writeObjects([item]) else { return }
        let generation = board.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
            if NSPasteboard.general.changeCount == generation { NSPasteboard.general.clearContents() }
        }
    }
    func clearLog() { entries = [] }
    var journal: String { entries.map { "\($0.time.formatted(date: .omitted, time: .standard))  [\($0.category)] \($0.text)" }.joined(separator: "\n") }

    private func renderConfig(_ mode: Transport, _ endpoint: Endpoint, _ mtu: Int, dnsAddress: String) async throws -> String {
        let address = try EndpointResolver.resolve(endpoint.address)
        let result = try await runCore(["-export-wireguard", "-account", "-",
                         "-protocol", mode.rawValue, "-endpoint", address,
                         "-awg-preset", (recorded?.preset ?? preferences.preset).rawValue, "-export-mtu", String(mtu)], input: try profileData(mode))
        if dnsAddress.isEmpty { return result }
        return result.replacingOccurrences(of: "[Interface]\n", with: "[Interface]\nDNS = \(dnsAddress)\n", range: result.startIndex..<result.endIndex)
    }

    private func ensureProfile(for mode: Transport) async throws {
        // Keychain access errors must not be mistaken for a missing profile.
        if let existing = try RadonKeychain.read(profileName(mode)) {
            guard let root = try JSONSerialization.jsonObject(with: existing) as? [String: Any],
                  validProfile(root, masque: mode == .masque) else {
                throw RadonError("Профиль WARP в Связке ключей повреждён. Импортируйте корректный профиль.")
            }
            return
        }
        phase = .registration
        let protocolName = mode == .masque ? "masque" : "wg"
        let reply = try await runCore(["-register-warp", protocolName])
        let root = try decodeLast([String: String?].self, from: reply)
        let fields = root.compactMapValues { $0 }
        guard validProfile(fields, masque: mode == .masque) else { throw RadonError("Cloudflare вернул неполный профиль.") }
        try RadonKeychain.store(JSONSerialization.data(withJSONObject: fields), as: profileName(mode))
        refreshProfiles()
        record("Аккаунт", "Профиль \(mode.title) готов")
    }

    private func validProfile(_ object: [String: Any], masque: Bool) -> Bool {
        guard let privateKey = object["private_key"] as? String, let data = Data(base64Encoded: privateKey),
              let peer = object["peer_public_key"] as? String else { return false }
        let v4 = object["ipv4"] as? String ?? ""
        let v6 = object["ipv6"] as? String ?? ""
        guard !masque || !v4.isEmpty, v4.isEmpty || EndpointResolver.validIPv4(v4, external: false),
              v6.isEmpty || EndpointResolver.validIPv6(v6, external: false) else { return false }
        if masque {
            return (try? P256.Signing.PrivateKey(derRepresentation: data)) != nil &&
                   (try? P256.Signing.PublicKey(pemRepresentation: peer)) != nil
        }
        return data.count == 32 && Data(base64Encoded: peer)?.count == 32
    }
    private func refreshProfiles() {
        hasWG = (try? profileJSON(.wg)).map { validProfile($0, masque: false) } ?? false
        hasMasque = (try? profileJSON(.masque)).map { validProfile($0, masque: true) } ?? false
    }
    private func profileName(_ mode: Transport) -> String {
        mode == .masque ? "masque-account.json" : "warp-account.json"
    }
    private func profileData(_ mode: Transport) throws -> Data {
        guard let data = try RadonKeychain.read(profileName(mode)), data.count <= 65536 else {
            throw RadonError("Профиль WARP отсутствует или повреждён.")
        }
        return data
    }
    private func profileJSON(_ mode: Transport) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: profileData(mode)) as? [String: Any] ?? [:]
    }
    private func load<T: Decodable>(_ type: T.Type, _ name: String) -> T? {
        try? JSONDecoder().decode(type, from: Data(contentsOf: folder.appending(path: name)))
    }
    private func store<T: Encodable>(_ value: T, as name: String) throws {
        try privateWrite(JSONEncoder().encode(value), to: folder.appending(path: name))
    }
    private func privateWrite(_ bytes: Data, to path: URL) throws {
        let temp = path.deletingLastPathComponent().appending(path: ".radon-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: temp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: temp) }
        let child = temp.appending(path: "data")
        try bytes.write(to: child)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: child.path)
        if rename(child.path, path.path) != 0 { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
    }
    private func core() throws -> String {
        guard let commandPath else { throw RadonError("В сборке отсутствует движок Radon.") }
        return commandPath
    }
    private func runCore(_ arguments: [String], input: Data? = nil) async throws -> String {
        try await MacCommand.run(core(), arguments, input: input).checked()
    }

    private func scannerReport<T: Decodable>(_ type: T.Type, _ arguments: [String], category: String, input: Data) async throws -> T {
        let file = folder.appending(path: "scan-" + UUID().uuidString + ".json")
        defer { try? FileManager.default.removeItem(at: file) }
        let result = try await MacCommand.run(core(), arguments + ["-output", file.path], input: input)
        for line in result.output.split(whereSeparator: \.isNewline) where line.hasPrefix("TRACE ") {
            record(category, String(line.dropFirst(6)))
        }
        if result.status == 2 { throw RadonError("Ни один эндпоинт не подтвердил соединение.") }
        _ = try result.checked()
        return try JSONDecoder().decode(type, from: Data(contentsOf: file))
    }

    private func decodeLast<T: Decodable>(_ type: T.Type, from result: String) throws -> T {
        guard let line = result.split(whereSeparator: \.isNewline).last else { throw RadonError("Из движка не получен результат.") }
        return try JSONDecoder().decode(type, from: Data(line.utf8))
    }
    private func fail(_ error: Error, _ category: String) {
        let detail = error.localizedDescription
        message = detail
        record(category, detail)
    }
    private func record(_ category: String, _ detail: String) {
        entries.append(.init(category: category, text: detail))
        if entries.count > 350 { entries.removeFirst(entries.count - 350) }
    }
    private static func secret() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, 16, &bytes) == errSecSuccess else {
            throw RadonError("Не удалось создать случайный пароль.")
        }
        return bytes.map { String(format: "%02x", Int($0)) }.joined()
    }
    private func socks(host: String, port: Int, secret: String) -> String { "socks5://radon:\(secret)@\(host):\(port)" }
    private func telegramSecret() throws -> String {
        let name = "telegram-secret"
        if let stored = try RadonKeychain.read(name),
           let value = String(data: stored, encoding: .utf8), value.count == 32 { return value }
        let value = try Self.secret()
        try RadonKeychain.store(Data(value.utf8), as: name)
        return value
    }

    private func tick() {
        if let wifi, WiFiAddress.current() != wifi {
            finishSharing()
            record("Wi-Fi", "Сеть изменилась")
        }
        if connected {
            if let recorded, recorded.marker == nil {
                disconnect(unexpected: true, detail: "Системный интерфейс больше недоступен")
                return
            }
            clock = Date()
            if let device = interface {
                Task {
                    if let totals = try? await MacCounters.read(device), self.interface == device, self.connected {
                        self.appendTraffic(totals.0, totals.1)
                    }
                }
            }
        }
    }
    private func appendTraffic(_ down: UInt64, _ up: UInt64) {
        defer { counterSample = (down, up) }
        guard let previous = counterSample, down >= previous.0, up >= previous.1 else { return }
        let received = down - previous.0
        let sent = up - previous.1
        downloaded += received
        uploaded += sent
        traffic.append(.init(download: Double(received), upload: Double(sent)))
        if traffic.count > 60 { traffic.removeFirst(traffic.count - 60) }
    }
}
