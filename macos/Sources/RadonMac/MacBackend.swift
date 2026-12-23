import AppKit
import CoreWLAN
import CryptoKit
import Darwin
import Foundation

struct RadonError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

enum Transport: String, CaseIterable, Identifiable, Codable {
    case wg, awg, masque
    var id: String { rawValue }
    var title: String {
        switch self {
        case .wg: "WireGuard"
        case .awg: "AmneziaWG"
        case .masque: "MASQUE"
        }
    }
    var symbol: String {
        switch self {
        case .wg: "link"
        case .awg: "shield.lefthalf.filled"
        case .masque: "square.3.layers.3d"
        }
    }
}

enum Preset: String, CaseIterable, Identifiable, Codable {
    case classic, light, random
    var id: String { rawValue }
    var title: String {
        switch self {
        case .classic: "Классический"
        case .light: "Лёгкий"
        case .random: "Без I1"
        }
    }
}
struct Endpoint: Codable, Identifiable, Equatable {
    let address: String
    let rttMS: Double
    let variant: String?
    var id: String { address }
    var title: String { variant == "h2" ? "HTTP/2" : variant == "quic" ? "QUIC" : "UDP" }

    static let defaultHost = "engage.cloudflareclient.com"
    static let defaultPorts = [2408, 500, 1701, 4500]
    static let defaults: [Endpoint] = defaultPorts.map {
        Endpoint(address: "\(defaultHost):\($0)", rttMS: 0, variant: nil)
    }

    var isDefault: Bool {
        guard address.hasPrefix(Endpoint.defaultHost + ":") else { return false }
        return Endpoint.defaultPorts.contains { address == "\(Endpoint.defaultHost):\($0)" }
    }

    var defaultDetail: String? {
        guard isDefault, let port = Int(address.split(separator: ":").last ?? "") else { return nil }
        return port == 2408 ? "Стандартный порт · UDP \(port)" : "Резервный порт · UDP \(port)"
    }
}

enum EndpointResolver {
    static func validIPv4(_ value: String, external: Bool = true) -> Bool {
        var address = in_addr()
        guard !value.utf8.contains(0), inet_pton(AF_INET, value, &address) == 1 else { return false }
        let parts = value.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else { return false }
        let x = parts[0], y = parts[1], z = parts[2]
        guard x > 0, x < 224, x != 127, !(x == 169 && y == 254) else { return false }
        if !external { return true }
        if x == 10 || (x == 172 && (16...31).contains(y)) || (x == 100 && (64...127).contains(y)) { return false }
        if x == 192 && (y == 168 || (y == 0 && (z == 0 || z == 2)) || (y == 88 && z == 99)) { return false }
        if x == 198 && (y == 18 || y == 19 || (y == 51 && z == 100)) { return false }
        return !(x == 203 && y == 0 && z == 113)
    }
    static func validIPv6(_ value: String, external: Bool = true) -> Bool {
        var address = in6_addr()
        guard !value.utf8.contains(0), inet_pton(AF_INET6, value, &address) == 1 else { return false }
        let b = withUnsafeBytes(of: &address) { Array($0) }
        if !external && (b[0] & 0xfe) == 0xfc { return true }
        return (b[0] & 0xe0) == 0x20 && !(b[0] == 32 && (b[1] == 2 || (b[1] == 1 && b[2] == 13 && b[3] == 184)))
    }

    static func ipv4(host: String) throws -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, nil, &hints, &result)
        guard status == 0, let head = result else {
            throw RadonError("Не удалось определить IPv4-адрес \(host).")
        }
        defer { freeaddrinfo(head) }
        var addresses: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = head
        while let item = cursor {
            if let address = item.pointee.ai_addr {
                var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let length = item.pointee.ai_addrlen
                let resolved = buffer.withUnsafeMutableBufferPointer {
                    getnameinfo(address, length, $0.baseAddress, socklen_t($0.count), nil, 0, NI_NUMERICHOST)
                }
                if resolved == 0 {
                    let value = String(cString: buffer)
                    if validIPv4(value), !addresses.contains(value) { addresses.append(value) }
                }
            }
            cursor = item.pointee.ai_next
        }
        guard !addresses.isEmpty else { throw RadonError("Не удалось определить IPv4-адрес \(host).") }
        return addresses
    }

    static func resolve(_ address: String) throws -> String {
        let separator = address.lastIndex(of: ":")
        guard let separator, separator != address.startIndex, separator != address.index(before: address.endIndex) else {
            throw RadonError("Некорректный адрес эндпоинта.")
        }
        let host = String(address[..<separator])
        let port = String(address[address.index(after: separator)...])
        guard let number = Int(port), (1...65535).contains(number) else {
            throw RadonError("Некорректный порт эндпоинта.")
        }
        if host.hasPrefix("["), host.hasSuffix("]"), validIPv6(String(host.dropFirst().dropLast())) { return address }
        if validIPv4(host) { return address }
        guard host.range(of: #"^[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z]$"#, options: .regularExpression) != nil else {
            throw RadonError("Нужен корректный публичный адрес эндпоинта.")
        }
        guard let resolved = try ipv4(host: host).first else {
            throw RadonError("Не удалось определить IPv4-адрес \(host).")
        }
        return "\(resolved):\(number)"
    }
}

struct DNSProvider: Identifiable {
    let id: String
    let name: String
    let host: String
    let ip: String
    let ai: Bool
    static let all: [Self] = [
        .init(id: "cloudflare", name: "Cloudflare", host: "cloudflare-dns.com", ip: "1.1.1.1", ai: false),
        .init(id: "google", name: "Google Public DNS", host: "dns.google", ip: "8.8.8.8", ai: false),
        .init(id: "quad9", name: "Quad9", host: "dns.quad9.net", ip: "9.9.9.9", ai: false),
        .init(id: "geohide", name: "GeoHide", host: "dns.geohide.ru", ip: "", ai: true),
        .init(id: "magicdns", name: "Magic DNS", host: "dns.magicdns.ru", ip: "", ai: true),
        .init(id: "dns-ai", name: "DNS AI", host: "dns.dns-ai.ru", ip: "", ai: true),
        .init(id: "dagami", name: "Dagami", host: "dns.dagami.ru", ip: "", ai: true),
        .init(id: "bezmezhau", name: "Без межаў", host: "dns.bezmezhau.com", ip: "", ai: true),
        .init(id: "malw", name: "malw.link", host: "dns.malw.link", ip: "", ai: true)
    ]
}

struct ProxyProfile: Codable, Identifiable {
    var id = UUID()
    let uri: String
    let host: String
    let port: Int
    var title: String {
        guard let fragment = URLComponents(string: uri)?.fragment, !fragment.isEmpty else { return host }
        return String(fragment.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }.prefix(70))
    }
    var kind: String { uri.components(separatedBy: "://").first?.uppercased() ?? "SOCKS5" }
}

enum AppRoute: String, Codable, CaseIterable, Identifiable {
    case warp, proxy, bypass
    var id: String { rawValue }
    var title: String {
        switch self {
        case .warp: "WARP"
        case .proxy: "WARP с прокси"
        case .bypass: "Вне VPN"
        }
    }
}

struct InstalledApp: Identifiable {
    let id: String
    let name: String
    let detail: String
    let url: URL
    let icon: NSImage?
}

enum InstalledApps {
    static func scan() -> [InstalledApp] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let folders = ["/Applications", "/Applications/Utilities", "/System/Applications",
                       "/System/Applications/Utilities", home + "/Applications"]
        var seen = Set<String>()
        var result: [InstalledApp] = []
        for folder in folders {
            guard let entries = try? FileManager.default.contentsOfDirectory(atPath: folder) else { continue }
            for entry in entries where entry.hasSuffix(".app") {
                let url = URL(fileURLWithPath: folder).appendingPathComponent(entry)
                guard let bundle = Bundle(url: url) else { continue }
                let id = bundle.bundleIdentifier ?? url.path
                guard !seen.contains(id), id != Bundle.main.bundleIdentifier else { continue }
                seen.insert(id)
                let name = bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String
                    ?? bundle.object(forInfoDictionaryKey: "CFBundleName") as? String
                    ?? url.deletingPathExtension().lastPathComponent
                let icon = NSWorkspace.shared.icon(forFile: url.path)
                icon.size = NSSize(width: 28, height: 28)
                result.append(.init(id: id, name: name, detail: id, url: url, icon: icon))
            }
        }
        return result.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
}

struct ExitRoute: Decodable, Identifiable {
    struct Result: Decodable {
        let ip: String?
        let country: String?
        let ms: Int
        let status: String
        var countryName: String? {
            guard let country, country.count == 2, country != "XX" else { return nil }
            let flag = country.unicodeScalars.compactMap { UnicodeScalar(127397 + $0.value) }.map(String.init).joined()
            return flag + " " + (Locale(identifier: "ru").localizedString(forRegionCode: country) ?? country)
        }
    }
    let route: String
    let v4: Result
    let v6: Result
    var id: String { route }
}

struct DNSComparison: Decodable {
    struct Records: Decodable {
        let status: String
        let records: [String]?
        let ms: Int
    }
    struct Resolver: Decodable {
        let A: Records
        let AAAA: Records
    }
    let selected: Resolver
    let reference: Resolver
}

struct WiFiAddress: Equatable {
    let device: String
    let prefix: String
    let network: Data?
    var host: String { String(prefix.split(separator: "/")[0]) }

    static func current() -> Self? {
        guard let wifi = CWWiFiClient.shared().interface(), wifi.powerOn(),
              let name = wifi.interfaceName else { return nil }
        var entries: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&entries) == 0 else { return nil }
        defer { freeifaddrs(entries) }
        var cursor = entries
        while let entry = cursor {
            let item = entry.pointee
            cursor = item.ifa_next
            guard String(cString: item.ifa_name) == name,
                  let address = item.ifa_addr, address.pointee.sa_family == AF_INET,
                  let mask = item.ifa_netmask else { continue }
            let addr = UnsafeRawPointer(address).load(as: sockaddr_in.self).sin_addr.s_addr
            let bits = UnsafeRawPointer(mask).load(as: sockaddr_in.self).sin_addr.s_addr.nonzeroBitCount
            let bytes = withUnsafeBytes(of: addr) { Array($0) }
            guard bytes[0] == 10 || bytes[0] == 192 && bytes[1] == 168 ||
                    bytes[0] == 172 && (16...31).contains(bytes[1]) else { continue }
            let host = bytes.map(String.init).joined(separator: ".")
            return Self(device: name, prefix: "\(host)/\(bits)", network: wifi.bssid().map { Data($0.utf8) })
        }
        return nil
    }
}

struct ToolResult {
    let status: Int32
    let output: String
    func checked() throws -> String {
        guard status == 0 else {
            let lines = output.split(whereSeparator: \.isNewline).suffix(4).joined(separator: "\n")
            throw RadonError(lines.isEmpty ? "Утилита завершилась с кодом \(status)." : lines)
        }
        return output
    }
}

enum RadonHelper {
    static let version = "6"
    static var label: String { "app.radon.helper.\(getuid())" }
    static var binaryPath: String { "/Library/PrivilegedHelperTools/\(label)" }
    static var plistPath: String { "/Library/LaunchDaemons/\(label).plist" }
    static var socketPath: String { "/var/run/radon-helper-\(getuid()).sock" }
    static var bundledPath: String? { Bundle.main.url(forAuxiliaryExecutable: "radon-helper")?.path }

    struct Reply: Decodable, Sendable {
        let ok: Bool
        let version: String?
        let error: String?
        let status: Int?
        let output: String?
        let interface: String?
        let directory: String?
        let changed: Bool?
    }

    static func request(_ body: [String: Any], timeout: TimeInterval = 180) async throws -> Reply {
        let payload = try JSONSerialization.data(withJSONObject: body)
        return try await Task.detached {
            try send(payload, timeout: timeout)
        }.value
    }

    static func clearSystemProxy() async throws -> Reply {
        try await request(["action": "system-proxy-clear"], timeout: 60)
    }

    static func clearSystemProxySync() {
        guard let payload = try? JSONSerialization.data(withJSONObject: ["action": "system-proxy-clear"]) else { return }
        _ = try? send(payload, timeout: 2)
    }

    private static func send(_ payload: Data, timeout: TimeInterval) throws -> Reply {
        let path = socketPath
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw RadonError("Не удалось открыть сокет помощника Radon.") }
        defer { close(descriptor) }

        var address = sockaddr_un()
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        address.sun_family = sa_family_t(AF_UNIX)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard path.utf8.count < capacity else { throw RadonError("Слишком длинный путь сокета помощника.") }
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: capacity) { destination in
                for (index, byte) in path.utf8.enumerated() { destination[index] = CChar(bitPattern: byte) }
            }
        }

        var wait = timeval()
        wait.tv_sec = Int(timeout)
        wait.tv_usec = 0
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))

        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0 else { throw RadonError("Помощник Radon не запущен.") }

        var peerUID: uid_t = 1
        var peerGID: gid_t = 1
        guard getpeereid(descriptor, &peerUID, &peerGID) == 0, peerUID == 0 else {
            throw RadonError("Сокет не принадлежит системному помощнику Radon.")
        }

        var message = payload
        message.append(0x0a)
        let sent = message.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return 0 }
            var offset = 0
            while offset < raw.count {
                let written = Darwin.write(descriptor, base.advanced(by: offset), raw.count - offset)
                if written <= 0 { break }
                offset += written
            }
            return offset
        }
        guard sent == message.count else { throw RadonError("Не удалось отправить запрос помощнику Radon.") }

        var response = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let received = Darwin.read(descriptor, &buffer, buffer.count)
            if received < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK { throw RadonError("Помощник Radon не отвечает.") }
                break
            }
            if received == 0 { break }
            buffer.withUnsafeBufferPointer { raw in
                if let base = raw.baseAddress { response.append(base, count: received) }
            }
            guard response.count <= 128 * 1024 else { throw RadonError("Слишком большой ответ помощника.") }
        }
        guard !response.isEmpty else { throw RadonError("Помощник Radon не отвечает.") }
        return try JSONDecoder().decode(Reply.self, from: response)
    }

    static func isCurrent() async -> Bool {
        guard let reply = try? await request(["action": "ping"], timeout: 3) else { return false }
        return reply.ok && reply.version == version
    }

    static func install() async throws {
        guard let bundled = bundledPath else { throw RadonError("В сборке Radon нет помощника для macOS.") }
        let signature = try await MacCommand.run("/usr/bin/codesign", ["-d", "--verbose=4", Bundle.main.bundleURL.path]).checked()
        guard let hash = signature.split(whereSeparator: \.isNewline).first(where: { $0.hasPrefix("CDHash=") })
            .map({ String($0.dropFirst(7)) }), hash.range(of: #"^[a-f0-9]{40}$"#, options: .regularExpression) != nil else {
            throw RadonError("Radon должен быть подписан перед установкой помощника.")
        }
        let team = signature.split(whereSeparator: \.isNewline).first { $0.hasPrefix("TeamIdentifier=") }
            .map { String($0.dropFirst("TeamIdentifier=".count)) } ?? ""
        let requirement: String
        if team.range(of: #"^[A-Z0-9]{10}$"#, options: .regularExpression) != nil {
            let rule = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" and identifier \"app.radon.helper\""
            requirement = "-R " + MacCommand.quote(rule)
        } else {
            #if RADON_LOCAL
            guard signature.contains("Signature=adhoc") else { throw RadonError("Неизвестная подпись сборки.") }
            requirement = ""
            #else
            throw RadonError("Не найден Team ID релизной сборки.")
            #endif
        }
        let digest = SHA256.hash(data: try Data(contentsOf: URL(fileURLWithPath: bundled)))
            .map { String(format: "%02x", Int($0)) }.joined()
        let plist: [String: Any] = [
            "Label": label,
            "ProgramArguments": [binaryPath, "--uid", String(getuid()), "--client-hash", hash],
            "RunAtLoad": true,
            "KeepAlive": true,
            "ProcessType": "Background",
            "ThrottleInterval": 5
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        // The launchd plist never passes through a user-writable file. Verify
        // the staged helper after copying it into a private root directory.
        let script = """
        set -eu
        umask 077
        stage=$(/usr/bin/mktemp -d /private/var/tmp/radon-install.XXXXXXXX)
        trap '/bin/rm -rf "$stage"' EXIT
        /bin/cp \(MacCommand.quote(bundled)) "$stage/helper"
        printf '%s  %s\\n' \(MacCommand.quote(digest)) "$stage/helper" | /usr/bin/shasum -a 256 -c -
        /usr/bin/codesign --verify --strict \(requirement) "$stage/helper"
        printf '%s' \(MacCommand.quote(data.base64EncodedString())) | /usr/bin/base64 -D > "$stage/launch.plist"
        /usr/bin/plutil -lint "$stage/launch.plist"
        if [ -L /Library/PrivilegedHelperTools ] || [ -L /Library/LaunchDaemons ]; then exit 1; fi
        /usr/bin/install -d -o root -g wheel -m 755 /Library/PrivilegedHelperTools
        /usr/sbin/chown root:wheel "$stage/helper" "$stage/launch.plist"
        /bin/chmod 755 "$stage/helper"
        /bin/chmod 644 "$stage/launch.plist"
        /bin/launchctl bootout system/\(label) >/dev/null 2>&1 || true
        /bin/mv -fh "$stage/helper" \(MacCommand.quote(binaryPath))
        /bin/mv -fh "$stage/launch.plist" \(MacCommand.quote(plistPath))
        /bin/launchctl bootstrap system \(MacCommand.quote(plistPath))
        """
        _ = try await MacCommand.elevated(script)
        for _ in 0..<50 {
            if await isCurrent() { return }
            try await Task.sleep(for: .milliseconds(200))
        }
        throw RadonError("Помощник Radon установлен, но не запустился.")
    }

    static func remove() async throws {
        if await isCurrent() {
            let reply = try await clearSystemProxy()
            guard reply.ok else { throw RadonError(reply.error ?? "Не удалось восстановить прокси.") }
        }
        let script = """
        /bin/launchctl bootout system/\(label) >/dev/null 2>&1 || true
        if [ -f /var/db/radon-dns-\(getuid()).json ] || [ -f /var/db/radon-system-proxy-\(getuid()).json ]; then
            echo 'Не удалось завершить восстановление сети. Установите помощник заново.' >&2
            exit 1
        fi
        /bin/rm -f /var/db/radon-dns-\(getuid()).json.new /var/run/radon/\(getuid())-rn*.name /var/run/radon/\(getuid()).endpoint.new
        /bin/rm -f \(MacCommand.quote(plistPath)) \(MacCommand.quote(plistPath + ".new")) \(MacCommand.quote(binaryPath)) \(MacCommand.quote(binaryPath + ".new")) \(MacCommand.quote(socketPath))
        """
        _ = try await MacCommand.elevated(script)
    }
}

enum MacCommand {
    static func run(_ executable: String, _ arguments: [String], input: Data? = nil) async throws -> ToolResult {
        try await Task.detached {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = arguments
            let stdin = input.map { _ in Pipe() }
            process.standardInput = stdin.map { $0 as Any } ?? FileHandle.nullDevice
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = pipe
            try process.run()
            try? pipe.fileHandleForWriting.close()
            let writer: Task<Void, Error>?
            if let input, let stdin {
                try? stdin.fileHandleForReading.close()
                let handle = stdin.fileHandleForWriting
                writer = Task.detached {
                    defer { try? handle.close() }
                    try handle.write(contentsOf: input)
                }
            } else { writer = nil }
            let output = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            if process.terminationStatus == 0 { try await writer?.value }
            else { _ = try? await writer?.value }
            return ToolResult(status: process.terminationStatus, output: String(decoding: output, as: UTF8.self))
        }.value
    }

    static func elevated(_ script: String) async throws -> String {
        let wrapper = """
        on run argv
            do shell script (item 1 of argv) with administrator privileges without altering line endings
        end run
        """
        return try await run("/usr/bin/osascript", ["-e", wrapper, script]).checked()
    }

    static func quote(_ argument: String) -> String {
        "'" + argument.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}

@MainActor
final class StreamTool {
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private var forceStop: Task<Void, Never>?

    init(executable: String, arguments: [String], config: Data,
         receive: @escaping @MainActor (String) -> Void, finish: @escaping @MainActor (Int32) -> Void) throws {
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardInput = input
        process.standardOutput = output
        process.standardError = output
        try process.run()
        try? input.fileHandleForReading.close()
        try? output.fileHandleForWriting.close()
        let child = process
        let reader = output.fileHandleForReading
        Task.detached {
            do {
                for try await line in reader.bytes.lines { await receive(line) }
            } catch { }
            child.waitUntilExit()
            await finish(child.terminationStatus)
        }
        do { try send(config) } catch { stop(); throw error }
    }

    func send(_ line: String) throws { try send(Data(line.utf8)) }

    private func send(_ data: Data) throws {
        try input.fileHandleForWriting.write(contentsOf: data + Data([10]))
    }

    func stop() {
        try? input.fileHandleForWriting.close()
        guard process.isRunning, forceStop == nil else { return }
        forceStop = Task { [process] in
            try? await Task.sleep(for: .seconds(2))
            if process.isRunning { process.terminate() }
        }
    }

    deinit { try? input.fileHandleForWriting.close() }
}

struct RecordedTunnel: Codable {
    let name: String
    let transport: Transport
    let endpoint: Endpoint
    let preset: Preset
    let mtu: Int
    let interface: String
    var runtimeFolder: String?

    var marker: String? {
        MacTunnel.runtimeFolders.first { directory in
            (runtimeFolder == nil || runtimeFolder == directory)
                && MacTunnel.isActive(name: name, interface: interface, directory: directory)
        }.map { MacTunnel.markerPath(directory: $0, name: name) }
    }
}

enum MacTunnel {
    static let nativeFolder = "/var/run/radon"
    static let legacyFolders = ["/var/run/amneziawg", "/var/run/wireguard"]
    static let runtimeFolders = [nativeFolder] + legacyFolders
    private static var markerPrefix: String { "\(getuid())-" }

    struct Runtime: Identifiable {
        let name: String
        let directory: String
        let modified: Date
        var id: String { directory + "/" + name }
        var transport: Transport { directory.hasSuffix("/amneziawg") ? .awg : .wg }
    }

    struct StartResult {
        let output: String
        let status: Int32
        let interface: String?
        let directory: String?

        init(_ reply: RadonHelper.Reply) throws {
            guard let status = reply.status else { throw RadonError("Помощник не вернул статус запуска туннеля.") }
            self.status = Int32(status)
            self.output = reply.output ?? ""
            self.interface = reply.interface.flatMap { MacTunnel.validInterface($0) ? $0 : nil }
            self.directory = reply.directory.flatMap { MacTunnel.runtimeFolders.contains($0) ? $0 : nil }
        }
    }

    static func validInterface(_ name: String) -> Bool {
        name.range(of: "^utun[0-9]+$", options: .regularExpression) != nil
    }

    private static func attributes(_ path: String, type: FileAttributeType) -> Date? {
        guard let values = try? FileManager.default.attributesOfItem(atPath: path),
              values[.type] as? FileAttributeType == type,
              values[.ownerAccountID] as? Int == 0 else { return nil }
        return values[.modificationDate] as? Date
    }

    static func activeMarkers() -> [Runtime] {
        runtimeFolders.flatMap { directory -> [Runtime] in
            let files = (try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? []
            if directory == nativeFolder {
                return files.compactMap { file in
                    guard file.hasPrefix(markerPrefix), file.hasSuffix(".name") else { return nil }
                    let name = String(file.dropFirst(markerPrefix.count).dropLast(5))
                    guard name.range(of: #"^rn[a-f0-9]{10}$"#, options: .regularExpression) != nil,
                          let modified = attributes(directory + "/" + file, type: .typeRegular),
                          let interface = try? String(contentsOfFile: directory + "/" + file, encoding: .utf8)
                            .trimmingCharacters(in: .whitespacesAndNewlines),
                          validInterface(interface), if_nametoindex(interface) != 0 else { return nil }
                    return Runtime(name: name, directory: directory, modified: modified)
                }
            }
            let sockets = files.compactMap { file -> Date? in
                guard file.hasSuffix(".sock"),
                      validInterface(String(file.dropLast(5))),
                      if_nametoindex(String(file.dropLast(5))) != 0 else { return nil }
                return attributes(directory + "/" + file, type: .typeSocket)
            }
            return files.compactMap { file -> Runtime? in
                guard file.range(of: #"^rn[a-f0-9]{10}\.name$"#, options: .regularExpression) != nil,
                      let modified = attributes(directory + "/" + file, type: .typeRegular),
                      sockets.contains(where: { abs($0.timeIntervalSince(modified)) < 2 }) else { return nil }
                return Runtime(name: String(file.dropLast(5)), directory: directory, modified: modified)
            }
        }.sorted { $0.modified > $1.modified }
    }

    static func markerPath(directory: String, name: String) -> String {
        directory + "/" + (directory == nativeFolder ? markerPrefix : "") + name + ".name"
    }

    static func isActive(name: String, interface: String, directory: String) -> Bool {
        let path = markerPath(directory: directory, name: name)
        guard validInterface(interface), if_nametoindex(interface) != 0,
              let marker = attributes(path, type: .typeRegular) else { return false }
        if directory == nativeFolder {
            return (try? String(contentsOfFile: path, encoding: .utf8))?
                .trimmingCharacters(in: .whitespacesAndNewlines) == interface
        }
        guard let socket = attributes(directory + "/" + interface + ".sock", type: .typeSocket) else { return false }
        return abs(marker.timeIntervalSince(socket)) < 2
    }

    static func automaticMTU(for endpoint: String) async -> Int {
        let v6 = endpoint.hasPrefix("[")
        let host = v6 ? endpoint.split(separator: "]").first.map { String($0.dropFirst()) } :
            endpoint.split(separator: ":").first.map(String.init)
        guard let host, (v6 ? EndpointResolver.validIPv6(host) : EndpointResolver.validIPv4(host)), let route = try? await MacCommand.run("/sbin/route", ["-n", "get", v6 ? "-inet6" : "-inet", host]),
              let line = route.output.split(separator: "\n").first(where: { $0.contains("interface:") }),
              let interface = line.split(whereSeparator: \.isWhitespace).last,
              String(interface).range(of: #"^[a-zA-Z][a-zA-Z0-9]{0,14}$"#, options: .regularExpression) != nil,
              let info = try? await MacCommand.run("/sbin/ifconfig", [String(interface)]),
              let match = info.output.range(of: #"mtu [0-9]+"#, options: .regularExpression),
              let mtu = Int(info.output[match].dropFirst(4)) else { return 1280 }
        return min(1440, max(1280, mtu - (v6 ? 80 : 60)))
    }

    static func start(name: String, config: String) async throws -> StartResult {
        guard await RadonHelper.isCurrent() else { throw RadonError("Установите актуальный помощник Radon в настройках.") }
        let reply = try await RadonHelper.request(["action": "start", "name": name, "config": config])
        guard reply.ok else { throw RadonError(reply.error ?? "Помощник Radon отклонил запуск.") }
        return try StartResult(reply)
    }

    static func stop(_ session: RecordedTunnel) async throws -> String {
        guard await RadonHelper.isCurrent() else { throw RadonError("Установите актуальный помощник Radon в настройках.") }
        let reply = try await RadonHelper.request(["action": "stop", "name": session.name, "interface": session.interface])
        guard reply.ok else { throw RadonError(reply.error ?? "Помощник Radon отклонил остановку.") }
        return reply.output ?? ""
    }

    static func stopOrphans() async throws {
        guard await RadonHelper.isCurrent() else { throw RadonError("Установите актуальный помощник Radon в настройках.") }
        let reply = try await RadonHelper.request(["action": "stop-orphans"])
        guard reply.ok else { throw RadonError(reply.error ?? "Помощник Radon отклонил очистку.") }
    }

}

enum MacCounters {
    static func read(_ device: String) async throws -> (UInt64, UInt64) {
        try await Task.detached {
            var entries: UnsafeMutablePointer<ifaddrs>?
            guard getifaddrs(&entries) == 0 else { throw RadonError("Счётчики недоступны.") }
            defer { freeifaddrs(entries) }
            var cursor = entries
            while let node = cursor {
                let item = node.pointee
                cursor = item.ifa_next
                guard String(cString: item.ifa_name) == device, item.ifa_addr?.pointee.sa_family == UInt8(AF_LINK),
                      let raw = item.ifa_data else { continue }
                let data = raw.load(as: if_data.self)
                return (UInt64(data.ifi_ibytes), UInt64(data.ifi_obytes))
            }
            throw RadonError("Интерфейс недоступен.")
        }.value
    }
}
