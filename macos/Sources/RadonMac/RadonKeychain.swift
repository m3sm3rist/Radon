import Foundation
import Security

/// Uses the user's macOS Keychain and its code-signing access controls.
/// No fallback to a new plaintext file if Keychain access is denied.
enum RadonKeychain {
    private static func query(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "app.radon.local-credentials",
         kSecAttrAccount as String: name,
         kSecAttrSynchronizable as String: false]
    }

    static func read(_ name: String) throws -> Data? {
        var query = query(name)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        try check(status)
        guard let data = item as? Data else { throw RadonError("Не удалось прочитать данные из Связки ключей.") }
        return data
    }

    static func store(_ data: Data, as name: String) throws {
        let key = query(name)
        var item = key
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        item[kSecValueData as String] = data
        let status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let attributes: [String: Any] = [kSecValueData as String: data, kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
            try check(SecItemUpdate(key as CFDictionary, attributes as CFDictionary))
        } else {
            try check(status)
        }
    }

    private static func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else {
            throw RadonError("Связка ключей macOS недоступна (код \(status)).")
        }
    }

    static func migrate(_ name: String, from path: URL) throws {
        // Upgrade the attributes of pre-0.10.9 entries, not just newly saved profiles.
        let policy: [String: Any] = [kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        let status = SecItemUpdate(query(name) as CFDictionary, policy as CFDictionary)
        if status != errSecItemNotFound { try check(status) }
        guard FileManager.default.fileExists(atPath: path.path) else { return }
        if try read(name) == nil {
            let legacy = try Data(contentsOf: path)
            try store(legacy, as: name)
            guard try read(name) == legacy else { throw RadonError("Не удалось подтвердить перенос в Связку ключей.") }
        }
        try FileManager.default.removeItem(at: path)
    }
}
