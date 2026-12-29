import Security

enum Migration {
    static func oldItems(service: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked
        ]
    }

    static func move(service: String) -> OSStatus {
        let to = [kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        return SecItemUpdate(oldItems(service: service) as CFDictionary, to as CFDictionary)
    }

    static func find() -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock
        ]
        return SecItemCopyMatching(query as CFDictionary, nil)
    }
}
