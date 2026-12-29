import Security

enum Store {
    static func item() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked
        ]
    }

    static func save() -> OSStatus {
        SecItemDelete(item() as CFDictionary)
        return SecItemAdd(item() as CFDictionary, nil)
    }

    static func loosen() -> OSStatus {
        let query = [kSecClass as String: kSecClassGenericPassword]
        let to = [kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock]
        return SecItemUpdate(query as CFDictionary, to as CFDictionary)
    }
}
