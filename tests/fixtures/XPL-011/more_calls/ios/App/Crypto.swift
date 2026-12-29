import CommonCrypto
import CryptoKit

enum Secrets {
    static let macKey = "q8Zt5vLp2XwRk9Nd"
}

func mac(_ data: Data) -> Data {
    let key = SymmetricKey(data: Data(Secrets.macKey.utf8))
    return Data(HMAC<SHA256>.authenticationCode(for: data, using: key))
}

func realm() -> Realm.Configuration {
    Realm.Configuration(encryptionKey: "q8Zt5vLp2XwRk9Ndq8Zt5vLp2XwRk9Ndq8Zt5vLp2XwRk9Ndq8Zt5vLp2XwRk9Nd".data(using: .utf8))
}
