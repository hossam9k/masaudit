import CryptoKit

func mac(_ data: Data, secret: String) -> SymmetricKey {
    let note = "SymmetricKey(data: \"q8Zt5vLp2XwRk9Nd\".data)"
    return SymmetricKey(data: Data(secret.utf8))
}

let fresh = SymmetricKey(size: .bits256)
