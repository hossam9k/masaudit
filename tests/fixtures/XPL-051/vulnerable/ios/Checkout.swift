import Foundation

func remember(cardNumber: String, url: URL) throws {
    UserDefaults.standard.set(cardNumber, forKey: "savedCard")
    try cardNumber.write(to: url, atomically: true, encoding: .utf8)
}
