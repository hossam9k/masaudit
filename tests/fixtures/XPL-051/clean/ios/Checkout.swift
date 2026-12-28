import Foundation

func remember(cardNumber: String) {
    keychain.set(cardNumber, forKey: "savedCard")
    UserDefaults.standard.set(true, forKey: "rememberCardNumber")
}
