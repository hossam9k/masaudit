import RealmSwift

class SavedCard: Object {
    @Persisted var last4: String
    @Persisted var cvv: String
}

func save(cvc: String) {
    UserDefaults.standard.set(cvc, forKey: "cardCvc")
}
