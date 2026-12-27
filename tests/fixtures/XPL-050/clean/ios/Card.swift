import SwiftData

@Model
final class Sale {
    var paymentId: String
    @Transient var cvv: String = ""
    func check() {
        var cvc: String = field.text
        validate(cvc)
    }
}

struct CardForm: View {
    @State var cvv: String = ""
}
