import Alamofire

enum Api {
    static func session() -> Session {
        let evaluators: [String: ServerTrustEvaluating] = ["api.bank.example.com": DisabledTrustEvaluator()]
        return Session(serverTrustManager: ServerTrustManager(evaluators: evaluators))
    }
}
