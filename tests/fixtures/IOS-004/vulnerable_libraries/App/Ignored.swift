import Foundation

final class IgnoresTheResult: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive authChallenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = authChallenge.protectionSpace.serverTrust else {
            return completionHandler(.performDefaultHandling, nil)
        }
        var error: CFError?
        SecTrustEvaluateWithError(trust, &error)
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func trustAnyway(_ trust: SecTrust) -> Bool {
        SecTrustSetExceptions(trust, SecTrustCopyExceptions(trust))
        return SecTrustEvaluateWithError(trust, nil)
    }
}
