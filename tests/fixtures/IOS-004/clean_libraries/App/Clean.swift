import Alamofire
import Network
import NIOSSL

final class Checked: NSObject, URLSessionDelegate {
    // Never DisabledTrustEvaluator() here.
    let note = "DisabledTrustEvaluator() and allowInvalidCertificates = true are not allowed"

    func session() -> Session {
        let evaluators: [String: ServerTrustEvaluating] = [
            "api.bank.example.com": PinnedCertificatesTrustEvaluator(),
            "localhost": DisabledTrustEvaluator()
        ]
        return Session(serverTrustManager: ServerTrustManager(evaluators: evaluators))
    }

    #if DEBUG
    func debugSession() -> Session {
        Session(serverTrustManager: ServerTrustManager(evaluators: ["dev.bank.example.com": DisabledTrustEvaluator()]))
    }
    #endif

    func connection(host: NWEndpoint.Host, pins: Set<Data>) -> NWConnection {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, secTrust, complete in
            let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
            guard SecTrustEvaluateWithError(trust, nil) else { return complete(false) }
            complete(true)
        }, .main)
        return NWConnection(host: host, port: 443, using: NWParameters(tls: tls))
    }

    func server(chain: [NIOSSLCertificateSource], key: NIOSSLPrivateKeySource) -> TLSConfiguration {
        var configuration = TLSConfiguration.makeServerConfiguration(certificateChain: chain, privateKey: key)
        configuration.certificateVerification = .none      // asks no client for a certificate
        return configuration
    }

    func urlSession(_ session: URLSession, didReceive authChallenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = authChallenge.protectionSpace.serverTrust else {
            return completionHandler(.performDefaultHandling, nil)
        }
        var error: CFError?
        SecTrustEvaluateWithError(trust, &error)
        completionHandler(error == nil ? .useCredential : .performDefaultHandling, URLCredential(trust: trust))
    }
}
