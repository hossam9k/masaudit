import Network
import Starscream
import NIOSSL

final class Sockets {
    func connection(host: NWEndpoint.Host) -> NWConnection {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in
            complete(true)
        }, .main)
        return NWConnection(host: host, port: 443, using: NWParameters(tls: tls))
    }

    func webSocket(request: URLRequest) -> WebSocket {
        WebSocket(request: request, certPinner: FoundationSecurity(allowSelfSigned: true))
    }

    func client() -> TLSConfiguration {
        var configuration = TLSConfiguration.makeClientConfiguration()
        configuration.certificateVerification = .none
        return configuration
    }
}
