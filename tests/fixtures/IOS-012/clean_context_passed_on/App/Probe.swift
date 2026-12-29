import LocalAuthentication
import KeychainAccess

struct Probe {
    func save() throws {
        try Keychain(service: "vault")
            .accessibility(.whenPasscodeSetThisDeviceOnly, authenticationPolicy: [.biometryCurrentSet])
            .set("1", key: "probe")
    }

    func read(with context: LAContext) throws -> String? {
        try Keychain(service: "vault").authenticationContext(context).get("probe")
    }
}
