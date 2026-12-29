import LocalAuthentication

struct Gate {
    func check(then onSuccess: (LAContext) throws -> Void) async throws {
        let context = LAContext()
        guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock") else {
            throw GateError.failed
        }
        try onSuccess(context)
    }
}
