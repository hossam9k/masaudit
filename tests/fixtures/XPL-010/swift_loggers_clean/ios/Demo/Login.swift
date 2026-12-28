import os

struct Login {
    let logger = Logger(subsystem: "com.demo", category: "login")

    func submit(password: String, token: String, user: String) {
        logger.info("token \(token)")
        logger.info("token \(token, privacy: .private) for \(user, privacy: .public)")
        logger.info("token length \(token.count, privacy: .public)")
        AppLog.d("password \(password)")
    }
}
