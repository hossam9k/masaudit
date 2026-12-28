import CocoaLumberjackSwift
import os

struct Login {
    let logger = Logger(subsystem: "com.demo", category: "login")

    func submit(password: String, token: String) {
        logger.info("token \(token, privacy: .public)")
        DDLogInfo("token \(token)")
        AppLog.d("password \(password)")
    }
}
