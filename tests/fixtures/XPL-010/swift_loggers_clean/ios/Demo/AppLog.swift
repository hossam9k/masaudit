import os

enum AppLog {
    private static let logger = Logger(subsystem: "com.demo", category: "app")

    static func d(_ message: String) {
        logger.debug("\(message)")
    }
}
