import Foundation

final class Folders {
    private static var documents: URL = {
        return FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
    }()
    private static var support: URL = {
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
    }()

    static func database() -> URL { support.appendingPathComponent("tasks.sqlite") }
    static func backups() -> URL { support.appendingPathComponent("DatabaseBackups") }
}
