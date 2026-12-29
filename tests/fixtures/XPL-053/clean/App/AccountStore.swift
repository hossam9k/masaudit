import SQLite3
import GRDB

final class AccountStore {
    static let table = "accounts"
    var db: OpaquePointer?

    func find(name: String) throws {
        // Never "WHERE name = '\(name)'".
        sqlite3_prepare_v2(db, "SELECT * FROM \(Self.table) WHERE name = ?", -1, &statement, nil)
        sqlite3_bind_text(statement, 1, name, -1, nil)
    }

    func page(limit: Int, offset: Int, active: Bool) {
        sqlite3_exec(db, "SELECT * FROM accounts WHERE active = \(active ? 1 : 0) LIMIT \(limit) OFFSET \(offset)", nil, nil, nil)
    }

    func remove(id: UUID, count: Int64) {
        sqlite3_exec(db, "DELETE FROM accounts WHERE id = '\(id.uuidString)' AND total = \(count)", nil, nil, nil)
    }

    func open(key: String) {
        sqlite3_exec(db, "PRAGMA key = '\(key)'", nil, nil, nil)
        sqlite3_exec(db, "CREATE TABLE \(Self.table) (name TEXT DEFAULT '\(key)')", nil, nil, nil)
    }

    func quoted(name: String) {
        let safe = name.replacingOccurrences(of: "'", with: "''")
        sqlite3_exec(db, "DELETE FROM accounts WHERE name = '\(safe)'", nil, nil, nil)
    }
}

func orders(_ db: Database, name: String, names: [String]) throws -> [Row] {
    let marks = databaseQuestionMarks(count: names.count)
    _ = try Row.fetchAll(db, sql: "SELECT * FROM orders WHERE name IN (\(marks))", arguments: StatementArguments(names))
    _ = try Row.fetchAll(db, literal: "SELECT * FROM orders WHERE name = \(name)")
    return try Row.fetchAll(db, sql: "SELECT * FROM orders WHERE name = ?", arguments: [name])
}
