import SQLite3

final class AccountStore {
    var db: OpaquePointer?

    func find(name: String) {
        let sql = "SELECT * FROM accounts WHERE name = '\(name)'"
        var statement: OpaquePointer?
        sqlite3_prepare_v2(db, sql, -1, &statement, nil)
    }

    func remove(name: String) {
        sqlite3_exec(db, "DELETE FROM accounts WHERE name = '" + name + "'", nil, nil, nil)
    }

    func rename(from: String, to: String) {
        let sql = String(format: "UPDATE accounts SET name = '%@' WHERE id = %d", to, 3)
        sqlite3_exec(db, sql, nil, nil, nil)
    }
}
