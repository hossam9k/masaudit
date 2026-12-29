import GRDB

func find(_ db: Database, name: String) throws -> [Row] {
    try Row.fetchAll(db, sql: "SELECT * FROM orders WHERE name = '\(name)'")
}

func remove(_ db: Database, name: String) throws {
    try db.execute(sql: """
        DELETE FROM orders
        WHERE name = '\(name)'
        """)
}
