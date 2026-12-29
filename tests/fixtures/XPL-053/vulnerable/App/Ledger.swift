import FMDB

func find(_ db: FMDatabase, name: String) throws -> FMResultSet {
    return try db.executeQuery("SELECT * FROM ledger WHERE name = '\(name)'", values: nil)
}
