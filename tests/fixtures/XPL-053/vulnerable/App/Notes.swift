import SQLite

func search(_ db: Connection, text: String) throws {
    try db.run("DELETE FROM notes WHERE body LIKE '%\(text)%'")
}
