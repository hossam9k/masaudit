import 'package:sqflite/sqflite.dart';

class AccountStore {
  AccountStore(this.db);
  final Database db;

  Future<List<Map<String, Object?>>> find(String name) {
    return db.rawQuery("SELECT * FROM accounts WHERE name = '$name'");
  }

  Future<List<Map<String, Object?>>> list(String name) =>
      db.query('accounts', where: "name = '${name.trim()}'");

  Future<int> remove(String name) =>
      db.rawDelete('DELETE FROM accounts WHERE name = "' + name + '"');

  Future<void> rename(String name) async {
    await db.execute("UPDATE accounts SET name = '$name'");
  }
}
