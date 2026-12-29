import 'package:sqflite/sqflite.dart';

const tableAccounts = 'accounts';
const columnName = 'name';

class AccountStore {
  AccountStore(this.db);
  final Database db;

  Future<List<Map<String, Object?>>> find(String name) {
    return db.query(tableAccounts, where: '$columnName = ?', whereArgs: [name]);
  }

  Future<int> remove(int id) => db.delete(tableAccounts, where: 'id = $id');

  Future<int> removeAll(List<String> names) {
    final marks = List.filled(names.length, '?').join(',');
    return db.rawDelete('DELETE FROM $tableAccounts WHERE $columnName IN ($marks)', names);
  }

  Future<void> drop(String table) => db.execute('DROP TABLE $table');
}
