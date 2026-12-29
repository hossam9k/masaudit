Future<Database> open(String password) => openDatabase('bank.db', password: password, version: 1);
final key = Key.fromBase64(Platform.environment['KEY']!);
