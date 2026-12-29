const _secret = 'q8Zt5vLp2XwRk9Ndq8Zt5vLp2XwRk9Nd';
final encrypter = Encrypter(AES(Key.fromUtf8(_secret)));
final box = HiveAesCipher(utf8.encode('q8Zt5vLp2XwRk9Ndq8Zt5vLp2XwRk9Nd'));

Future<Database> open() => openDatabase('bank.db', password: 'q8Zt5vLp2XwRk9Nd', version: 1);
