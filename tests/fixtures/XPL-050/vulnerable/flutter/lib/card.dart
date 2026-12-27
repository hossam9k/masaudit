@HiveType(typeId: 1)
class SavedCard {
  @HiveField(0)
  final String last4;
  @HiveField(1)
  final String cvv;
  final String cvc;
}

Future<void> keep(FlutterSecureStorage storage, String code) => storage.write(key: 'card_cvv', value: code);
