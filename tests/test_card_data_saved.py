# SPDX-License-Identifier: Apache-2.0
"""XPL-050 and XPL-051: every way an app saves a card's security code, magnetic-stripe data, PIN block, or full
number, and the code that only looks like it. Each case is one file, and all the files of one kind are scanned together."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from masaudit import cli, engine  # noqa: E402

RULES = [r for r in engine.load_rules() if r.id in ("XPL-050", "XPL-051", "XPL-044", "XPL-031")]
EDITOR = "fun a(prefs: SharedPreferences, c: String, card: Card) { prefs.edit()%s.apply() }"
FILE = "fun a(f: File, dir: File, cvv: String, card: Card, track2: String) {\n%s\n}"
STREAM = "class S { void a(File f, Card card, String cvv, String track2) throws Exception {\n%s\n} }"
SWIFT = "func a(url: URL, p: String, cvv: String, card: Card, track2: String) throws {\n%s\n}"
REALM = "import RealmSwift\n"
SCHEMA = 'val s = "%s"'

SAVED = {
    "kt": {
        "room constructor": "@Entity(tableName = \"c\")\ndata class Card(\n  @PrimaryKey val id: Int,\n  val cvv: String,\n)",
        "room on one line, after an ignored field": "@Entity data class C(@PrimaryKey val id: Int, @Ignore val tmp: String, val cvv: String)",
        "room class body": "@Entity\nclass Card {\n  @PrimaryKey var id = 0\n  @Ignore var x = \"\"\n  lateinit var cvv: String\n}",
        "room body after a constructor": "@Entity\ndata class C(@PrimaryKey val id: Int) : Base(), Parcelable {\n  var cvv: String = \"\"\n}",
        "room parents on their own lines": "@Entity\ndata class C(@PrimaryKey val id: Int) :\n  Base(),\n  Parcelable {\n  var cvv: String = \"\"\n}",
        "room column name": "@Entity\ndata class C(@PrimaryKey val id: Int, @ColumnInfo(name = \"cvv\") val code: String)",
        "room embedded": "@Entity\ndata class O(@PrimaryKey val id: Int, @Embedded val card: PaidCard)\ndata class PaidCard(val last4: String, val cvv: String)",
        "room bytes": "@Entity\ndata class T(@PrimaryKey val id: Int, var pinBlock: ByteArray?)",
        "long name": "@Entity\ndata class C(@PrimaryKey val id: Int, val cardSecurityCode: String)",
        "realm interface": "class Card : RealmObject {\n  var cvv: String = \"\"\n}",
        "realm without types": "open class Card : RealmObject() {\n  var id = 0\n  var cvv = \"\"\n}",
        "realm after a constructor": "open class Card(\n  @PrimaryKey var id: String = \"\",\n  var cvv: String = \"\"\n) : RealmObject()",
        "sql": SCHEMA % "CREATE TABLE cards (id INTEGER PRIMARY KEY, cvv TEXT)",
        "sql int": SCHEMA % "CREATE TABLE cards (id INTEGER PRIMARY KEY, cvv INT)",
        "sql varchar": SCHEMA % "CREATE TABLE cards (id INTEGER PRIMARY KEY, cvv VARCHAR2(4), exp TEXT)",
        "sql template name": SCHEMA % "CREATE TABLE $T (id INTEGER PRIMARY KEY, cvv TEXT)",
        "sql joined name": 'val s = "CREATE TABLE " + TABLE + " (id INTEGER PRIMARY KEY, " + COL_CVV + " TEXT)"',
        "sql quoted semicolon": SCHEMA % "CREATE TABLE c (id INTEGER PRIMARY KEY, x TEXT DEFAULT ';', cvv TEXT)",
        "sql with an open end": 'val s = "CREATE TABLE cards (id INTEGER, cvv TEXT" + REST;',
        "sql built in pieces": 'var s = "CREATE TABLE cards (id INTEGER, "\ns += "cvv TEXT)"',
        "sql new column": SCHEMA % "ALTER TABLE cards ADD COLUMN cvv TEXT",
        "sql code suffix": SCHEMA % "CREATE TABLE cards (id INTEGER, card_cvv_code TEXT)",
        "prefs literal": EDITOR % '.putString("cvv", c)',
        "prefs path": EDITOR % '.putString("card.cvv", c)',
        "prefs template": EDITOR % '.putString("cvv_$id", c)',
        "prefs constant": EDITOR % ".putString(KEY_CVV, c)",
        "prefs qualified constant": EDITOR % ".putString(Keys.CARD_CVV, c)",
        "prefs qualified short constant": EDITOR % ".putString(Keys.CVV, c)",
        "prefs value": EDITOR % '.putString("c", card.cvv)',
        "datastore": 'val CODE = stringPreferencesKey("cvv")',
        "content values": 'fun a(db: SQLiteDatabase, c: String) { val v = ContentValues(); v.put("cvv", c); db.insert("cards", null, v) }',
        "mmkv": 'fun a(c: String) { MMKV.defaultMMKV().encode("cvv", c) }',
        "file": FILE % "f.writeText(cvv)",
        "file bytes": FILE % "f.writeBytes(cvv.encodeToByteArray())",
        "file encrypted": FILE % "f.writeBytes(encrypt(cvv))",
        "file template": FILE % 'f.writeText("cvv=${card.cvv}")',
        "file json": FILE % 'val o = JSONObject()\no.put("cvv", cvv)\nf.writeText(o.toString())',
        "file map": FILE % 'val o = mapOf(\n  "last4" to card.last4,\n  "cvv" to code\n)\nf.writeText(Json.encodeToString(o))',
        "file name": FILE % 'File(dir, "cvv.txt").writeText(code)',
        "file track": FILE % "val cardNumber = 1\nf.appendText(track2)",
        "file stream": 'fun a(c: Context, cvv: String) { c.openFileOutput("x", 0).use { it.write(cvv.toByteArray()) } }',
    },
    "java": {
        "room": "@Entity(tableName=\"t\")\npublic class Card {\n  @PrimaryKey public int id;\n  @ColumnInfo(name=\"c\")\n  public String cvv;\n}",
        "room int": "@Entity\npublic class Card {\n  @PrimaryKey public int id;\n  public int cvv;\n}",
        "room Integer": "@Entity\npublic class Card {\n  @PrimaryKey public int id;\n  public Integer cvv;\n}",
        "room several names": "@Entity\npublic class Card {\n  @PrimaryKey public int id;\n  public String last4, cvv;\n}",
        "realm": "public class Card extends RealmObject {\n  @PrimaryKey private String id;\n  private String cvv;\n}",
        "ormlite": "@DatabaseTable(tableName=\"t\")\npublic class Card {\n  @DatabaseField(\n    columnName = \"c\",\n    canBeNull = false)\n  private String cvv;\n}",
        "stream": STREAM % "FileOutputStream o = new FileOutputStream(f); o.write(cvv.getBytes());",
        "stream getter": STREAM % "FileOutputStream o = new FileOutputStream(f);\no.write(card.getCvv().getBytes(StandardCharsets.UTF_8));",
        "stream track": STREAM % "String cardNumber;\nFileOutputStream o = new FileOutputStream(f);\no.write(track2.getBytes());",
        "nio": STREAM % "Files.write(f.toPath(), cvv.getBytes());",
        "json": STREAM % 'JSONObject o = new JSONObject();\no.put("cvv", cvv);\nFileWriter w = new FileWriter(f);\nw.write(o.toString());',
    },
    "swift": {
        "swiftdata": "@Model\nfinal class Card {\n  var number: String\n  var cvv: String\n  init(cvv: String) { self.cvv = cvv }\n}",
        "realm": REALM + "class Card: Object {\n  @Persisted var number = \"\"\n  @Persisted var cvv: String\n}",
        "realm dynamic": REALM + "final class Card: Object, Codable {\n  @objc dynamic var cvv = \"\"\n}",
        "grdb": "struct Card: Codable, FetchableRecord, PersistableRecord {\n  var id: Int64?\n  var cvv: String\n}",
        "defaults": SWIFT % 'UserDefaults.standard.set(cvv, forKey: "c")',
        "defaults key": SWIFT % 'UserDefaults.standard.set(code, forKey: Keys.cvv)',
        "defaults on several lines": SWIFT % 'UserDefaults.standard.set(\n  code,\n  forKey: "cvv"\n)',
        "keychain": SWIFT % 'keychain.set(code, forKey: "cvv")',
        "keychain, called directly": SWIFT % "SecItemAdd([kSecClass: kSecClassGenericPassword, kSecValueData: Data(cvv.utf8)] as CFDictionary, nil)",
        "keychain item in a variable": SWIFT % 'let query: [String: Any] = [\n  kSecClass as String: kSecClassGenericPassword,\n'
                                       '  kSecValueData as String: cvv.data(using: .utf8)!\n]\nSecItemDelete(query as CFDictionary)\n'
                                       'let status = SecItemAdd(query as CFDictionary, nil)',
        "keychain data in a variable": SWIFT % 'guard let data = cvv.data(using: .utf8) else { return }\nlet query: [CFString: Any] = [\n'
                                       '  kSecAttrAccount: "card",\n  kSecValueData: data\n]\nSecItemAdd(query as CFDictionary, nil)',
        "keychain account": SWIFT % 'let query = [\n  kSecAttrAccount as String: "cvv",\n  kSecValueData as String: value\n] as [String: Any]\n'
                                    'SecItemAdd(query as CFDictionary, nil)',
        "keychain account constant": SWIFT % 'var query = base()\nquery[kSecAttrAccount as String] = Keys.cvv\nquery[kSecValueData as String] = value\n'
                                             'SecItemAdd(query as CFDictionary, nil)',
        "keychain update": SWIFT % 'let changes = [kSecValueData as String: Data(card.cvv.utf8)]\nSecItemUpdate(query as CFDictionary, changes as CFDictionary)',
        "write bytes": SWIFT % "try Data(cvv.utf8).write(to: url)",
        "app storage": 'struct V: View { @AppStorage("cvv") var c = "" }',
        "write": SWIFT % "try cvv.write(to: url, atomically: true, encoding: .utf8)",
        "write data": SWIFT % "try cvv.data(using: .utf8)!.write(to: url)",
        "write to a path": SWIFT % "try cvv.write(toFile: p, atomically: true, encoding: .utf8)",
        "write text": SWIFT % 'try "cvv=\\(card.cvv)".write(to: url, atomically: true, encoding: .utf8)',
        "write track": SWIFT % "let cardNumber = 1\ntry track2.write(to: url, atomically: true, encoding: .utf8)",
        "create file": SWIFT % "FileManager.default.createFile(atPath: p, contents: cvv.data(using: .utf8))",
        "dictionary key": SWIFT % 'let d: NSMutableDictionary = [:]\nd.setValue(code, forKey: "cvv")\nd.write(to: url, atomically: true)',
        "dictionary": SWIFT % 'let d = ["cvv": code] as NSDictionary\nd.write(to: url, atomically: true)',
        "json": SWIFT % 'let data = try JSONSerialization.data(withJSONObject: ["cvv": card.cvv])\ntry data.write(to: url)',
    },
    "m": {
        "defaults": '@implementation A\n- (void)a:(NSString *)c { [[NSUserDefaults standardUserDefaults] setObject:c forKey:@"cvv"]; }\n@end',
        "defaults constant": "@implementation A\n- (void)a:(NSString *)c { [defaults setObject:c forKey:kCvvKey]; }\n@end",
        "write": "@implementation A\n- (void)a:(NSString *)cvv { [cvv writeToFile:path atomically:YES encoding:4 error:nil]; }\n@end",
        "keychain": '@implementation A\n- (void)a:(NSString *)cvv {\n  NSDictionary *q = @{(__bridge id)kSecAttrAccount: @"card",\n'
                    '    (__bridge id)kSecValueData: [cvv dataUsingEncoding:NSUTF8StringEncoding]};\n  SecItemAdd((__bridge CFDictionaryRef)q, NULL);\n}\n@end',
        "keychain, built up": '@implementation A\n- (void)a:(NSData *)d {\n  NSMutableDictionary *q = [self base];\n'
                              '  q[(__bridge id)kSecAttrAccount] = @"cvv";\n  [q setObject:d forKey:(__bridge id)kSecValueData];\n'
                              '  SecItemAdd((__bridge CFDictionaryRef)q, NULL);\n}\n@end',
        "realm": "@interface Card : RLMObject\n@property NSString *number;\n@property (nonatomic, copy) NSString *cvv;\n@end",
    },
    "dart": {
        "hive": "@HiveType(typeId: 0)\nclass Card extends HiveObject {\n  @HiveField(0)\n  String number;\n  @HiveField(1)\n  String cvv;\n}",
        "hive int": "@HiveType(typeId: 0)\nclass Card {\n  @HiveField(0)\n  int? cvv;\n}",
        "hive freezed": "@freezed\n@HiveType(typeId: 0)\nclass Card with _$Card {\n  const factory Card({\n    @HiveField(1) required String cvv,\n  }) = _Card;\n}",
        "drift": "class Cards extends Table {\n  IntColumn get id => integer()();\n  TextColumn get cvv => text()();\n}",
        "isar": "@collection\nclass Card {\n  Id id = Isar.autoIncrement;\n  String? cvv;\n}",
        "prefs": "Future a(SharedPreferences prefs, String c) async { await prefs.setString(kCvvKey, c); }",
        "prefs instance": "Future a(String c) async { (await SharedPreferences.getInstance()).setString('cvv', c); }",
        "secure storage": "Future a(FlutterSecureStorage storage, String c) => storage.write(\n  key: 'cvv',\n  value: c,\n);",
        "secure storage, value first": "Future a(FlutterSecureStorage storage, String c) => storage.write(value: c, key: 'cvv');",
        "box": "Future a(Box box, String c) => box.put('cvv', c);",
        "file": "Future a(File file, String cvv) => file.writeAsString(jsonEncode({'cvv': cvv}));",
        "file bytes": "Future a(File file, String cvv) => file.writeAsBytes(utf8.encode(cvv));",
    },
    "ts": {
        "storage": "AsyncStorage.setItem('@card/cvv', value);",
        "storage object": "const a = (number, cvv) => AsyncStorage.setItem('card', JSON.stringify({ number, cvv }));",
        "secure store": "SecureStore.setItemAsync('cvv', value);",
        "mmkv": "mmkv.set(\n  'cvv',\n  value\n);",
        "keychain": "Keychain.setGenericPassword('card', cvv);",
        "file through a variable": "import RNFS from 'react-native-fs';\nconst a = (d) => { const o = { cvv: d.cvv }; return RNFS.writeFile(p, JSON.stringify(o)); };",
        "watermelon": "import { tableSchema } from '@nozbe/watermelondb';\ntableSchema({ name: 'cards', columns: [{ name: 'cvv', type: 'string' }] });",
        "typeorm": "@Entity('cards')\nexport class Card { @PrimaryGeneratedColumn() id: number; @Column() cvv: string; }",
        "realm": "import Realm from 'realm';\nconst C = { name: 'Card', properties: { id: 'int', cvv: { type: 'string' } } };",
    },
    "sq": {"sqldelight": "CREATE TABLE card (\n  id INTEGER PRIMARY KEY,\n  cvv TEXT NOT NULL\n);"},
}

NOT_SAVED = {
    "kt": {
        "ignored": "@Entity data class C(@PrimaryKey val id: Int, val holder: String, @Ignore val cvv: String)",
        "ignored getter": "@Entity\ndata class C(@PrimaryKey val id: Int) {\n  @get:Ignore\n  val cvv: String get() = \"\"\n}",
        "ignored in the entity": "@Entity(ignoredColumns = [\"cvv\"])\ndata class C(@PrimaryKey val id: Int, val cvv: String)",
        "the class after an entity": "@Entity data class Song(@PrimaryKey val id: Int)\nclass CardForm(val cvv: String)",
        "a class inside an entity": "@Entity\ndata class O(@PrimaryKey val id: Int) {\n  data class Request(val cvv: String)\n}",
        "a local variable": "@Entity\nclass C {\n  @PrimaryKey var id: Int = 0\n  fun x() {\n    val cvv: String = \"\"\n  }\n}",
        "a constant": "@Entity\ndata class C(@PrimaryKey val id: Int) {\n  companion object {\n    const val CVV: String = \"cvv\"\n  }\n}",
        "flags": "@Entity\ndata class C(@PrimaryKey val id: Int, val cvv: Boolean, val askCvv: Boolean, val requireCvv: Int, val hasCvv: Int)",
        "text after an open statement": 'val s = "CREATE TABLE cards (id INTEGER" + REST; val label = "cvv text"',
        "flag columns": SCHEMA % "CREATE TABLE cfg (id INTEGER PRIMARY KEY, require_cvv INTEGER, has_cvv INTEGER)",
        "about the code": "@Entity\ndata class C(@PrimaryKey val id: Int, val cvvResult: String, val cvvToken: String, val cvvLength: Int)",
        "songs": "@Entity data class Album(@PrimaryKey val id: Int, val track1: String, val track2: String)",
        "a mixer": "@Entity\ndata class Channel(@PrimaryKey val id: Int, val pan: Float, val track1: String)",
        "a mixer's file": "class Mixer { var pan = 0f\n fun save(f: File, track1: ByteArray) { f.writeBytes(track1) } }",
        "a bundle": 'fun a(c: String) { val b = Bundle(); b.putString("cvv", c) }',
        "clearing": EDITOR % '.putString("cvv", null).putString("cvc", "")',
        "reading": 'fun a(prefs: SharedPreferences) { prefs.getString("cvv", null); prefs.edit().remove("cvv").apply() }',
        "a resource": EDITOR % '.putInt("cvv", R.string.cvv)',
        "a request": 'fun a(f: File, cvv: String) {\n  val r = api.pay(cvv)\n  f.writeText(r.toString())\n}',
        "an empty key": 'fun a(f: File) {\n  val o = mapOf("cvv" to null)\n  f.writeText(Json.encodeToString(o))\n}',
        "a value beside it": 'fun a(f: File, cvv: String) {\n  val o = Pair("cvv", cvv); val m = mapOf("cvv" to cvv)\n  f.writeText(m.size)\n}',
        "another value of the object": 'fun a(f: File, cvv: String) {\n  val o = Card(cvv)\n  f.writeText(o.last4)\n}',
        "the same name in another function": 'fun a(cvv: String) {\n  val o = "$cvv"\n}\nfun b(f: File, o: String) {\n  f.writeText(o)\n}',
        "a socket": "fun a(f: File, cvv: String) {\n  FileWriter(f)\n  socket.getOutputStream().write(cvv.toByteArray())\n}",
        "sample code in a string": 'val help = "prefs.edit().putString(KEY_CVV, c)"',
    },
    "java": {
        "transient": "@Entity\npublic class Card {\n  @PrimaryKey public int id;\n  public transient String cvv;\n}",
        "static": "@Entity\npublic class Card {\n  public static final String CVV = \"cvv\";\n  @PrimaryKey public int id;\n}",
        "a local variable": "@Entity\npublic class Card {\n  @PrimaryKey public int id;\n  void a() {\n    String cvv = \"\";\n  }\n}",
        "ormlite, no mark": "@DatabaseTable(tableName=\"t\")\npublic class Card {\n  @DatabaseField private int id;\n  private String cvv;\n}",
    },
    "swift": {
        "transient": "@Model\nfinal class Card {\n  var number: String\n  @Transient var cvv: String = \"\"\n}",
        "ephemeral": "@Model\nfinal class Card {\n  var number: String\n  @Attribute(.ephemeral) var cvv: String = \"\"\n}",
        "computed": "@Model\nfinal class Card {\n  var number: String\n  var cvv: String { ask() }\n  var requiresCvv: Bool\n}",
        "a mixer": "@Model\nfinal class Mix {\n  var pan: Float\n  var track1: String\n}",
        "realm, not persisted": REALM + "class Card: Object {\n  @Persisted var number = \"\"\n  var cvv = \"\"\n}",
        "realm, ignored": REALM + "class Card: Object {\n  @objc dynamic var cvv = \"\"\n  override static func ignoredProperties() -> [String] { return [\"cvv\"] }\n}",
        "no realm": "class Card: Object {\n  @objc dynamic var cvv = \"\"\n}",
        "a view controller": REALM + "class Screen: Object {\n  @objc dynamic var cvc: DetailViewController\n}",
        "clearing": SWIFT % 'UserDefaults.standard.set(nil, forKey: "cvv")',
        "keychain, deleted": SWIFT % 'let query = [kSecAttrAccount as String: "cvv"] as [String: Any]\nSecItemDelete(query as CFDictionary)',
        "keychain, read": SWIFT % 'let query = [kSecAttrAccount as String: "cvv"] as [String: Any]\nSecItemCopyMatching(query as CFDictionary, &item)',
        "keychain, another item": SWIFT % 'let query = [kSecAttrAccount as String: "token", kSecValueData as String: token] as [String: Any]\n'
                                          'SecItemAdd(query as CFDictionary, nil)\nsend(cvv)',
        "keychain, the same name in another function": 'func a(cvv: String) {\n  let query = ["x": cvv]\n  send(query)\n}\n'
                                                       'func b(query: [String: Any]) {\n  SecItemAdd(query as CFDictionary, nil)\n}',
        "a view controller's title": 'func a(cvc: UIViewController, u: URL) throws {\n  UserDefaults.standard.set(cvc.title, forKey: "t")\n  try data.write(to: u); cvc.reload()\n}',
    },
    "dart": {
        "hive, no mark": "@HiveType(typeId: 0)\nclass Card {\n  @HiveField(0)\n  String number;\n  String cvv;\n}",
        "hive flag": "@HiveType(typeId: 0)\nclass Card {\n  @HiveField(0)\n  bool cvv;\n}",
        "isar, ignored": "@collection\nclass Card {\n  Id id = Isar.autoIncrement;\n  @ignore\n  String? cvv;\n}",
        "objectbox, transient": "@Entity()\nclass Card {\n  @Id()\n  int id = 0;\n  @Transient()\n  String? cvv;\n}",
        "clearing": "Future a(SharedPreferences prefs) async { await prefs.setString('cvv', ''); }",
    },
    "ts": {
        "form state": "const [cvv, setCvv] = React.useState('');",
        "a flag": "AsyncStorage.setItem('needsCvv', String(needCvv));",
        "clearing": "AsyncStorage.setItem('cvv', '');\nAsyncStorage.removeItem('cvv');",
        "a column without its mark": "@Entity('cards')\nexport class Card { @PrimaryGeneratedColumn() id: number; cvv: string; }",
        "the request's own ID": "const body = { cvv, id: nextId() };\nAsyncStorage.setItem('last', body.id);",
        "one page's storage": "sessionStorage.setItem('cvv', cvv);",
    },
}

NUMBER_SAVED = {
    "kt": {
        "prefs": EDITOR % '.putString("card_number", c)',
        "prefs, pan": "fun a(prefs: SharedPreferences, pan: String) { prefs.edit().putString(\"card_number\", pan).apply() }",
        "prefs constant": EDITOR % ".putString(KEY_CARD_NUMBER, c)",
        "prefs value": EDITOR % '.putString("c", card.cardNumber)',
        "prefs, spaces taken out": EDITOR % '.putString("card_number", c.replace(" ", ""))',
        "datastore": 'val CARD = stringPreferencesKey("card_number")',
        "mmkv": 'fun a(c: String) { MMKV.defaultMMKV().encode("cardNo", c) }',
        "prefs, encryption elsewhere in the file": 'fun b(token: String) = cipher.encrypt(token)\nval cipherView = 1\n'
                                                   'fun a(prefs: SharedPreferences, c: String) {\n  prefs.edit().putString("card_number", c).apply()\n}',
        "file": "fun a(f: File, cardNumber: String) {\n  f.writeText(cardNumber)\n}",
        "file, pan": 'fun a(dir: File, pan: String) {\n  File(dir, "card.txt").writeText(pan)\n}',
        "file json": FILE % 'val o = JSONObject()\no.put("card_number", card.number)\nf.writeText(o.toString())',
        "file name": FILE % 'File(dir, "card_number.txt").writeText(c)',
    },
    "java": {
        "prefs": 'class S { void a(SharedPreferences p, String c) { p.edit().putString("cardNumber", c).apply(); } }',
        "stream": "class S { void a(File f, String cardNo) throws Exception {\nFileOutputStream o = new FileOutputStream(f);\no.write(cardNo.getBytes());\n} }",
    },
    "swift": {
        "defaults": SWIFT % 'UserDefaults.standard.set(card.number, forKey: "cardNumber")',
        "defaults value": SWIFT % 'UserDefaults.standard.set(card.cardNumber, forKey: "c")',
        "app storage": 'struct V: View { @AppStorage("card_number") var c = "" }',
        "write": "func a(url: URL, cardNumber: String) throws {\n  try cardNumber.write(to: url, atomically: true, encoding: .utf8)\n}",
    },
    "m": {"defaults": '@implementation A\n- (void)a:(NSString *)c { [[NSUserDefaults standardUserDefaults] setObject:c forKey:@"cardNumber"]; }\n@end'},
    "dart": {
        "prefs": "Future a(SharedPreferences prefs, String c) async { await prefs.setString('card_number', c); }",
        "get_storage": "void a(String c) { final storage = GetStorage(); storage.write('cardNumber', c); }",
        "file": "Future a(File file, String cardNumber) => file.writeAsString(cardNumber);",
    },
    "ts": {
        "storage": "AsyncStorage.setItem('@card/cardNumber', value);",
        "storage, encryption elsewhere in the file": "function b(token) {\n  return encrypt(token);\n}\nfunction a(value) {\n"
                                                     "  AsyncStorage.setItem('cardNumber', value);\n}",
        "storage object": "const a = (cardNumber, name) => AsyncStorage.setItem('card', JSON.stringify({ cardNumber, name }));",
        "mmkv": "mmkv.set('card_number', value);",
    },
}

NUMBER_NOT_SAVED = {
    "kt": {
        "last four": EDITOR % '.putString("card_last4", c)',
        "cut": EDITOR % '.putString("card_number", c.takeLast(4))',
        "the last four of a card": EDITOR % '.putString("card_number", card.last4)',
        "masked": EDITOR % '.putString("card_number", maskCard(c))',
        "masked name": EDITOR % '.putString("masked_card_number", c)',
        "encrypted value": 'fun a(prefs: SharedPreferences, pan: String) {\n  val c = cipher.encrypt(pan)\n  prefs.edit().putString("card_number", c).apply()\n}',
        "encrypted preferences": 'val prefs = EncryptedSharedPreferences.create(c, "p", k, a, b)\nfun a(c: String) { prefs.edit().putString("card_number", c).apply() }',
        "encrypted preferences by name": 'fun a(c: String) { securePrefs.edit().putString("card_number", c).apply() }',
        "encrypted file": "fun a(f: File, cardNumber: String) {\n  f.writeBytes(encrypt(cardNumber))\n}",
        "masked file": "fun a(f: File, cardNumber: String) {\n  f.writeText(maskCardNumber(cardNumber))\n}",
        "masked in an object": 'fun a(f: File, cardNumber: String) {\n  val o = mapOf("card_number" to mask(cardNumber))\n  f.writeText(o.toString())\n}',
        "a flag": 'fun a(prefs: SharedPreferences) { prefs.edit().putInt("card_number", 3).putString("show_card_number", "yes").apply() }',
        "clearing": EDITOR % '.putString("card_number", null)',
        "a loyalty card": EDITOR % '.putString("loyalty_card_number", c)',
        "a gesture": 'fun a(prefs: SharedPreferences, pan: Float) { prefs.edit().putString("pan", pan.toString()).apply() }',
        "a tax number": 'fun a(f: File, pan: String) {\n  val title = "PAN card"\n  f.writeText(pan)\n}',
        "a bundle": 'fun a(c: String) { val b = Bundle(); b.putString("card_number", c) }',
        "a request": "fun a(f: File, cardNumber: String) {\n  val r = api.pay(cardNumber)\n  f.writeText(r.toString())\n}",
    },
    "swift": {
        "keychain": SWIFT % 'keychain.set(code, forKey: "cardNumber")',
        "keychain, called directly": "func a(cardNumber: String) {\n  SecItemAdd([kSecValueData: Data(cardNumber.utf8)] as CFDictionary, nil)\n}",
        "a flag": SWIFT % 'UserDefaults.standard.set(true, forKey: "cardNumber")\nUserDefaults.standard.set(on, forKey: "hideCardNumber")',
    },
    "dart": {
        "secure storage": "Future a(FlutterSecureStorage storage, String c) => storage.write(key: 'cardNumber', value: c);",
        "encrypted box": "Future a(String c) async { final box = await Hive.openBox('b', encryptionCipher: HiveAesCipher(k)); box.put('cardNumber', c); }",
    },
    "ts": {
        "encrypted value": "const a = (cardNumber) => {\n  const c = encrypt(cardNumber);\n  AsyncStorage.setItem('cardNumber', c);\n};",
        "secure store": "SecureStore.setItemAsync('cardNumber', value);",
        "keychain": "Keychain.setGenericPassword('card', cardNumber);",
        "encrypted storage": "EncryptedStorage.setItem('cardNumber', value);",
        "encrypted mmkv": "const mmkv = new MMKV({ id: 'a', encryptionKey: k });\nmmkv.set('card_number', value);",
    },
}

FOLDERS = {"kt": "app/src/main/java/a/", "java": "app/src/main/java/b/", "swift": "ios/", "m": "ios/", "dart": "lib/", "ts": "src/",
           "sq": "app/src/main/sqldelight/a/"}
PROJECT = {"app/src/main/AndroidManifest.xml": "<manifest/>", "ios/Info.plist": "<plist/>",
           "package.json": '{"dependencies": {"react-native": "0.82.0"}}', "pubspec.yaml": "name: a\n"}


def hits(files):
    """The rules reported for each file, all scanned as one project."""
    with tempfile.TemporaryDirectory() as root:
        for path, text in {**PROJECT, **files}.items():
            full = os.path.join(root, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as f:
                f.write(text)
        out = {path: [] for path in files}
        for f in cli.scan(root, cli_type="pos", rules=RULES, allow_prompt=False).findings:
            out.setdefault(f.location.path, []).append(f.rule.id)
        return out


def paths(cases):
    return {f"{FOLDERS[ext]}Case{i}.{ext}": (ext, name, code + "\n")
            for ext, named in cases.items() for i, (name, code) in enumerate(named.items())}


class Saved(unittest.TestCase):
    def check(self, named, rules):
        cases = paths(named)
        found = hits({path: code for path, (_ext, _name, code) in cases.items()})
        for path, (ext, name, _code) in cases.items():
            with self.subTest(language=ext, case=name):
                self.assertEqual(found[path], rules)

    def test_each_way_to_save_it_is_reported_once(self):
        self.check(SAVED, ["XPL-050"])

    def test_code_that_only_looks_like_it_is_not_reported(self):
        self.check(NOT_SAVED, [])

    def test_each_way_to_save_a_full_card_number_is_reported_once(self):
        self.check(NUMBER_SAVED, ["XPL-051"])

    def test_a_card_number_nobody_can_read_is_not_reported(self):
        self.check(NUMBER_NOT_SAVED, [])

    def test_an_embedded_class_in_another_file(self):
        found = hits({"app/src/main/java/a/Order.kt": "@Entity\ndata class Order(@PrimaryKey val id: Int, @Embedded val card: Card)",
                      "app/src/main/java/a/Card.kt": "data class Card(val last4: String, val cvv: String)",
                      "app/src/main/java/a/Form.kt": "data class Form(val cvv: String)"})
        self.assertEqual([path for path, rules in found.items() if rules], ["app/src/main/java/a/Card.kt"])

    def test_sql_files_that_ship_with_the_app(self):
        table = "CREATE TABLE cards (\n  id INTEGER PRIMARY KEY,\n  cvv TEXT\n);\n"
        shipped = ("app/src/main/assets/schema.sql", "app/src/main/res/raw/schema.sql", "assets/db/v1.sql", "ios/App/schema.sql",
                   "Shared/Resources/schema.sql", "app/src/main/sqldelight/a/1.sqm")
        others = ("server/db/001_cards.sql", "backend/src/main/resources/db/migration/V1__cards.sql", "schema.sql",
                  "app/src/androidTest/assets/schema.sql", "app/src/test/assets/schema.sql")
        found = hits({path: table for path in shipped + others})
        self.assertEqual({path for path, rules in found.items() if rules == ["XPL-050"]}, set(shipped))
        self.assertEqual({path for path, rules in found.items() if not rules}, set(others))

    def test_sql_comments_and_text_do_not_count(self):
        sql = ("CREATE TABLE t (\n  id INTEGER, -- cvv TEXT was here\n  /* track2 TEXT,\n  pin_block BLOB, */\n"
               "  note TEXT DEFAULT '--', %s\n);\n")
        found = hits({"assets/a.sql": sql % "last4 TEXT", "assets/b.sql": sql % "cvv TEXT"})
        self.assertEqual(found, {"assets/a.sql": [], "assets/b.sql": ["XPL-050"]})

    def test_test_code_is_not_the_app(self):
        code = SAVED["kt"]["room constructor"]
        self.assertEqual(hits({"app/src/test/java/a/Card.kt": code, "app/src/androidTest/java/a/Card.kt": code}),
                         {"app/src/test/java/a/Card.kt": [], "app/src/androidTest/java/a/Card.kt": []})

    def test_a_pin_block_is_one_finding_not_two(self):
        # `pinBlock` holds the word `pin`, which XPL-044 and XPL-031 look for.
        found = hits({"a/F.kt": FILE % "f.writeText(pinBlock)",
                      "src/f.ts": "import * as SQLite from 'expo-sqlite';\ndb.execAsync('CREATE TABLE t (id INTEGER, pin_block TEXT)');"})
        self.assertEqual(found, {"a/F.kt": ["XPL-050"], "src/f.ts": ["XPL-050"]})


if __name__ == "__main__":
    unittest.main()
