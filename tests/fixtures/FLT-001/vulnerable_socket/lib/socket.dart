import 'dart:io';

Future<SecureSocket> connect() =>
    SecureSocket.connect('api.bank.example.com', 443, onBadCertificate: (X509Certificate c) => true);

HttpClient client() => HttpClient()
  ..badCertificateCallback = (cert, host, port) {
    debugPrint('certificate of $host');
    return true;
  };

Future<SecureSocket> pinned() =>
    SecureSocket.connect('api.bank.example.com', 443, onBadCertificate: (c) => c.sha1 == pin);
