import 'dart:io';

Future<bool> asksForACertificate(Uri url) async {
  Socket? socket;
  try {
    socket = await SecureSocket.connect(url.host, url.port, onBadCertificate: (_) => true);
    await socket.drain<void>();
  } on TlsException {
    return true;
  } finally {
    socket?.destroy();
  }
  return false;
}
