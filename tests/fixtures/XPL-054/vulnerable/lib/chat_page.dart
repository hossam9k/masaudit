import 'package:webview_flutter/webview_flutter.dart';

final chat = WebViewController(onPermissionRequest: (request) => request.grant());
