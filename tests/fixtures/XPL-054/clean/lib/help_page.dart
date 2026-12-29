import 'package:flutter_inappwebview/flutter_inappwebview.dart';

final help = InAppWebView(
  onPermissionRequest: (controller, request) async {
    final ours = request.origin.host == 'help.bank.com';
    return PermissionResponse(
        resources: request.resources,
        action: ours ? PermissionResponseAction.GRANT : PermissionResponseAction.DENY);
  },
  onGeolocationPermissionsShowPrompt: (controller, origin) async =>
      GeolocationPermissionShowPromptResponse(origin: origin, allow: false, retain: false),
);
