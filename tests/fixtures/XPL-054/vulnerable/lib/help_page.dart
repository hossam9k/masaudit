import 'package:flutter_inappwebview/flutter_inappwebview.dart';

final help = InAppWebView(
  onPermissionRequest: (controller, request) async {
    return PermissionResponse(resources: request.resources, action: PermissionResponseAction.GRANT);
  },
  onGeolocationPermissionsShowPrompt: (controller, origin) async =>
      GeolocationPermissionShowPromptResponse(origin: origin, allow: true, retain: true),
);
