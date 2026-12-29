package com.example.bank

class HelpChromeClient : WebChromeClient() {
    override fun onPermissionRequest(request: PermissionRequest) {
        Log.d("web", "asked by ${request.origin}")
        request.grant(request.resources)
    }

    override fun onGeolocationPermissionsShowPrompt(origin: String, callback: GeolocationPermissions.Callback) {
        callback.invoke(origin, true, false)
    }
}
