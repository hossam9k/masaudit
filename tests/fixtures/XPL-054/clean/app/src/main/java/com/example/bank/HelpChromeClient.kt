package com.example.bank

class HelpChromeClient(private val activity: Activity) : WebChromeClient() {
    override fun onPermissionRequest(request: PermissionRequest) {
        if (request.origin.host in ALLOWED) request.grant(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE)) else request.deny()
    }

    override fun onGeolocationPermissionsShowPrompt(origin: String, callback: GeolocationPermissions.Callback) {
        AlertDialog.Builder(activity)
            .setMessage(R.string.share_location)
            .setPositiveButton(R.string.yes) { _, _ -> callback.invoke(origin, true, false) }
            .show()
    }
}
