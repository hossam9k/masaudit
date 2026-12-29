import WebKit

final class RouterView: UIViewController, WKNavigationDelegate {
    // The host picks a native screen; every page is still cancelled or allowed on other grounds.
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if let host = action.request.url?.host, host.hasSuffix("bank.com") {
            openNativeScreen(action.request.url)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    func avatar(_ url: URL) -> URL? {
        url.host?.contains("gravatar.com") == true ? resized(url) : url
    }
}
