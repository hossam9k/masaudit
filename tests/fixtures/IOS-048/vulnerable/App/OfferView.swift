import WebKit

final class OfferView: UIViewController, WKNavigationDelegate {
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if let host = action.request.url?.host, host.hasSuffix("bank.com") {
            decisionHandler(.allow)
        } else {
            decisionHandler(.cancel)
        }
    }
}
