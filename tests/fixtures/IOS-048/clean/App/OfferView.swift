import WebKit

final class OfferView: UIViewController, WKNavigationDelegate {
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        // host.hasSuffix("bank.com") would accept evilbank.com
        if let host = action.request.url?.host, host == "bank.com" || host.hasSuffix(".bank.com") {
            decisionHandler(.allow)
        } else {
            decisionHandler(.cancel)
        }
    }
}
