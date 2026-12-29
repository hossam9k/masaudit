import WebKit

final class NewsView: UIViewController, WKNavigationDelegate {
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard isAllowed(action.request.url) else {
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    private func isAllowed(_ url: URL?) -> Bool {
        return url?.host?.hasSuffix("bank.com") ?? false
    }
}
