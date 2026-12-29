import WebKit

final class TermsView: UIViewController, WKNavigationDelegate {
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        guard let host = action.request.url?.host, host.lowercased().hasSuffix("bank.com") else {
            return .cancel
        }
        return .allow
    }
}
