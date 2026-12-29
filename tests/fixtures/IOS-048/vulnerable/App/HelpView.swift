import WebKit

final class HelpView: UIViewController, WKNavigationDelegate {
    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let host = navigationAction.request.url?.host ?? ""
        decisionHandler(host.contains("bank.com") ? .allow : .cancel)
    }
}
