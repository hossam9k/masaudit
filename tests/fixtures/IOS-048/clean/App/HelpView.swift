import WebKit

final class HelpView: UIViewController, WKNavigationDelegate {
    private let allowedHosts: Set<String> = ["www.bank.com", "help.bank.com"]

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let host = navigationAction.request.url?.host ?? ""
        decisionHandler(allowedHosts.contains(host) ? .allow : .cancel)
    }
}
