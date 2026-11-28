import SwiftUI
import WebKit

class AppDelegate: NSObject, UIApplicationDelegate {
    let server = LocalServer(port: 8765, router: Router())
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let d = UserDefaults.standard
        if d.string(forKey: "remoteBase") == nil {
            d.set("https://jizhang-ledger-36414.app.workbuddy.host", forKey: "remoteBase")
        }
        if d.string(forKey: "sharecode") == nil {
            d.set("HAGD7YOTNG", forKey: "sharecode")
        }
        server.start()
        return true
    }
}

@main
struct JizhangApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) var delegate
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

struct ContentView: View {
    var body: some View {
        WebView().ignoresSafeArea()
    }
}

struct WebView: UIViewRepresentable {
    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        let wv = WKWebView(frame: .zero, configuration: config)
        wv.scrollView.contentInsetAdjustmentBehavior = .never
        wv.scrollView.bounces = false
        if let url = URL(string: "http://127.0.0.1:8765/") {
            wv.load(URLRequest(url: url))
        }
        return wv
    }
    func updateUIView(_ uiView: WKWebView, context: Context) {}
}
