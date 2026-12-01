import AVKit
import AppKit
import ImageIO
import SwiftUI
import WebKit

struct WorkspaceImagePreview: View {
    let url: URL
    let name: String
    let ownsTemporaryFile: Bool

    @State private var image: NSImage?
    @State private var failed = false

    var body: some View {
        Group {
            if let image {
                Image(nsImage: image)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .padding(24)
                    .accessibilityLabel(name)
            } else if failed {
                ContentUnavailableView(UnbinL10n.t("Cannot Preview Image", "无法预览图片"), systemImage: "photo",
                    description: Text(UnbinL10n.t("File unreadable or unsupported format.", "文件无法解码，或格式不受支持。")))
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .task(id: url) {
            image = nil
            failed = false
            let thumbnail = await Task.detached(priority: .utility) {
                guard let source = CGImageSourceCreateWithURL(url as CFURL,
                        [kCGImageSourceShouldCache: false] as CFDictionary) else { return nil as CGImage? }
                let options: [CFString: Any] = [
                    kCGImageSourceCreateThumbnailFromImageAlways: true,
                    kCGImageSourceThumbnailMaxPixelSize: 4096,
                    kCGImageSourceShouldCacheImmediately: true
                ]
                return CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
            }.value
            guard !Task.isCancelled else { return }
            if let thumbnail {
                image = NSImage(cgImage: thumbnail,
                    size: NSSize(width: thumbnail.width, height: thumbnail.height))
            } else {
                failed = true
            }
        }
        .onDisappear { removeTemporaryPreviewIfNeeded() }
    }

    private func removeTemporaryPreviewIfNeeded() {
        guard ownsTemporaryFile else { return }
        try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
    }
}

struct WorkspaceVideoPreview: View {
    let url: URL
    let ownsTemporaryFile: Bool

    @State private var player: AVPlayer?
    @State private var failed = false

    var body: some View {
        Group {
            if let player {
                VideoPlayer(player: player)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(.black)
                    .accessibilityLabel(UnbinL10n.t("Video preview", "视频预览"))
            } else if failed {
                ContentUnavailableView(UnbinL10n.t("Cannot Preview Video", "无法预览视频"), systemImage: "video.slash",
                    description: Text(UnbinL10n.t("File unreadable or no video track.", "文件无法解码，或不包含可播放的视频轨道。")))
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .task(id: url) {
            player?.pause()
            player = nil
            failed = false
            do {
                let asset = AVURLAsset(url: url)
                let tracks = try await asset.loadTracks(withMediaType: .video)
                guard !Task.isCancelled else { return }
                guard !tracks.isEmpty else { failed = true; return }
                let nextPlayer = AVPlayer(playerItem: AVPlayerItem(asset: asset))
                nextPlayer.preventsDisplaySleepDuringVideoPlayback = false
                player = nextPlayer
            } catch {
                guard !Task.isCancelled else { return }
                failed = true
            }
        }
        .onDisappear {
            player?.pause()
            player = nil
            removeTemporaryPreviewIfNeeded()
        }
    }

    private func removeTemporaryPreviewIfNeeded() {
        guard ownsTemporaryFile else { return }
        try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
    }
}

struct WorkspaceSVGPreview: NSViewRepresentable {
    let data: Data
    let name: String

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.defaultWebpagePreferences.allowsContentJavaScript = false
        let view = WKWebView(frame: .zero, configuration: configuration)
        view.navigationDelegate = context.coordinator
        view.setValue(false, forKey: "drawsBackground")
        context.coordinator.load(data, in: view)
        view.setAccessibilityLabel(name)
        return view
    }

    func updateNSView(_ view: WKWebView, context: Context) {
        if context.coordinator.lastData != data {
            context.coordinator.load(data, in: view)
        }
        view.setAccessibilityLabel(name)
    }

    @MainActor final class Coordinator: NSObject, WKNavigationDelegate {
        var lastData: Data?

        func load(_ data: Data, in webView: WKWebView) {
            lastData = data
            let svg = String(decoding: data, as: UTF8.self)
            let html = """
            <!doctype html><html><head><meta charset="utf-8">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; object-src 'none'; frame-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none';">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <style>
            html,body{margin:0;width:100%;height:100%;overflow:hidden;background:transparent}
            body{display:flex;align-items:center;justify-content:center}
            body>svg{display:block;width:100%;height:100%;max-width:100%;max-height:100%}
            </style></head><body>\(svg)</body></html>
            """
            webView.loadHTMLString(html, baseURL: nil)
        }

        func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                     decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void) {
            let url = navigationAction.request.url
            decisionHandler(url?.scheme == "about" ? .allow : .cancel)
        }

        func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse,
                     decisionHandler: @escaping @MainActor @Sendable (WKNavigationResponsePolicy) -> Void) {
            decisionHandler(navigationResponse.response.url?.scheme == "about" ? .allow : .cancel)
        }
    }
}
