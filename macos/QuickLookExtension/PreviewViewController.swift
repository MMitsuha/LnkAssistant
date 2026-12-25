import Cocoa
import QuickLookUI
import UniformTypeIdentifiers

/// Data-based macOS Quick Look Preview Extension (macOS 13+).
/// Subclasses `QLPreviewProvider` and conforms to `QLPreviewingController` so Finder
/// renders a static HTML preview card without ever executing or dereferencing shortcut targets.
@objc(PreviewViewController)
final class PreviewViewController: QLPreviewProvider, QLPreviewingController {
    func providePreview(for request: QLFilePreviewRequest) async throws -> QLPreviewReply {
        let fileURL = request.fileURL
        let fileName = fileURL.lastPathComponent

        let reply = QLPreviewReply(
            dataOfContentType: .html,
            contentSize: CGSize(width: 780, height: 680)
        ) { replyToUpdate in
            replyToUpdate.stringEncoding = .utf8
            replyToUpdate.title = fileName

            let html: String
            do {
                let data = try Self.readBoundedData(from: fileURL, maxBytes: LnkMiniParser.defaultMaxBytes)
                let model = try LnkMiniParser.parse(data: data, fileName: fileName)
                html = PreviewRenderer.renderHTML(model)
            } catch let parseError as LnkParseError {
                html = PreviewRenderer.renderErrorHTML(
                    fileName: fileName,
                    message: parseError.localizedDescription
                )
            }
            return Data(html.utf8)
        }
        return reply
    }

    /// Reads file bytes with a strict size cap to stay well within Quick Look extension memory limits,
    /// closing the descriptor immediately once the bytes are buffered.
    private static func readBoundedData(from url: URL, maxBytes: Int) throws -> Data {
        if let values = try? url.resourceValues(forKeys: [.fileSizeKey]),
           let fileSize = values.fileSize,
           fileSize > maxBytes {
            throw LnkParseError.fileTooLarge(size: fileSize, limit: maxBytes)
        }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        let data = try handle.read(upToCount: maxBytes + 1) ?? Data()
        if data.count > maxBytes {
            throw LnkParseError.fileTooLarge(size: data.count, limit: maxBytes)
        }
        return data
    }
}
