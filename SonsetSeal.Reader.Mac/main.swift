// The Mac reader: turns one picture or one PDF file into plain data for the seal program, using only Apple's own ImageIO and PDFKit.
// It runs as a process of its own, with a time limit set by the program that starts it, and shuts itself off from the network, from
// writing files and from starting programs before it looks at the file. It decides nothing: comparing is the seal program's work.
//   sonsetseal-reader picture FILE LENGTH   width and height (4 bytes each, big endian), then red, green, blue for every point
//   sonsetseal-reader pdf FILE LENGTH       JSON: for each page its text, its lines, two small grey pictures of the page, its notes and links
// LENGTH is how many of the file's first bytes are its content (a seal block may follow them).
//   sonsetseal-reader closed-off FILE LENGTH   for the tests: says "closed" when network, writing and starting programs are all refused
// Exit 0 is an answer. Exit 3 is a plain reason on the error line. Anything else means the file could not be read.
import CoreGraphics
import Foundation
import ImageIO
import PDFKit

func stop(_ why: String) -> Never { FileHandle.standardError.write(Data(why.utf8)); exit(3) }

let args = CommandLine.arguments
guard args.count == 4, let length = Int(args[3]), length > 0, let file = FileHandle(forReadingAtPath: args[2]) else { exit(2) }

@_silgen_name("sandbox_init") func sandboxInit(_ profile: UnsafePointer<CChar>, _ flags: UInt64, _ error: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32
var sandboxError: UnsafeMutablePointer<CChar>?
if sandboxInit("(version 1)(allow default)(deny network*)(deny file-write*)(deny process-exec*)(deny process-fork)", 0, &sandboxError) != 0 {
    stop("The file was not opened, because this Mac would not close the reader off from the network first.")
}
guard let data = try? file.read(upToCount: length), data.count == length else { exit(2) }

// ------------------------------------------------------------------------------------------------ pictures
let maxPoints = 120_000_000

func picture() {
    guard let source = CGImageSourceCreateWithData(data as CFData, nil) else { exit(2) }
    let count = CGImageSourceGetCount(source)
    if count == 0 { exit(2) }
    if count > 1 { stop("The file holds more than one picture (pages or an animation), so it was not compared.") }
    guard let about = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
          let w = about[kCGImagePropertyPixelWidth] as? Int, let h = about[kCGImagePropertyPixelHeight] as? Int, w > 0, h > 0 else { exit(2) }
    if w > 60_000 || h > 60_000 || w * h > maxPoints { stop("The picture is too large to compare.") }
    guard let image = CGImageSourceCreateImageAtIndex(source, 0, [kCGImageSourceShouldCache: false] as CFDictionary) else { exit(2) }
    if CGImageSourceGetStatusAtIndex(source, 0) != .statusComplete { stop("The picture file is not complete.") }
    // The way a person sees it: turned the way the camera noted, on white, in the ordinary sRGB colours.
    let turn = about[kCGImagePropertyOrientation] as? Int ?? 1
    let sideways = turn >= 5 && turn <= 8, W = sideways ? h : w, H = sideways ? w : h
    guard let space = CGColorSpace(name: CGColorSpace.sRGB),
          let ctx = CGContext(data: nil, width: W, height: H, bitsPerComponent: 8, bytesPerRow: W * 4, space: space, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { exit(2) }
    ctx.setFillColor(CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 1)); ctx.fill(CGRect(x: 0, y: 0, width: W, height: H))
    ctx.interpolationQuality = .none
    let fw = CGFloat(w), fh = CGFloat(h)
    switch turn {   // where each corner of the stored picture belongs, for a canvas that counts from the bottom left
    case 2: ctx.concatenate(CGAffineTransform(a: -1, b: 0, c: 0, d: 1, tx: fw, ty: 0))
    case 3: ctx.concatenate(CGAffineTransform(a: -1, b: 0, c: 0, d: -1, tx: fw, ty: fh))
    case 4: ctx.concatenate(CGAffineTransform(a: 1, b: 0, c: 0, d: -1, tx: 0, ty: fh))
    case 5: ctx.concatenate(CGAffineTransform(a: 0, b: -1, c: -1, d: 0, tx: fh, ty: fw))
    case 6: ctx.concatenate(CGAffineTransform(a: 0, b: -1, c: 1, d: 0, tx: 0, ty: fw))
    case 7: ctx.concatenate(CGAffineTransform(a: 0, b: 1, c: 1, d: 0, tx: 0, ty: 0))
    case 8: ctx.concatenate(CGAffineTransform(a: 0, b: 1, c: -1, d: 0, tx: fh, ty: 0))
    default: break
    }
    ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
    let from = ctx.data!.bindMemory(to: UInt8.self, capacity: W * H * 4)
    var out = Data(count: 8 + W * H * 3)
    out.withUnsafeMutableBytes { (raw: UnsafeMutableRawBufferPointer) in
        let to = raw.bindMemory(to: UInt8.self).baseAddress!
        for i in 0..<4 { to[i] = UInt8((W >> (24 - 8 * i)) & 255); to[4 + i] = UInt8((H >> (24 - 8 * i)) & 255) }
        var a = 0, b = 8
        for _ in 0..<(W * H) { to[b] = from[a]; to[b + 1] = from[a + 1]; to[b + 2] = from[a + 2]; a += 4; b += 3 }
    }
    FileHandle.standardOutput.write(out)
}

// ------------------------------------------------------------------------------------------------ PDF files
let maxPages = 300, maxFinePages = 20, maxNotes = 5_000

func look(_ page: PDFPage, _ w: Int, _ h: Int) -> String {
    let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w, space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue)!
    ctx.setFillColor(CGColor(gray: 1, alpha: 1)); ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
    let r = page.bounds(for: .mediaBox)
    ctx.scaleBy(x: CGFloat(w) / r.width, y: CGFloat(h) / r.height); ctx.translateBy(x: -r.minX, y: -r.minY)
    page.draw(with: .mediaBox, to: ctx)
    return Data(bytes: ctx.data!, count: w * h).base64EncodedString()
}

// How often a page switches to invisible text, and how many pictures it draws. Forms inside forms are followed, to a limit.
var invisible = 0, pictures = 0, depth = 0, streams = 0
func scan(_ content: CGPDFContentStreamRef) {
    streams += 1
    if streams > 20_000 { stop("The PDF is built in a way this check will not follow.") }
    if depth > 12 { stop("The PDF is built in a way this check will not follow.") }
    let table = CGPDFOperatorTableCreate()!
    CGPDFOperatorTableSetCallback(table, "Tr") { scanner, _ in
        var v: CGPDFInteger = 0
        if CGPDFScannerPopInteger(scanner, &v), v == 3 { invisible += 1 }
    }
    CGPDFOperatorTableSetCallback(table, "Do") { scanner, info in
        var name: UnsafePointer<Int8>?
        guard CGPDFScannerPopName(scanner, &name), let name, let info else { return }
        let here = OpaquePointer(info)
        guard let object = CGPDFContentStreamGetResource(here, "XObject", name) else { return }
        var stream: CGPDFStreamRef?
        guard CGPDFObjectGetValue(object, .stream, &stream), let stream, let dict = CGPDFStreamGetDictionary(stream) else { return }
        var kind: UnsafePointer<Int8>?
        guard CGPDFDictionaryGetName(dict, "Subtype", &kind), let kind else { return }
        if strcmp(kind, "Image") == 0 { pictures += 1 }
        else if strcmp(kind, "Form") == 0 {
            var resources: CGPDFDictionaryRef?
            guard CGPDFDictionaryGetDictionary(dict, "Resources", &resources), let resources else { return }
            let child = CGPDFContentStreamCreateWithStream(stream, resources, here)
            depth += 1; scan(child); depth -= 1
            CGPDFContentStreamRelease(child)
        }
    }
    let scanner = CGPDFScannerCreate(content, table, UnsafeMutableRawPointer(content))
    CGPDFScannerScan(scanner)
    CGPDFScannerRelease(scanner); CGPDFOperatorTableRelease(table)
}

func notes(_ page: PDFPage, _ doc: PDFDocument) -> [[String: String]] {
    page.annotations.map { a in
        var target = ""
        if let u = a.url { target = u.absoluteString }
        else if let u = (a.action as? PDFActionURL)?.url { target = u.absoluteString }
        else if let go = a.action as? PDFActionGoTo { target = "goto:" + String(doc.index(for: go.destination.page ?? page)) }
        else if let to = a.destination { target = "goto:" + String(doc.index(for: to.page ?? page)) }
        return ["sub": (a.type ?? "").replacingOccurrences(of: "/", with: ""), "contents": a.contents ?? "", "target": target, "field": a.fieldName ?? "",
                "val": a.widgetStringValue ?? "", "under": page.selection(for: a.bounds)?.string ?? ""]
    }
}

func pdf() {
    guard let doc = PDFDocument(data: data), let provider = CGDataProvider(data: data as CFData), let raw = CGPDFDocument(provider) else { exit(2) }
    if doc.isLocked { stop("The PDF is locked with a password.") }
    if doc.pageCount == 0 || doc.pageCount != raw.numberOfPages { exit(2) }
    if doc.pageCount > maxPages { stop("The PDF has more pages than this check will compare.") }
    var pages: [[String: Any]] = [], marks = 0
    for i in 0..<doc.pageCount {
        autoreleasepool {
            guard let page = doc.page(at: i), let rawPage = raw.page(at: i + 1) else { exit(2) }
            let box = page.bounds(for: .mediaBox)
            if !(box.width > 1 && box.height > 1 && box.width < 100_000 && box.height < 100_000) { exit(2) }
            // First the count, which gives up on a page built to never end, and only then anything that draws the page.
            invisible = 0; pictures = 0; depth = 0
            let content = CGPDFContentStreamCreateWithPage(rawPage); scan(content); CGPDFContentStreamRelease(content)
            marks += page.annotations.count
            if marks > maxNotes { stop("The PDF has more notes and links than this check will compare.") }
            var lines: [[String: Any]] = []
            for l in page.selection(for: box)?.selectionsByLine() ?? [] {
                let b = l.bounds(for: page)
                lines.append(["t": l.string ?? "", "y": Double(b.minY), "w": Double(b.width), "h": Double(b.height)])
            }
            var one: [String: Any] = ["text": page.string ?? "", "lines": lines, "img": look(page, 96, 128), "alist": notes(page, doc), "ops": [invisible, pictures]]
            if i < maxFinePages { one["imgf"] = look(page, 384, 512) }
            pages.append(one)
        }
    }
    func said(_ key: PDFDocumentAttribute) -> String {
        let v = doc.documentAttributes?[key]
        return (v as? [String])?.joined(separator: ",") ?? (v as? String) ?? ""
    }
    let about = ["title": said(.titleAttribute), "author": said(.authorAttribute), "subject": said(.subjectAttribute), "keywords": said(.keywordsAttribute)]
    guard let json = try? JSONSerialization.data(withJSONObject: ["pages": pages, "info": about], options: [.sortedKeys]) else { exit(2) }
    FileHandle.standardOutput.write(json)
}

/// Proves the reader is closed off: tries what it must not be able to do, and says which of them worked (none may).
func closedOff() {
    var open: [String] = []
    let s = socket(AF_INET, SOCK_STREAM, 0); var to = sockaddr_in(); to.sin_family = sa_family_t(AF_INET); to.sin_port = UInt16(9).bigEndian; to.sin_addr.s_addr = UInt32(0x7F000001).bigEndian
    let c = withUnsafePointer(to: &to) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    if c == 0 || errno != EPERM { open.append("network") }
    if FileManager.default.createFile(atPath: args[2] + ".written", contents: Data("x".utf8)) { open.append("writing") }
    var pid: pid_t = 0; if posix_spawn(&pid, "/usr/bin/true", nil, nil, [strdup("true"), nil], nil) == 0 { open.append("programs") }
    print(open.isEmpty ? "closed" : "open: " + open.joined(separator: ", "))
}

switch args[1] {
case "closed-off": closedOff()
case "picture": picture()
case "pdf": pdf()
default: exit(2)
}
