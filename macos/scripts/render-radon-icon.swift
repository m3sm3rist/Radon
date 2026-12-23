import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!

func render(size: Int, appIcon: Bool, to url: URL) throws {
    let edge = CGFloat(size)
    guard let context = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8,
                                  bytesPerRow: size * 4, space: colorSpace,
                                  bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
        throw CocoaError(.fileWriteUnknown)
    }
    if appIcon {
        let frame = CGRect(x: edge * 0.1, y: edge * 0.1, width: edge * 0.8, height: edge * 0.8)
        let tile = CGPath(roundedRect: frame, cornerWidth: edge * 0.18, cornerHeight: edge * 0.18, transform: nil)
        let gradient = CGGradient(colorsSpace: colorSpace, colors: [
            CGColor(srgbRed: 0.17, green: 0.26, blue: 0.20, alpha: 1),
            CGColor(srgbRed: 0.06, green: 0.09, blue: 0.08, alpha: 1),
        ] as CFArray, locations: nil)!
        context.saveGState()
        context.addPath(tile)
        context.clip()
        context.drawLinearGradient(gradient, start: CGPoint(x: 0, y: edge), end: CGPoint(x: edge, y: 0), options: [])
        context.restoreGState()
        context.addPath(tile)
        context.setStrokeColor(CGColor(gray: 1, alpha: 0.14))
        context.setLineWidth(edge * 0.009)
        context.strokePath()
    }

    // The three sectors and center dot follow the geometry of the Android mark.
    let center = CGPoint(x: edge / 2, y: edge / 2)
    let radius = edge * (appIcon ? 0.255 : 0.44)
    let inner = radius * 0.30
    let mark = CGMutablePath()
    for angle in [0.0, 120.0, 240.0] {
        let start = CGFloat(angle * .pi / 180)
        let end = start + .pi / 3
        mark.move(to: CGPoint(x: center.x + radius * cos(start), y: center.y + radius * sin(start)))
        mark.addArc(center: center, radius: radius, startAngle: start, endAngle: end, clockwise: false)
        mark.addLine(to: CGPoint(x: center.x + inner * cos(end), y: center.y + inner * sin(end)))
        mark.addArc(center: center, radius: inner, startAngle: end, endAngle: start, clockwise: true)
        mark.closeSubpath()
    }
    let dot = radius * 0.20
    mark.addEllipse(in: CGRect(x: center.x - dot, y: center.y - dot, width: 2 * dot, height: 2 * dot))
    context.addPath(mark)
    context.setFillColor(appIcon ? CGColor(srgbRed: 0.91, green: 0.98, blue: 0.92, alpha: 1) : CGColor(gray: 0, alpha: 1))
    context.fillPath()
    guard let image = context.makeImage(),
          let output = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else {
        throw CocoaError(.fileWriteUnknown)
    }
    CGImageDestinationAddImage(output, image, nil)
    guard CGImageDestinationFinalize(output) else { throw CocoaError(.fileWriteUnknown) }
}

let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let icons = directory.appendingPathComponent("Radon.iconset", isDirectory: true)
try FileManager.default.createDirectory(at: icons, withIntermediateDirectories: true)
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let name = "icon_\(points)x\(points)" + (scale == 2 ? "@2x" : "") + ".png"
        try render(size: points * scale, appIcon: true, to: icons.appendingPathComponent(name))
    }
}
try render(size: 36, appIcon: false, to: directory.appendingPathComponent("RadonMenu.png"))
