// Renders the Process Sentinel app icon (a shield with an activity pulse) into an .iconset
// directory. Usage: swift scripts/icon.swift <output.iconset>
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

func color(_ hex: UInt32, _ alpha: CGFloat = 1) -> CGColor {
    CGColor(
        srgbRed: CGFloat((hex >> 16) & 0xFF) / 255, green: CGFloat((hex >> 8) & 0xFF) / 255,
        blue: CGFloat(hex & 0xFF) / 255, alpha: alpha)
}

func gradient(_ top: UInt32, _ bottom: UInt32) -> CGGradient {
    CGGradient(
        colorsSpace: CGColorSpace(name: CGColorSpace.sRGB), colors: [color(top), color(bottom)] as CFArray,
        locations: [0, 1])!
}

/// Draws the icon on a 1024-point canvas scaled to `pixels`.
func render(pixels: Int) -> CGImage {
    let ctx = CGContext(
        data: nil, width: pixels, height: pixels, bitsPerComponent: 8, bytesPerRow: 0,
        space: CGColorSpace(name: CGColorSpace.sRGB)!,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.scaleBy(x: CGFloat(pixels) / 1024, y: CGFloat(pixels) / 1024)

    // Background tile: macOS icon grid (824 pt rounded square on a 1024 pt canvas).
    let tile = CGPath(
        roundedRect: CGRect(x: 100, y: 100, width: 824, height: 824), cornerWidth: 186, cornerHeight: 186,
        transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: color(0x000000, 0.35))
    ctx.addPath(tile)
    ctx.setFillColor(color(0x0B1D3F))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(tile)
    ctx.clip()
    ctx.drawLinearGradient(
        gradient(0x2F86E0, 0x0B1D3F), start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
    ctx.restoreGState()

    // Shield.
    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: 512, y: 790))
    shield.addQuadCurve(to: CGPoint(x: 722, y: 716), control: CGPoint(x: 612, y: 748))
    shield.addLine(to: CGPoint(x: 722, y: 508))
    shield.addCurve(
        to: CGPoint(x: 512, y: 226), control1: CGPoint(x: 722, y: 366), control2: CGPoint(x: 624, y: 272))
    shield.addCurve(
        to: CGPoint(x: 302, y: 508), control1: CGPoint(x: 400, y: 272), control2: CGPoint(x: 302, y: 366))
    shield.addLine(to: CGPoint(x: 302, y: 716))
    shield.addQuadCurve(to: CGPoint(x: 512, y: 790), control: CGPoint(x: 412, y: 748))
    shield.closeSubpath()

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 30, color: color(0x000000, 0.4))
    ctx.addPath(shield)
    ctx.setFillColor(color(0xFFFFFF))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(shield)
    ctx.clip()
    ctx.drawLinearGradient(
        gradient(0xFFFFFF, 0xD3E2F4), start: CGPoint(x: 512, y: 790), end: CGPoint(x: 512, y: 226), options: [])
    ctx.restoreGState()

    // Activity pulse across the shield.
    let pulse = CGMutablePath()
    pulse.addLines(between: [
        CGPoint(x: 352, y: 510), CGPoint(x: 440, y: 510), CGPoint(x: 478, y: 606),
        CGPoint(x: 530, y: 398), CGPoint(x: 572, y: 548), CGPoint(x: 596, y: 510),
        CGPoint(x: 672, y: 510),
    ])
    ctx.addPath(pulse)
    ctx.setStrokeColor(color(0x10A56F))
    ctx.setLineWidth(34)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.strokePath()

    return ctx.makeImage()!
}

guard CommandLine.arguments.count == 2 else {
    FileHandle.standardError.write(Data("usage: icon.swift <output.iconset>\n".utf8))
    exit(1)
}
let out = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)

for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let name = scale == 1 ? "icon_\(points)x\(points).png" : "icon_\(points)x\(points)@2x.png"
        let dest = CGImageDestinationCreateWithURL(
            out.appendingPathComponent(name) as CFURL, UTType.png.identifier as CFString, 1, nil)!
        CGImageDestinationAddImage(dest, render(pixels: points * scale), nil)
        guard CGImageDestinationFinalize(dest) else { fatalError("could not write \(name)") }
    }
}
