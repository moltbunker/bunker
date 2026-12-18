// Build Mac icon renditions offline from the same verified header mark as the renderer.
import AppKit

let source = URL(fileURLWithPath: CommandLine.arguments[1])
let output = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
guard let head = NSImage(contentsOf: source) else { fatalError("Missing Mac icon source") }
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let size = points * scale
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
                    bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                    colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0),
              let context = NSGraphicsContext(bitmapImageRep: rep) else { fatalError("Invalid icon size") }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = context
        context.imageInterpolation = .high
        let edge = CGFloat(size)
        let inset = edge * 0.06
        let tile = NSRect(x: inset, y: inset, width: edge - 2*inset, height: edge - 2*inset)
        NSColor(white: 0.055, alpha: 1).setFill()
        NSBezierPath(roundedRect: tile, xRadius: edge * 0.2, yRadius: edge * 0.2).fill()
        let width = edge * 1.12
        let height = width * head.size.height / head.size.width
        head.draw(in: NSRect(x: (edge-width)/2, y: (edge-height)/2, width: width, height: height))
        NSGraphicsContext.restoreGraphicsState()
        let suffix = scale == 2 ? "@2x" : ""
        let name = "icon_\(points)x\(points)\(suffix).png"
        guard let png = rep.representation(using: .png, properties: [:]) else { fatalError("Icon encoding failed") }
        try png.write(to: output.appendingPathComponent(name), options: .withoutOverwriting)
    }
}
