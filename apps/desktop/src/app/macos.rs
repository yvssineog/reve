use objc2::{AllocAnyThread as _, MainThreadMarker};
use objc2_app_kit::{NSApplication, NSImage};
use objc2_foundation::NSData;

use crate::home::smoke_renderer::{BRAND_SVG, VIEW_SIZE, VIEW_X, VIEW_Y};

/// Sets the macOS Dock icon directly from the vector brand SVG for unbundled runs.
pub fn set_dock_icon() {
    // Size to 256pt (max Dock size) so AppKit doesn't cache a ~100MB bitmap at full viewBox size.
    let pad = VIEW_SIZE / 8.;
    let side = VIEW_SIZE + 2. * pad;
    let view_box = format!(
        r#"width="256" height="256" viewBox="{} {} {side} {side}""#,
        VIEW_X - pad,
        VIEW_Y - pad
    );
    let svg = BRAND_SVG.replacen(r#"viewBox="0 0 1039 1039""#, &view_box, 1);
    debug_assert_ne!(svg, BRAND_SVG, "brand/reve.svg keeps its viewBox");
    let icon = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(svg.as_bytes()))
        .expect("icon decodes");
    let app =
        NSApplication::sharedApplication(MainThreadMarker::new().expect("on the main thread"));
    unsafe { app.setApplicationIconImage(Some(&icon)) };
}
