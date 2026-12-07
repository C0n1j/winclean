use eframe::egui::IconData;

/// Generates the 64x64 RGBA window/taskbar icon matching `assets/logo.svg`.
pub fn app_icon() -> IconData {
    const SIZE: usize = 64;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    let in_rounded_rect = |x: f32, y: f32, rx: f32, ry: f32, rw: f32, rh: f32, rad: f32| -> bool {
        if x < rx || x > rx + rw || y < ry || y > ry + rh {
            return false;
        }
        let cx = x.clamp(rx + rad, rx + rw - rad);
        let cy = y.clamp(ry + rad, ry + rh - rad);
        let dx = x - cx;
        let dy = y - cy;
        dx * dx + dy * dy <= rad * rad
    };

    for py in 0..SIZE {
        for px in 0..SIZE {
            // Map pixel center to 0..256 SVG coordinate space
            let x = (px as f32 + 0.5) * (256.0 / SIZE as f32);
            let y = (py as f32 + 0.5) * (256.0 / SIZE as f32);

            let mut color = [0u8, 0u8, 0u8, 0u8];

            // Outer dark slate rounded badge (#0F172A -> #1E293B)
            if in_rounded_rect(x, y, 8.0, 8.0, 240.0, 240.0, 52.0) {
                let t = ((x + y) / 512.0).clamp(0.0, 1.0);
                let r = (15.0 + t * (30.0 - 15.0)) as u8;
                let g = (23.0 + t * (41.0 - 23.0)) as u8;
                let b = (42.0 + t * (59.0 - 42.0)) as u8;
                color = [r, g, b, 255];

                // 3 cyan panes (#38BDF8 -> #0284C7)
                let top_left = in_rounded_rect(x, y, 52.0, 54.0, 66.0, 66.0, 14.0);
                let top_right = in_rounded_rect(x, y, 132.0, 54.0, 66.0, 66.0, 14.0);
                let bot_left = in_rounded_rect(x, y, 52.0, 134.0, 66.0, 66.0, 14.0);

                if top_left || top_right || bot_left {
                    let ct = (((x - 48.0) + (y - 48.0)) / 264.0).clamp(0.0, 1.0);
                    let cr = (56.0 + ct * (2.0 - 56.0)) as u8;
                    let cg = (189.0 + ct * (132.0 - 189.0)) as u8;
                    let cb = (248.0 + ct * (199.0 - 248.0)) as u8;
                    color = [cr, cg, cb, 255];
                }

                // Rust-orange 4-point sparkle centered at (165, 167) with radius 39
                let sx = (x - 165.0).abs() / 39.0;
                let sy = (y - 167.0).abs() / 39.0;
                if sx + sy <= 1.0 && (sx.powf(0.55) + sy.powf(0.55)) <= 1.08 {
                    color = [249, 115, 22, 255];
                }

                // Cyan accent dot at (204, 134), r = 8
                let dx = x - 204.0;
                let dy = y - 134.0;
                if dx * dx + dy * dy <= 64.0 {
                    color = [56, 189, 248, 255];
                }
            }

            let idx = (py * SIZE + px) * 4;
            rgba[idx..idx + 4].copy_from_slice(&color);
        }
    }

    IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_64x64_rgba_icon() {
        let icon = app_icon();
        assert_eq!(icon.width, 64);
        assert_eq!(icon.height, 64);
        assert_eq!(icon.rgba.len(), 64 * 64 * 4);
        // Corner pixel (0,0) should be transparent outside rounded badge
        assert_eq!(icon.rgba[3], 0);
        // Center pixel (32,32) should be opaque
        let center_alpha = icon.rgba[(32 * 64 + 32) * 4 + 3];
        assert_eq!(center_alpha, 255);
    }
}
