// Build script: embeds a generated icon and Windows version info into the exe.
// The icon is rasterized here (no image tooling) into an uncompressed 32bpp ICO,
// then compiled with `windres` into a COFF object linked into the binary.
// If windres is unavailable, the build still succeeds without the icon.

use std::path::PathBuf;
use std::process::Command;

fn lerp(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> (u8, u8, u8) {
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t) as u8;
    (f(a.0, b.0), f(a.1, b.1), f(a.2, b.2))
}

fn inside_rounded(x: f32, y: f32, w: f32, h: f32, r: f32) -> bool {
    let cx = x.clamp(r, w - r);
    let cy = y.clamp(r, h - r);
    let dx = x - cx;
    let dy = y - cy;
    dx * dx + dy * dy <= r * r
}

fn dist_seg(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let c1 = vx * wx + vy * wy;
    let c2 = vx * vx + vy * vy;
    let t = if c2 > 0.0 { (c1 / c2).clamp(0.0, 1.0) } else { 0.0 };
    let dx = px - (ax + t * vx);
    let dy = py - (ay + t * vy);
    (dx * dx + dy * dy).sqrt()
}

fn render_icon(size: usize) -> Vec<u8> {
    let s = size as f32;
    let r = s * 0.22;
    let cx = s * 0.44;
    let cy = s * 0.44;
    let ring_r = s * 0.16;
    let ring_t = s * 0.055;
    let hx0 = cx + ring_r * 0.72;
    let hy0 = cy + ring_r * 0.72;
    let hx1 = s * 0.78;
    let hy1 = s * 0.78;
    let handle_t = s * 0.045;
    let indigo = (99u8, 102u8, 241u8);
    let cyan = (6u8, 182u8, 212u8);
    let mut out = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let (mut cr, mut cg, mut cb, mut ca) = (0u8, 0u8, 0u8, 0u8);
            if inside_rounded(fx, fy, s, s, r) {
                let t = (fx + fy) / (2.0 * s);
                let (gr, gg, gb) = lerp(indigo, cyan, t.min(1.0));
                cr = gr;
                cg = gg;
                cb = gb;
                ca = 255;
                // magnifier ring
                let d = ((fx - cx).powi(2) + (fy - cy).powi(2)).sqrt();
                let in_ring = (d - ring_r).abs() <= ring_t * 0.5;
                let in_handle = dist_seg(fx, fy, hx0, hy0, hx1, hy1) <= handle_t * 0.5;
                if in_ring || in_handle {
                    cr = 255;
                    cg = 255;
                    cb = 255;
                }
            }
            out.push(cb);
            out.push(cg);
            out.push(cr);
            out.push(ca);
        }
    }
    out
}

fn write_ico(path: &PathBuf, size: usize) {
    let xor = render_icon(size);
    // BMP-in-ICO expects bottom-up rows.
    let mut flipped = Vec::with_capacity(xor.len());
    for row in (0..size).rev() {
        flipped.extend_from_slice(&xor[row * size * 4..(row + 1) * size * 4]);
    }
    let and_row = (size + 31) / 32 * 4;
    let and = vec![0u8; and_row * size];
    let dib_size = 40usize + flipped.len() + and.len();

    let mut ico = Vec::new();
    // ICONDIR
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    // ICONDIRENTRY
    ico.push(if size >= 256 { 0 } else { size as u8 });
    ico.push(if size >= 256 { 0 } else { size as u8 });
    ico.push(0);
    ico.push(0);
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&32u16.to_le_bytes());
    ico.extend_from_slice(&(dib_size as u32).to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    // BITMAPINFOHEADER
    ico.extend_from_slice(&40u32.to_le_bytes());
    ico.extend_from_slice(&(size as i32).to_le_bytes());
    ico.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&32u16.to_le_bytes());
    ico.extend_from_slice(&0u32.to_le_bytes());
    ico.extend_from_slice(&0u32.to_le_bytes());
    ico.extend_from_slice(&0i32.to_le_bytes());
    ico.extend_from_slice(&0i32.to_le_bytes());
    ico.extend_from_slice(&0u32.to_le_bytes());
    ico.extend_from_slice(&0u32.to_le_bytes());
    ico.extend_from_slice(&flipped);
    ico.extend_from_slice(&and);
    let _ = std::fs::write(path, ico);
}

fn main() {
    println!("cargo:rerun-if-changed=assets/logo.svg");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let ico = out_dir.join("icon.ico");
    write_ico(&ico, 256);

    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let parts: Vec<u32> = version
        .split('.')
        .map(|p| p.parse().unwrap_or(0))
        .collect();
    let v = |i: usize| *parts.get(i).unwrap_or(&0);
    let ver_nums = format!("{},{},{},0", v(0), v(1), v(2));

    let rc = out_dir.join("muvdump.rc");
    let rc_text = format!(
        r#"1 ICON "icon.ico"
1 VERSIONINFO
FILEVERSION {ver_nums}
PRODUCTVERSION {ver_nums}
FILEFLAGSMASK 0x3f
FILEFLAGS 0x0
FILEOS 0x40004
FILETYPE 0x1
FILESUBTYPE 0x0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "muvdump\0"
      VALUE "FileDescription", "IL2CPP auto-dumper and SDK generator\0"
      VALUE "FileVersion", "{version}\0"
      VALUE "InternalName", "muvdump\0"
      VALUE "OriginalFilename", "muvdump.exe\0"
      VALUE "ProductName", "muvdump\0"
      VALUE "ProductVersion", "{version}\0"
      VALUE "LegalCopyright", "MIT License\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );
    if std::fs::write(&rc, rc_text).is_err() {
        return;
    }

    let obj = out_dir.join("muvdump_res.o");
    let status = Command::new("windres")
        .current_dir(&out_dir)
        .args([
            "--target=pe-x86-64",
            "--output-format=coff",
            "-i",
            "muvdump.rc",
            "-o",
            "muvdump_res.o",
        ])
        .status();
    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg={}", obj.display());
            println!("cargo:rerun-if-changed={}", ico.display());
        }
        _ => {
            println!("cargo:warning=windres not available or failed; building without icon/version info");
        }
    }
}
