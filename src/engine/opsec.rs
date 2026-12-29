//! Module 8: OpSec Cleaner (EXIF/metadata scrubbing).

use super::*;

pub(crate) fn check_opsec_cleaner() -> ModuleStatus {
    let items = vec![
        "Supported Formats: JPEG, PNG, WebP, SVG (blocks active scripts), PDF (xref-safe)"
            .to_string(),
        "Engine: In-memory lossless binary & XML/PDF metadata scrubber".to_string(),
        "Clipboard Mode: Scrub PNG/WebP/JPEG images directly via wl-paste / wl-copy".to_string(),
        "Drag & Drop: Drop files onto the panel or open OpSec Studio tab".to_string(),
    ];

    ModuleStatus {
        id: "opsec".to_string(),
        name: "OpSec Metadata Scrubber".to_string(),
        status: Status::Ready,
        summary: "JPEG/PNG/WebP/SVG/PDF & Clipboard".to_string(),
        detail: "Drag & drop files, pick files, or scrub clipboard images losslessly".to_string(),
        is_toggleable: false,
        toggle_state: false,
        items,
    }
}

pub(crate) const MAX_IMAGE_SIZE: usize = 64 * 1024 * 1024; // 64 MiB cap
pub(crate) const MAX_CLIPBOARD_SIZE: usize = 64 * 1024 * 1024; // 64 MiB cap

pub(crate) fn clean_file(path: &Path) -> Result<(), String> {
    clean_file_detailed(path).map(|_| ())
}

/// Lossless JPEG/PNG/WebP/SVG/PDF cleaner with bounded I/O, O_NOFOLLOW descriptor binding,
/// and atomic replacement. Returns `(bytes_before, bytes_after)`.
pub(crate) fn clean_file_detailed(path: &Path) -> Result<(usize, usize), String> {
    // 1. Initial symlink and regular file verification
    let sym_meta =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot read metadata: {}", e))?;
    if sym_meta.file_type().is_symlink() {
        return Err("Symlinks are strictly prohibited".to_string());
    }
    if !sym_meta.is_file() {
        return Err("Target is not a regular file".to_string());
    }
    if sym_meta.len() > MAX_IMAGE_SIZE as u64 {
        return Err(format!(
            "File exceeds maximum allowed size of {} bytes",
            MAX_IMAGE_SIZE
        ));
    }

    // 2. Open through held descriptor with O_NOFOLLOW
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("Failed to open file safely with O_NOFOLLOW: {}", e))?;

    // 3. Re-verify attributes on the held descriptor
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("Failed to read descriptor metadata: {}", e))?;
    if !fd_meta.is_file() {
        return Err("Descriptor is not a regular file".to_string());
    }
    if fd_meta.len() > MAX_IMAGE_SIZE as u64 {
        return Err(format!(
            "Descriptor file size exceeds {} bytes",
            MAX_IMAGE_SIZE
        ));
    }

    // SAFETY: getuid returns the real UID of the running process
    if fd_meta.uid() != unsafe { getuid() } {
        return Err("File is not owned by current user".to_string());
    }

    // 4. Bounded read
    let mut data = Vec::with_capacity(fd_meta.len() as usize);
    let mut handle = (&mut file).take((MAX_IMAGE_SIZE + 1) as u64);
    handle
        .read_to_end(&mut data)
        .map_err(|e| format!("Read failed: {}", e))?;
    if data.len() > MAX_IMAGE_SIZE {
        return Err("Read data exceeded maximum file buffer limit".to_string());
    }

    let bytes_before = data.len();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // 5. Lossless metadata stripping by magic header / extension
    let out = if data.len() >= 4 && data[0] == 0xFF && data[1] == 0xD8 {
        strip_jpeg_metadata(&data)?
    } else if data.len() >= 8 && data[..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] {
        strip_png_metadata(&data)
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        scrub_webp_bytes(&data)?
    } else if data.starts_with(b"%PDF-") {
        scrub_pdf_bytes(&data)?
    } else if ext == "svg" {
        scrub_svg_bytes(&data)?
    } else {
        return Err("Unsupported format or invalid header (JPEG/PNG/WebP/SVG/PDF)".to_string());
    };
    let bytes_after = out.len();

    // Close descriptor before replacing file
    drop(file);

    // 6. Same-directory atomic replacement: write to .tmp_clean_..., verify, sync_all, rename
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = parent.join(format!(".tmp_clean_{}_{}", std::process::id(), nanos));

    let orig_mode = fd_meta.mode() & 0o777;
    let target_mode = if orig_mode != 0 { orig_mode } else { 0o600 };

    struct TempFileGuard<'a> {
        path: &'a Path,
        active: bool,
    }
    impl<'a> Drop for TempFileGuard<'a> {
        fn drop(&mut self) {
            if self.active {
                let _ = fs::remove_file(self.path);
            }
        }
    }

    let mut guard = TempFileGuard {
        path: &tmp_path,
        active: true,
    };

    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(target_mode)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temporary clean file: {}", e))?;

    let _ = tmp_file.set_permissions(fs::Permissions::from_mode(target_mode));

    tmp_file
        .write_all(&out)
        .map_err(|e| format!("Failed to write cleaned image bytes: {}", e))?;

    tmp_file
        .sync_all()
        .map_err(|e| format!("Failed to sync cleaned file to disk: {}", e))?;

    let tmp_meta = tmp_file
        .metadata()
        .map_err(|e| format!("Failed to read temp metadata: {}", e))?;
    if tmp_meta.len() != out.len() as u64 {
        return Err("Written bytes verification mismatch".to_string());
    }

    drop(tmp_file);

    // Re-verify target path is still a regular file owned by current user prior to rename
    let pre_rename_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot verify target prior to rename: {}", e))?;
    if pre_rename_meta.file_type().is_symlink() {
        return Err("Target path changed to symlink during cleaning".to_string());
    }
    // SAFETY: getuid has no preconditions
    if !pre_rename_meta.is_file() || pre_rename_meta.uid() != unsafe { getuid() } {
        return Err("Target path changed to non-regular or foreign-owned file".to_string());
    }

    fs::rename(&tmp_path, path)
        .map_err(|e| format!("Failed to atomically replace image: {}", e))?;

    guard.active = false;

    Ok((bytes_before, bytes_after))
}

/// Removes EXIF/XMP/comment segments from a JPEG without re-encoding, in every scan
/// of a progressive JPEG, and drops everything after the end-of-image marker.
///
/// Kept on purpose: APP0 (JFIF), APP2 ICC_PROFILE (colour management) and APP14
/// "Adobe" (colour transform; dropping it corrupts CMYK/YCCK images). Malformed or
/// truncated segment headers abort with an error instead of producing a truncated
/// file that would then atomically replace the original.
pub(crate) fn strip_jpeg_metadata(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut idx = 2;
    loop {
        if idx >= data.len() {
            return Err("Truncated JPEG: no start-of-scan marker found".to_string());
        }
        if data[idx] != 0xFF {
            return Err(format!("Malformed JPEG: expected marker at offset {}", idx));
        }
        while idx < data.len() && data[idx] == 0xFF {
            idx += 1;
        }
        if idx >= data.len() {
            return Err("Truncated JPEG marker".to_string());
        }
        let marker = data[idx];
        idx += 1;
        match marker {
            // End of image. Anything after it is dropped: phones append a second
            // image (MPF) with its own EXIF/GPS there, and vendors add trailers.
            0xD9 => {
                out.extend_from_slice(&[0xFF, 0xD9]);
                return Ok(out);
            }
            0xDA => {
                // Start of scan: copy the header, then the entropy-coded data up to the
                // next real marker. Progressive JPEGs have more segments (and possibly
                // APPn/COM) between scans, so parsing continues instead of copying the
                // rest verbatim.
                if idx + 2 > data.len() {
                    return Err("Truncated JPEG scan header".to_string());
                }
                let len = ((data[idx] as usize) << 8) | (data[idx + 1] as usize);
                if len < 2 || idx + len > data.len() {
                    return Err("Malformed JPEG scan header length".to_string());
                }
                out.extend_from_slice(&[0xFF, 0xDA]);
                out.extend_from_slice(&data[idx..idx + len]);
                idx += len;
                let start = idx;
                while idx + 1 < data.len() {
                    if data[idx] != 0xFF {
                        idx += 1;
                        continue;
                    }
                    match data[idx + 1] {
                        // Stuffed 0xFF byte or restart marker: still scan data
                        0x00 | 0xD0..=0xD7 => idx += 2,
                        // Fill byte before a marker
                        0xFF => idx += 1,
                        _ => break,
                    }
                }
                if idx + 1 >= data.len() {
                    // No EOI: keep the scan data as it was
                    out.extend_from_slice(&data[start..]);
                    return Ok(out);
                }
                out.extend_from_slice(&data[start..idx]);
                continue;
            }
            // Standalone markers carry no length field
            0x01 | 0xD0..=0xD7 => {
                out.extend_from_slice(&[0xFF, marker]);
                continue;
            }
            _ => {}
        }
        if idx + 2 > data.len() {
            return Err("Truncated JPEG segment length".to_string());
        }
        let len = ((data[idx] as usize) << 8) | (data[idx + 1] as usize);
        if len < 2 || idx + len > data.len() {
            return Err(format!("Malformed JPEG segment 0x{:02X} length", marker));
        }
        let payload = &data[idx + 2..idx + len];
        let keep_colour_info = (marker == 0xE2 && payload.starts_with(b"ICC_PROFILE\0"))
            || (marker == 0xEE && payload.starts_with(b"Adobe"));
        let is_meta = ((0xE1..=0xEF).contains(&marker) || marker == 0xFE) && !keep_colour_info;
        if !is_meta {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&data[idx..idx + len]);
        }
        idx += len;
    }
}

/// Removes textual and EXIF chunks (tEXt, zTXt, iTXt, eXIf) from a PNG.
pub(crate) fn strip_png_metadata(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&data[..8]);
    let mut idx = 8;
    while idx + 12 <= data.len() {
        let length =
            u32::from_be_bytes([data[idx], data[idx + 1], data[idx + 2], data[idx + 3]]) as usize;
        let chunk_type = &data[idx + 4..idx + 8];
        let total_chunk_len = 12usize.saturating_add(length);
        if idx.saturating_add(total_chunk_len) > data.len() {
            out.extend_from_slice(&data[idx..]);
            return out;
        }
        let is_meta = matches!(chunk_type, b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf");
        if !is_meta {
            out.extend_from_slice(&data[idx..idx + total_chunk_len]);
        }
        idx += total_chunk_len;
    }
    // Keep any trailing bytes that do not form a full chunk instead of dropping them
    out.extend_from_slice(&data[idx..]);
    out
}

/// Shared lossless metadata scrubber for image byte buffers (`image/jpeg`, `image/png`, `image/webp`).
/// Returns `(cleaned_bytes, bytes_removed)`.
pub(crate) fn scrub_image_bytes(mime: &str, data: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let lower_mime = mime.trim().to_ascii_lowercase();
    let cleaned = match lower_mime.as_str() {
        "image/jpeg" | "image/jpg" => strip_jpeg_metadata(data)?,
        "image/png" => {
            if data.len() < 8 || data[..8] != [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] {
                return Err("Invalid PNG header".to_string());
            }
            strip_png_metadata(data)
        }
        "image/webp" => scrub_webp_bytes(data)?,
        _ => {
            if data.len() >= 4 && data[0] == 0xFF && data[1] == 0xD8 {
                strip_jpeg_metadata(data)?
            } else if data.len() >= 8
                && data[..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
            {
                strip_png_metadata(data)
            } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
                scrub_webp_bytes(data)?
            } else {
                return Err(format!("Unsupported image MIME type: {}", mime));
            }
        }
    };
    let removed = data.len().saturating_sub(cleaned.len());
    Ok((cleaned, removed))
}

/// Losslessly strips `EXIF` and `XMP ` chunks from a RIFF WebP container, clearing
/// the EXIF (`0x08`) and XMP (`0x04`) feature flags inside `VP8X` if present and
/// updating the RIFF container length accurately with odd-byte padding respected.
pub(crate) fn scrub_webp_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return Err("Invalid WebP RIFF header".to_string());
    }
    let riff_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if riff_size < 4 {
        return Err("Malformed WebP RIFF size".to_string());
    }
    let end = data.len().min(8usize.saturating_add(riff_size));
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(b"RIFF\0\0\0\0WEBP");

    let mut idx = 12usize;
    while idx < end {
        if idx + 8 > end {
            return Err("Truncated WebP chunk header".to_string());
        }
        let fourcc = &data[idx..idx + 4];
        let chunk_size =
            u32::from_le_bytes([data[idx + 4], data[idx + 5], data[idx + 6], data[idx + 7]])
                as usize;
        let pad = chunk_size & 1;
        let total = 8usize
            .checked_add(chunk_size)
            .and_then(|n| n.checked_add(pad))
            .ok_or_else(|| "WebP chunk length overflow".to_string())?;
        if idx.saturating_add(total) > end {
            return Err("Truncated WebP chunk payload".to_string());
        }
        let drop_chunk = fourcc == b"EXIF" || fourcc == b"XMP ";
        if !drop_chunk {
            if fourcc == b"VP8X" && chunk_size >= 1 {
                out.extend_from_slice(&data[idx..idx + 8]);
                let mut payload = data[idx + 8..idx + 8 + chunk_size].to_vec();
                payload[0] &= !(0x08 | 0x04);
                out.extend_from_slice(&payload);
                if pad == 1 {
                    out.push(0);
                }
            } else {
                out.extend_from_slice(&data[idx..idx + total]);
            }
        }
        idx += total;
    }

    let new_riff_size = out
        .len()
        .checked_sub(8)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| "WebP output exceeds RIFF size limit".to_string())?;
    out[4..8].copy_from_slice(&new_riff_size.to_le_bytes());
    Ok(out)
}

/// Rejects SVGs containing active `<script` or `javascript:` content (case-insensitive),
/// and strips `<metadata ...>...</metadata>` blocks, XML comments, and `inkscape:*` /
/// `sodipodi:*` attributes inside element tags.
pub(crate) fn scrub_svg_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(data).map_err(|_| "SVG file is not valid UTF-8".to_string())?;
    let lower = text.to_ascii_lowercase();
    if lower.contains("<script") || lower.contains("javascript:") {
        return Err(
            "SVG rejected: contains disallowed active content (<script or javascript:)".to_string(),
        );
    }
    if !lower.contains("<svg") {
        return Err("Invalid SVG: missing <svg> root element".to_string());
    }

    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut metadata_depth = 0usize;

    while i < bytes.len() {
        // XML comment <!-- ... -->
        if bytes[i..].starts_with(b"<!--") {
            let Some(rel_end) = text[i + 4..].find("-->") else {
                return Err("Malformed SVG: unclosed XML comment".to_string());
            };
            i += 4 + rel_end + 3;
            continue;
        }

        if bytes[i] == b'<' {
            // Find matching '>' outside quotes
            let mut j = i + 1;
            let mut quote: Option<u8> = None;
            while j < bytes.len() {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    break;
                }
                j += 1;
            }
            if j >= bytes.len() {
                return Err("Malformed SVG: unclosed tag".to_string());
            }
            let tag = &text[i..=j];
            let tag_lower = tag.to_ascii_lowercase();
            let is_meta_open = tag_lower.starts_with("<metadata")
                && tag_lower
                    .as_bytes()
                    .get(9)
                    .is_some_and(|c| c.is_ascii_whitespace() || *c == b'>' || *c == b'/');
            let is_meta_close = tag_lower.starts_with("</metadata")
                && tag_lower
                    .as_bytes()
                    .get(10)
                    .is_some_and(|c| c.is_ascii_whitespace() || *c == b'>');

            if is_meta_open {
                let self_closing = tag.trim_end().ends_with("/>");
                if !self_closing {
                    metadata_depth += 1;
                }
                i = j + 1;
                continue;
            }
            if is_meta_close {
                metadata_depth = metadata_depth.saturating_sub(1);
                i = j + 1;
                continue;
            }
            if metadata_depth == 0 {
                out.push_str(&strip_editor_attrs_from_tag(tag));
            }
            i = j + 1;
        } else {
            let next_lt = text[i..].find('<').map_or(bytes.len(), |off| i + off);
            if metadata_depth == 0 {
                out.push_str(&text[i..next_lt]);
            }
            i = next_lt;
        }
    }

    Ok(out.into_bytes())
}

fn strip_editor_attrs_from_tag(tag: &str) -> String {
    if tag.starts_with("</") || tag.starts_with("<?") || tag.starts_with("<!") {
        return tag.to_string();
    }
    let inner = match tag.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        Some(s) => s,
        None => return tag.to_string(),
    };
    let (body, closing) = if let Some(stripped) = inner.strip_suffix('/') {
        (stripped, "/>")
    } else {
        (inner, ">")
    };
    let b = body.as_bytes();
    let mut out = String::with_capacity(tag.len());
    out.push('<');

    // Copy element name
    let mut i = 0usize;
    while i < b.len() && !b[i].is_ascii_whitespace() {
        out.push(b[i] as char);
        i += 1;
    }

    // Parse attributes one by one
    while i < b.len() {
        let ws_start = i;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            out.push_str(&body[ws_start..]);
            break;
        }
        let name_start = i;
        while i < b.len() && b[i] != b'=' && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        let attr_name = &body[name_start..i];
        let attr_lower = attr_name.to_ascii_lowercase();
        let drop_attr = attr_lower.starts_with("inkscape:") || attr_lower.starts_with("sodipodi:");

        let after_name = i;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                if i < b.len() {
                    i += 1;
                }
            } else {
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
            if !drop_attr {
                out.push_str(&body[ws_start..i]);
            }
        } else {
            if !drop_attr {
                out.push_str(&body[ws_start..after_name]);
            }
            i = after_name;
        }
    }

    out.push_str(closing);
    out
}

/// Scrubs PDF `/Info` dictionary string values and `<x:xmpmeta ...>...</x:xmpmeta>` interior
/// in-place using ASCII spaces so byte lengths and all `xref` offsets remain 100% preserved.
pub(crate) fn scrub_pdf_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    if !data.starts_with(b"%PDF-") {
        return Err("Invalid PDF header".to_string());
    }
    let mut out = data.to_vec();

    // 1. Overwrite interior of <x:xmpmeta ...>...</x:xmpmeta> with ASCII spaces
    let open_needle = b"<x:xmpmeta";
    let close_needle = b"</x:xmpmeta>";
    let mut pos = 0usize;
    while let Some(rel_open) = find_bytes_case_insensitive(&out[pos..], open_needle) {
        let open_start = pos + rel_open;
        let Some(rel_gt) = out[open_start..].iter().position(|&b| b == b'>') else {
            break;
        };
        let content_start = open_start + rel_gt + 1;
        let Some(rel_close) = find_bytes_case_insensitive(&out[content_start..], close_needle)
        else {
            break;
        };
        let content_end = content_start + rel_close;
        for byte in &mut out[content_start..content_end] {
            *byte = b' ';
        }
        pos = content_end + close_needle.len();
    }

    // 2. Scrub /Info dictionary values with exact byte-length preservation
    const PDF_INFO_KEYS: &[&[u8]] = &[
        b"/Author",
        b"/Creator",
        b"/Producer",
        b"/Title",
        b"/Subject",
        b"/Keywords",
        b"/CreationDate",
        b"/ModDate",
    ];
    let mut idx = 0usize;
    while idx < out.len() {
        if out[idx] != b'/' {
            idx += 1;
            continue;
        }
        let mut matched_len = None;
        for key in PDF_INFO_KEYS {
            if out[idx..].starts_with(key) {
                let next = out.get(idx + key.len()).copied().unwrap_or(b' ');
                if matches!(
                    next,
                    b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | 0 | b'(' | b'<' | b'/'
                ) {
                    matched_len = Some(key.len());
                    break;
                }
            }
        }
        let Some(klen) = matched_len else {
            idx += 1;
            continue;
        };
        let mut v = idx + klen;
        while v < out.len() && matches!(out[v], b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | 0) {
            v += 1;
        }
        if v >= out.len() {
            break;
        }
        if out[v] == b'(' {
            let mut cur = v + 1;
            let mut depth = 1usize;
            while cur < out.len() && depth > 0 {
                match out[cur] {
                    b'\\' => {
                        out[cur] = b' ';
                        if cur + 1 < out.len() {
                            out[cur + 1] = b' ';
                            cur += 2;
                        } else {
                            cur += 1;
                        }
                    }
                    b'(' => {
                        depth += 1;
                        out[cur] = b' ';
                        cur += 1;
                    }
                    b')' => {
                        depth -= 1;
                        if depth > 0 {
                            out[cur] = b' ';
                        }
                        cur += 1;
                    }
                    _ => {
                        out[cur] = b' ';
                        cur += 1;
                    }
                }
            }
            idx = cur;
        } else if out[v] == b'<' && out.get(v + 1) != Some(&b'<') {
            let mut cur = v + 1;
            while cur < out.len() && out[cur] != b'>' {
                out[cur] = b' ';
                cur += 1;
            }
            idx = cur.saturating_add(1);
        } else {
            idx += klen;
        }
    }

    debug_assert_eq!(out.len(), data.len());
    Ok(out)
}

fn find_bytes_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// Scrubs PNG/WebP/JPEG metadata directly inside the Wayland clipboard via `wl-paste`/`wl-copy`.
pub(crate) fn scrub_clipboard() -> Result<(String, usize, usize, usize), String> {
    let wl_paste = "/usr/bin/wl-paste";
    let wl_copy = "/usr/bin/wl-copy";
    if !Path::new(wl_paste).exists() || !Path::new(wl_copy).exists() {
        return Err("wl-paste / wl-copy not found in /usr/bin (install wl-clipboard)".to_string());
    }

    let mut extra_envs = Vec::new();
    let wayland = env::var("WAYLAND_DISPLAY").unwrap_or_default();
    if !wayland.is_empty() {
        extra_envs.push(("WAYLAND_DISPLAY", wayland.as_str()));
    }
    let runtime = env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    if !runtime.is_empty() {
        extra_envs.push(("XDG_RUNTIME_DIR", runtime.as_str()));
    }

    let types_out = run_cmd_bounded(
        wl_paste,
        &["--list-types"],
        &extra_envs,
        Instant::now() + Duration::from_secs(3),
        16 * 1024,
    )
    .ok_or_else(|| "Failed to query clipboard MIME types via wl-paste".to_string())?;
    let types_text = String::from_utf8_lossy(&types_out);
    let mime = ["image/png", "image/webp", "image/jpeg"]
        .into_iter()
        .find(|candidate| types_text.lines().any(|l| l.trim() == *candidate))
        .ok_or_else(|| "No JPEG, PNG, or WebP image found in clipboard".to_string())?;

    let raw = run_cmd_bounded(
        wl_paste,
        &["--no-newline", "--type", mime],
        &extra_envs,
        Instant::now() + Duration::from_secs(5),
        MAX_CLIPBOARD_SIZE,
    )
    .ok_or_else(|| "Failed to read image from clipboard (or exceeded 64 MiB)".to_string())?;

    let (cleaned, removed) = scrub_image_bytes(mime, &raw)?;
    let ok = run_cmd_write_stdin_bounded(
        wl_copy,
        &["--type", mime],
        &extra_envs,
        &cleaned,
        Instant::now() + Duration::from_secs(5),
    );
    if !ok {
        return Err("Failed to write scrubbed image back to clipboard via wl-copy".to_string());
    }
    Ok((mime.to_string(), raw.len(), cleaned.len(), removed))
}

pub(crate) fn scrub_downloads() -> usize {
    let Some(ddir) = dirs_downloads() else {
        return 0;
    };
    let mut cleaned = 0;
    if let Ok(entries) = fs::read_dir(ddir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    if let Some(ext) = p.extension() {
                        let ext_str = ext.to_string_lossy().to_lowercase();
                        if matches!(
                            ext_str.as_str(),
                            "jpg" | "jpeg" | "png" | "webp" | "svg" | "pdf"
                        ) && clean_file(&p).is_ok()
                        {
                            cleaned += 1;
                        }
                    }
                }
            }
        }
    }
    cleaned
}

pub(crate) fn dirs_downloads() -> Option<PathBuf> {
    let home = env::var("HOME").ok()?;
    if !home.starts_with('/') {
        return None;
    }
    Some(Path::new(&home).join("Downloads"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() + 2) as u16;
        let mut v = vec![0xFF, marker];
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn test_jpeg_metadata_between_scans_and_after_eoi_is_removed() {
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(seg(0xE0, b"JFIF\0\x01\x01"));
        jpg.extend(seg(0xE1, b"Exif\0\0GPS-PRIMARY"));
        jpg.extend(seg(0xC2, b"\x08\x00\x10\x00\x10\x01\x01\x11\x00"));
        jpg.extend(seg(0xDA, b"\x01\x01\x00\x00\x3f\x00"));
        jpg.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]);
        // Progressive: metadata between the scans
        jpg.extend(seg(0xE1, b"Exif\0\0GPS-BETWEEN"));
        jpg.extend(seg(0xFE, b"comment"));
        jpg.extend(seg(0xDA, b"\x01\x01\x00\x00\x3f\x00"));
        jpg.extend_from_slice(&[0x78, 0x9A]);
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        // MPF secondary image with its own EXIF after EOI
        jpg.extend_from_slice(&[0xFF, 0xD8]);
        jpg.extend(seg(0xE1, b"Exif\0\0GPS-SECONDARY"));
        jpg.extend_from_slice(&[0xFF, 0xD9]);

        let out = strip_jpeg_metadata(&jpg).unwrap();
        let has = |needle: &[u8]| out.windows(needle.len()).any(|w| w == needle);
        assert!(!has(b"Exif"));
        assert!(!has(b"comment"));
        assert!(has(b"JFIF"));
        // Scan data (with its stuffed byte and restart marker) survives intact
        assert!(has(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]));
        assert!(has(&[0x78, 0x9A, 0xFF, 0xD9]));
        assert!(out.ends_with(&[0xFF, 0xD9]));
    }

    fn webp_chunk(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(fourcc);
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        v.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            v.push(0);
        }
        v
    }

    #[test]
    fn test_scrub_webp_drops_exif_xmp_and_clears_vp8x_flags() {
        let mut body = Vec::new();
        body.extend_from_slice(b"WEBP");
        // VP8X with EXIF (0x08) | XMP (0x04) | ICCP (0x20) set
        let vp8x = [0x2C, 0, 0, 0, 1, 0, 0, 1, 0, 0];
        body.extend(webp_chunk(b"VP8X", &vp8x));
        body.extend(webp_chunk(b"ICCP", b"icc")); // odd length tests RIFF padding
        body.extend(webp_chunk(b"VP8 ", b"pixeldata!"));
        body.extend(webp_chunk(b"EXIF", b"GPS-DATA"));
        body.extend(webp_chunk(b"XMP ", b"<x:xmpmeta>secret</x:xmpmeta>"));

        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&(body.len() as u32).to_le_bytes());
        webp.extend(body);

        let (cleaned, removed) = scrub_image_bytes("image/webp", &webp).unwrap();
        assert!(removed > 0);
        assert!(!cleaned.windows(4).any(|w| w == b"EXIF"));
        assert!(!cleaned.windows(4).any(|w| w == b"XMP "));
        assert!(cleaned.windows(4).any(|w| w == b"ICCP"));
        assert!(cleaned.windows(10).any(|w| w == b"pixeldata!"));
        // RIFF size header matches output.len() - 8
        let riff_len = u32::from_le_bytes([cleaned[4], cleaned[5], cleaned[6], cleaned[7]]);
        assert_eq!(riff_len as usize, cleaned.len() - 8);
        // VP8X flags cleared EXIF & XMP while preserving ICCP (0x20)
        let vp8x_pos = cleaned.windows(4).position(|w| w == b"VP8X").unwrap();
        assert_eq!(cleaned[vp8x_pos + 8], 0x20);
    }

    #[test]
    fn test_scrub_svg_strips_metadata_and_rejects_scripts() {
        let dirty = br#"<svg xmlns="http://www.w3.org/2000/svg" inkscape:version="1.3" sodipodi:docname="secret.svg"><!-- author comment --><metadata><rdf:RDF>GPS</rdf:RDF></metadata><rect width="10" height="10" /></svg>"#;
        let cleaned = String::from_utf8(scrub_svg_bytes(dirty).unwrap()).unwrap();
        assert!(!cleaned.contains("metadata"));
        assert!(!cleaned.contains("author comment"));
        assert!(!cleaned.contains("inkscape:"));
        assert!(!cleaned.contains("sodipodi:"));
        assert!(cleaned.contains("<rect width=\"10\" height=\"10\" />"));

        assert!(scrub_svg_bytes(br#"<svg><script>alert(1)</script></svg>"#).is_err());
        assert!(scrub_svg_bytes(br#"<svg><a href="JaVaScRiPt:void(0)">x</a></svg>"#).is_err());
    }

    #[test]
    fn test_scrub_pdf_preserves_exact_byte_length_and_xref_offsets() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Author (Alice \\(Sec\\)) /Creator <414C494345> /Producer (LibreOffice) /Title (Secret) /CreationDate (D:20261229) >>\nendobj\n2 0 obj\n<< /Type /Metadata >>\nstream\n<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF>PRIVATE-XMP</rdf:RDF></x:xmpmeta>\nendstream\nendobj\n";
        let cleaned = scrub_pdf_bytes(pdf).unwrap();
        assert_eq!(
            cleaned.len(),
            pdf.len(),
            "PDF byte length must stay identical for xref validity"
        );
        let text = String::from_utf8_lossy(&cleaned);
        assert!(!text.contains("Alice"));
        assert!(!text.contains("414C494345"));
        assert!(!text.contains("LibreOffice"));
        assert!(!text.contains("Secret"));
        assert!(!text.contains("D:20261229"));
        assert!(!text.contains("PRIVATE-XMP"));
        assert!(text.contains("<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">"));
        assert!(text.contains("</x:xmpmeta>"));
        assert_eq!(
            text.find("2 0 obj"),
            String::from_utf8_lossy(pdf).find("2 0 obj")
        );
    }
}
