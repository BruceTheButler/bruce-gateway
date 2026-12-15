use super::*;

pub(super) async fn copy_generated_image(
    home: &std::path::Path,
    thread: &str,
    item: &Value,
    name_prefix: &str,
) -> Result<String> {
    use std::{
        fs::OpenOptions,
        io::{Read, Seek},
        os::unix::fs::OpenOptionsExt,
        path::Path,
    };

    // The pinned Codex release saves each thread's images under this directory.
    let path = item["savedPath"].as_str().map(Path::new).ok_or_else(|| {
        failure(
            "workspace_source",
            "missing_path",
            "Codex did not provide a saved image path",
        )
    })?;
    let home = home.canonicalize()?;
    let directory = home.join("generated_images").join(thread);
    let resolved = path.canonicalize().inspect_err(|error| {
        crate::diagnostics::io_error("image_generation", "workspace_source", error);
    })?;
    if resolved.parent() != Some(directory.as_path()) {
        return Err(failure(
            "workspace_source",
            "path_outside_thread",
            "generated image path is outside the current thread's image directory",
        )
        .into());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(resolved)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 20 * 1024 * 1024 {
        return Err(failure(
            "workspace_source",
            "invalid_file_or_size",
            "generated image is not a regular file of at most 20 MiB",
        )
        .into());
    }
    let mut signature = [0; 8];
    file.read_exact(&mut signature)?;
    let extension = if &signature == b"\x89PNG\r\n\x1a\n" {
        "png"
    } else if matches!(&signature[..6], b"GIF87a" | b"GIF89a") {
        "gif"
    } else {
        return Err(failure(
            "workspace_source",
            "unsupported_format",
            "generated image format is not supported",
        )
        .into());
    };
    file.rewind()?;
    let id = item["id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .ok_or("missing image item ID")?;
    let digest = format!("{:x}", Sha256::digest(id));
    let name = format!("{name_prefix}{}.{extension}", &digest[..16]);
    crate::executor::save_generated_image(file, &name).await?;
    Ok(format!("/workspace/{name}"))
}
