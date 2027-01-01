use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, File},
    io::{self, Read},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use pulldown_cmark::{Event, Parser, Tag, TagEnd};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(super) const SECTIONS: &[&str] = &[
    "memory",
    "reference",
    "travel",
    "creative",
    "tax",
    "sites",
    "automations",
    "workspace-maintenance",
    "slack-setup",
];
const EXCLUDED: &[&str] = &[
    "tmp",
    "repos",
    "downloads",
    "media",
    "node_modules",
    "target",
    "runtime",
];

fn allowed(path: &Path) -> bool {
    path.components().all(|part| {
        let part = part.as_os_str().to_string_lossy();
        !part.starts_with('.') && !EXCLUDED.contains(&part.as_ref())
    })
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Resolve from the pinned workspace descriptor without links or mount crossings.
fn open(root: &File, path: &Path, directory: bool) -> io::Result<File> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let how = OpenHow {
        flags: (flags | if directory { libc::O_DIRECTORY } else { 0 }) as u64,
        mode: 0,
        resolve: 0x01 | 0x04 | 0x08, // NO_XDEV | NO_SYMLINKS | BENEATH
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

pub(super) fn files(root: &File) -> io::Result<BTreeMap<PathBuf, String>> {
    let mut files = BTreeMap::new();
    let mut todo = vec![PathBuf::new()];
    while let Some(dir) = todo.pop() {
        let handle = if dir.as_os_str().is_empty() {
            root.try_clone()?
        } else {
            open(root, &dir, true)?
        };
        for entry in fs::read_dir(format!("/proc/self/fd/{}", handle.as_raw_fd()))? {
            let entry = entry?;
            let path = dir.join(entry.file_name());
            if !allowed(&path) {
                continue;
            }
            let kind = entry.file_type()?;
            if kind.is_dir()
                && (!dir.as_os_str().is_empty()
                    || SECTIONS.iter().any(|name| path == Path::new(name)))
            {
                match open(root, &path, true) {
                    Ok(_) => todo.push(path),
                    Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {}
                    Err(error) => return Err(error),
                }
            } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "md") {
                let mut file = match open(root, &path, false) {
                    Ok(file) => file,
                    Err(error) if error.raw_os_error() == Some(libc::EXDEV) => continue,
                    Err(error) => return Err(error),
                };
                if file.metadata()?.is_file() {
                    let mut content = String::new();
                    match file.read_to_string(&mut content) {
                        Ok(_) => {
                            files.insert(path, content);
                        }
                        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                            crate::diagnostics::event(
                                "workspace_search",
                                "scan_file",
                                "invalid_utf8",
                            )
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }
    Ok(files)
}

pub(super) fn documents(workspace: &str, path: &Path, content: &str) -> Vec<Value> {
    let mut sections = Vec::new();
    let mut heading = String::new();
    let mut body = String::new();
    let mut in_heading = false;
    let mut title = None;
    for event in Parser::new(content) {
        match event {
            Event::Start(Tag::Heading { .. }) => {
                if !body.trim().is_empty() {
                    sections.push((heading.clone(), std::mem::take(&mut body)));
                }
                heading.clear();
                in_heading = true;
            }
            Event::End(TagEnd::Heading(_)) => {
                in_heading = false;
                title.get_or_insert_with(|| heading.clone());
            }
            Event::Text(text) | Event::Code(text) => {
                let field = if in_heading { &mut heading } else { &mut body };
                field.push_str(&text);
            }
            Event::SoftBreak | Event::HardBreak | Event::End(TagEnd::Paragraph) => body.push('\n'),
            _ => {}
        }
    }
    if !body.trim().is_empty() || !heading.is_empty() {
        sections.push((heading, body));
    }
    let title = title.unwrap_or_else(|| {
        path.file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    });
    let prefixes: Vec<_> = path
        .ancestors()
        .filter(|path| !path.as_os_str().is_empty())
        .collect();
    sections.into_iter().enumerate().map(|(ordinal, (heading, body))| {
        let path = path.to_string_lossy();
        let id = hex::encode(Sha256::digest(format!("{path}\0{ordinal}")));
        json!({"id":id,"workspace":workspace,"path":path,"title":title,"heading":heading,"body":body,"pathPrefixes":prefixes})
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_durable_notes_without_following_aliases() {
        let root = tempfile::tempdir().unwrap();
        for directory in ["memory", "memory/tmp", "repos"] {
            fs::create_dir(root.path().join(directory)).unwrap();
        }
        for path in [
            "MEMORY.md",
            "memory/notes.md",
            "memory/tmp/excluded.md",
            "repos/README.md",
        ] {
            fs::write(root.path().join(path), "# Heading\n\nBody").unwrap();
        }
        std::os::unix::fs::symlink(
            root.path().join("repos/README.md"),
            root.path().join("memory/alias.md"),
        )
        .unwrap();
        let files = files(&File::open(root.path()).unwrap()).unwrap();
        assert_eq!(
            files.keys().collect::<Vec<_>>(),
            [Path::new("MEMORY.md"), Path::new("memory/notes.md")]
        );
        let records = documents(
            "test",
            Path::new("MEMORY.md"),
            &files[Path::new("MEMORY.md")],
        );
        assert_eq!(records[0]["heading"], "Heading");
        assert_eq!(records[0]["body"], "Body\n");
    }
}
