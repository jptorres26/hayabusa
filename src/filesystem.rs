#[cfg(target_os = "windows")]
use std::fs;
use std::fs::DirEntry;
use std::io;

/// The regular entry types accepted while collecting files from an input directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputEntryType {
    File,
    Directory,
}

/// Classify a directory entry without following links. Symlinks, Windows reparse points, and
/// special filesystem objects are deliberately excluded from directory-provided input.
pub fn classify_input_entry(entry: &DirEntry) -> io::Result<Option<InputEntryType>> {
    let file_type = entry.file_type()?;
    if file_type.is_symlink() || is_reparse_point(entry)? {
        return Ok(None);
    }
    if file_type.is_file() {
        Ok(Some(InputEntryType::File))
    } else if file_type.is_dir() {
        Ok(Some(InputEntryType::Directory))
    } else {
        Ok(None)
    }
}

#[cfg(target_os = "windows")]
fn is_reparse_point(entry: &DirEntry) -> io::Result<bool> {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    Ok(fs::symlink_metadata(entry.path())?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(target_os = "windows"))]
fn is_reparse_point(_entry: &DirEntry) -> io::Result<bool> {
    Ok(false)
}
