//! Just enough ELF reading for the compatibility check: processor type,
//! dynamic loader, needed libraries and the newest glibc version required.
//! The input is untrusted: every offset is checked.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Default, PartialEq)]
pub struct Elf {
    pub arch: &'static str,
    /// The program that loads it; `None` for a static program.
    pub interpreter: Option<String>,
    pub needed: Vec<String>,
    /// Library folders named in the program (RPATH and RUNPATH), in order.
    pub search: Vec<String>,
    /// For example (2, 34).
    pub min_glibc: Option<(u32, u32)>,
}

/// Opens a regular file without waiting: a FIFO or device in a folder being
/// checked would otherwise hold the check for ever (code review 15).
/// `None` when it is something other than a regular file.
pub(crate) fn open_regular(path: &Path) -> io::Result<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    Ok(file.metadata()?.is_file().then_some(file))
}

pub fn is_elf(path: &Path) -> io::Result<bool> {
    let mut magic = [0u8; 4];
    let Some(mut file) = open_regular(path)? else {
        return Ok(false);
    };
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(magic == *b"\x7fELF"),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

fn bad(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("damaged program file: {what}"),
    )
}

struct Source<R> {
    inner: R,
}

impl<R: Read + Seek> Source<R> {
    fn bytes(&mut self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if len > 4 * 1024 * 1024 {
            return Err(bad("a table is unreasonably large"));
        }
        self.inner.seek(SeekFrom::Start(offset))?;
        let mut data = vec![0; len];
        self.inner
            .read_exact(&mut data)
            .map_err(|_| bad("it ends early"))?;
        Ok(data)
    }

    fn string(&mut self, offset: u64) -> io::Result<String> {
        self.inner.seek(SeekFrom::Start(offset))?;
        let mut data = Vec::new();
        let mut byte = [0u8];
        loop {
            self.inner
                .read_exact(&mut byte)
                .map_err(|_| bad("a name ends early"))?;
            if byte[0] == 0 {
                return Ok(String::from_utf8_lossy(&data).into_owned());
            }
            data.push(byte[0]);
            if data.len() > 4096 {
                return Err(bad("a name is too long"));
            }
        }
    }
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}
fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from(u32_at(d, o)) | u64::from(u32_at(d, o + 4)) << 32
}

pub fn read(path: &Path) -> io::Result<Elf> {
    match open_regular(path)? {
        Some(file) => parse(file),
        None => Err(bad("not a regular file")),
    }
}

pub fn parse(input: impl Read + Seek) -> io::Result<Elf> {
    let mut source = Source { inner: input };
    let header = source.bytes(0, 20)?;
    if &header[..4] != b"\x7fELF" {
        return Err(bad("not a Linux program"));
    }
    let arch = match u16_at(&header, 18) {
        62 => "x86_64",
        183 => "aarch64",
        3 => "x86 (32-bit)",
        40 => "arm (32-bit)",
        243 => "riscv",
        _ => "an unknown processor",
    };
    let mut elf = Elf {
        arch,
        ..Elf::default()
    };
    if header[4] != 2 || header[5] != 1 {
        // 32-bit or big-endian: the processor type already says it cannot run.
        return Ok(elf);
    }
    let header = source.bytes(0, 64)?;
    let table = u64_at(&header, 32);
    let entry_size = usize::from(u16_at(&header, 54));
    let count = usize::from(u16_at(&header, 56));
    if entry_size < 56 || count > 1024 {
        return Err(bad("segment table"));
    }
    let segments = source.bytes(table, entry_size * count)?;
    let mut loads = Vec::new();
    let mut dynamic = None;
    for segment in segments.chunks_exact(entry_size) {
        let kind = u32_at(segment, 0);
        let offset = u64_at(segment, 8);
        let address = u64_at(segment, 16);
        let size = u64_at(segment, 32);
        match kind {
            1 => loads.push((address, offset, size)),
            2 => dynamic = Some((offset, size)),
            3 => elf.interpreter = Some(source.string(offset)?),
            _ => {}
        }
    }
    let Some((offset, size)) = dynamic else {
        return Ok(elf);
    };
    // Virtual addresses in the dynamic section map to file offsets through
    // the load segments.
    let file_offset = |address: u64| -> io::Result<u64> {
        loads
            .iter()
            .find(|(a, _, s)| address >= *a && address - *a < *s)
            .and_then(|(a, o, _)| o.checked_add(address - a))
            .ok_or_else(|| bad("an address points outside the program"))
    };
    let size = usize::try_from(size).map_err(|_| bad("dynamic section"))?;
    let entries = source.bytes(offset, size)?;
    let (mut strings, mut needed, mut versions, mut version_count) = (None, Vec::new(), None, 0);
    let mut search = Vec::new();
    for entry in entries.as_chunks::<16>().0 {
        let (tag, value) = (u64_at(entry, 0), u64_at(entry, 8));
        match tag {
            0 => break,
            1 => needed.push(value),
            15 | 29 => search.push(value),
            5 => strings = Some(value),
            0x6fff_fffe => versions = Some(value),
            0x6fff_ffff => version_count = value.min(1024),
            _ => {}
        }
    }
    let Some(strings) = strings else {
        return Ok(elf);
    };
    let strings = file_offset(strings)?;
    let name = |source: &mut Source<_>, index: u64| {
        source.string(
            strings
                .checked_add(index)
                .ok_or_else(|| bad("name offset"))?,
        )
    };
    // The input is untrusted: a real program needs far fewer.
    if needed.len() > 256 || search.len() > 16 {
        return Err(bad("too many needed libraries"));
    }
    for index in needed {
        elf.needed.push(name(&mut source, index)?);
    }
    for index in search {
        let list = name(&mut source, index)?;
        elf.search.extend(
            list.split(':')
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        );
    }
    if let Some(versions) = versions {
        let mut at = file_offset(versions)?;
        for _ in 0..version_count {
            let need = source.bytes(at, 16)?;
            let mut aux = at + u64::from(u32_at(&need, 8));
            for _ in 0..u16_at(&need, 2).min(1024) {
                let record = source.bytes(aux, 16)?;
                let version = name(&mut source, u64::from(u32_at(&record, 8)))?;
                if let Some(v) = glibc_version(&version) {
                    elf.min_glibc = elf.min_glibc.max(Some(v));
                }
                let next = u32_at(&record, 12);
                if next == 0 {
                    break;
                }
                aux += u64::from(next);
            }
            let next = u32_at(&need, 12);
            if next == 0 {
                break;
            }
            at += u64::from(next);
        }
    }
    Ok(elf)
}

fn glibc_version(name: &str) -> Option<(u32, u32)> {
    let mut parts = name.strip_prefix("GLIBC_")?.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_a_program_of_this_machine() {
        let elf = read(Path::new("/proc/self/exe")).unwrap();
        assert_eq!(elf.arch, std::env::consts::ARCH);
        assert!(elf.interpreter.is_some());
        assert!(elf.needed.iter().any(|n| n.starts_with("libc.so")));
        assert!(elf.min_glibc >= Some((2, 2)));
    }

    #[test]
    fn damaged_input_is_an_error_not_a_crash() {
        let real = std::fs::read("/proc/self/exe").unwrap();
        assert!(parse(Cursor::new(b"#!/bin/sh\n".to_vec())).is_err());
        for cut in [4, 30, 70, 500] {
            assert!(parse(Cursor::new(real[..cut].to_vec())).is_err(), "{cut}");
        }
        let mut garbage = real[..4096].to_vec();
        garbage[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse(Cursor::new(garbage)).is_err());
    }
}
