//! Executable and binary object metadata fact extraction and content sniffing:
//! ELF (including CUDA `.cubin`), Mach-O (including Universal/Fat binaries,
//! code signatures and entitlements), PE/COFF (including `.obj`/`.o` objects,
//! Windows `.com` launchers and Authenticode), legacy DOS MZ/COM, and
//! WebAssembly modules.
//!
//! Every parser operates strictly on untrusted byte slices with bounds-checked
//! reads, overflow-checked arithmetic and hard iteration caps so truncated,
//! corrupt or crafted binaries never panic or spin.

use std::path::Path;

use stencil_code::Kind;

use crate::{
	SNIFF_LEN,
	facts::{FactProvider, FactRow, FactSheet},
};

/// Registered [`FactProvider`] for executable and object formats.
pub const PROVIDER: FactProvider = FactProvider { name: "executable", extract };

/// Maximum ELF program headers scanned.
const MAX_ELF_PHDRS: usize = 1024;
/// Maximum ELF section headers scanned.
const MAX_ELF_SECTIONS: usize = 4096;
/// Maximum ELF `.dynamic` entries scanned.
const MAX_ELF_DYNAMIC: usize = 4096;
/// Maximum ELF symbols scanned for export/import classification.
const MAX_ELF_SYMBOLS: usize = 131_072;
/// Maximum Mach-O load commands scanned.
const MAX_MACHO_CMDS: usize = 4096;
/// Maximum Mach-O sections per segment scanned.
const MAX_MACHO_SECTS: usize = 1024;
/// Maximum Mach-O code-signature `SuperBlob` entries scanned.
const MAX_CS_BLOBS: usize = 64;
/// Maximum PE/COFF sections scanned.
const MAX_PE_SECTIONS: usize = 256;
/// Maximum PE import descriptors scanned.
const MAX_PE_IMPORT_DLLS: usize = 512;
/// Maximum PE import thunks scanned per DLL.
const MAX_PE_THUNKS_PER_DLL: usize = 16_384;
/// Maximum PE export names decoded.
const MAX_PE_EXPORT_NAMES: usize = 16;
/// Maximum WebAssembly sections scanned.
const MAX_WASM_SECTIONS: usize = 4096;
/// Maximum WebAssembly import/export entries decoded.
const MAX_WASM_ENTRIES: usize = 1024;
/// Maximum items shown inline in a summary list row.
const MAX_LIST_SHOWN: usize = 8;
/// Maximum C-string bytes read from string tables.
const MAX_CSTR_LEN: usize = 512;
/// Maximum byte length for an entitlements XML preview.
const MAX_PREVIEW_BYTES: usize = 8192;

/// Byte order of a binary structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endian {
	/// Least-significant byte first.
	Little,
	/// Most-significant byte first.
	Big,
}

impl Endian {
	/// Human-readable endianness label.
	const fn label(self) -> &'static str {
		match self {
			Self::Little => "little-endian",
			Self::Big => "big-endian",
		}
	}
}

/// Probes `head` (and `path` for COFF `.obj`/`.o` files) for executable binary
/// signatures, routing them to [`Kind::Unsupported`] so they open in metadata
/// card mode instead of bare hex.
pub fn sniff_magic(path: &Path, head: &[u8]) -> Option<Kind> {
	if is_elf_magic(head)
		|| is_macho_magic(head)
		|| is_fat_macho_magic(head)
		|| is_pe_magic(head)
		|| is_wasm_magic(head)
	{
		return Some(Kind::Unsupported);
	}
	if has_coff_extension(path) && is_coff_object(head) {
		return Some(Kind::Unsupported);
	}
	if has_com_extension(path) && is_dos_mz_header(head) {
		return Some(Kind::Unsupported);
	}
	None
}

/// Extracts executable facts from `bytes` at `path` if they match ELF, Mach-O,
/// Fat Mach-O, PE, COFF object, DOS MZ/COM, or WebAssembly.
pub fn extract(path: &Path, bytes: &[u8]) -> Option<FactSheet> {
	if is_elf_magic(bytes) {
		return parse_elf(bytes);
	}
	if is_fat_macho_magic(bytes) {
		return parse_fat_macho(bytes);
	}
	if is_macho_magic(bytes) {
		return parse_single_macho(bytes);
	}
	if is_pe_magic(bytes) {
		return parse_pe(bytes);
	}
	if is_wasm_magic(bytes) {
		return parse_wasm(bytes);
	}
	if let Some(sheet) = parse_coff(path, bytes) {
		return Some(sheet);
	}
	parse_dos(path, bytes)
}

/// Returns whether `head` looks like a binary COFF object header (`.obj`/`.o`).
///
/// Requires a known COFF machine ID, a plausible section count (`1..=96`), a
/// NUL byte within [`SNIFF_LEN`] (so plain-text Wavefront `.obj` models never
/// match), and when at least 20 bytes are available a valid optional-header
/// size.
pub fn is_coff_object(head: &[u8]) -> bool {
	if head.len() < 12 {
		return false;
	}
	let window = head.get(..head.len().min(SNIFF_LEN)).unwrap_or(head);
	if !window.contains(&0) {
		return false;
	}
	let Some(machine) = read_u16_le(head, 0) else {
		return false;
	};
	if !is_known_coff_machine(machine) {
		return false;
	}
	let Some(num_sections) = read_u16_le(head, 2) else {
		return false;
	};
	if !(1..=96).contains(&num_sections) {
		return false;
	}
	if head.len() >= 20 {
		let Some(opt_size) = read_u16_le(head, 16) else {
			return false;
		};
		if opt_size != 0
			&& (opt_size > 256 || 20usize.saturating_add(usize::from(opt_size)) > head.len())
		{
			return false;
		}
	}
	true
}

/// Whether `path` ends with `.obj` or `.o` (ASCII case-insensitive).
fn has_coff_extension(path: &Path) -> bool {
	path
		.extension()
		.and_then(|e| e.to_str())
		.is_some_and(|ext| ext.eq_ignore_ascii_case("obj") || ext.eq_ignore_ascii_case("o"))
}

/// Whether `path` ends with `.com` (ASCII case-insensitive).
fn has_com_extension(path: &Path) -> bool {
	path
		.extension()
		.and_then(|e| e.to_str())
		.is_some_and(|ext| ext.eq_ignore_ascii_case("com"))
}

/// Whether `path` ends with `.exe` or `.com` (ASCII case-insensitive).
fn has_dos_extension(path: &Path) -> bool {
	path
		.extension()
		.and_then(|e| e.to_str())
		.is_some_and(|ext| ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("com"))
}

/// Whether `head` begins with a structurally valid 16-bit DOS `MZ`/`ZM` header.
fn is_dos_mz_header(head: &[u8]) -> bool {
	if head.len() < 28 || !matches!(head.get(..2), Some(b"MZ" | b"ZM")) {
		return false;
	}
	let (Some(cblp), Some(cp), Some(cparhdr)) =
		(read_u16_le(head, 2), read_u16_le(head, 4), read_u16_le(head, 8))
	else {
		return false;
	};
	cblp <= 511 && cp >= 1 && cparhdr >= 2 && usize::from(cparhdr).saturating_mul(16) <= head.len()
}

/// Whether `head` begins with the 4-byte ELF magic (`\x7fELF`).
fn is_elf_magic(head: &[u8]) -> bool {
	head.starts_with(b"\x7fELF")
}

/// Whether `head` begins with a single-architecture Mach-O magic.
fn is_macho_magic(head: &[u8]) -> bool {
	matches!(head.get(..4), Some([0xfe, 0xed, 0xfa, 0xce | 0xcf] | [0xce | 0xcf, 0xfa, 0xed, 0xfe]))
}

/// Decodes a Universal/Fat Mach-O magic header into `(is_64, endian,
/// nfat_arch)`.
///
/// Distinguishes 32-bit Fat Mach-O (`0xcafe_babe`) from Java `.class` files,
/// which share the same 4-byte magic: Java class files store `(minor, major)`
/// in bytes `4..8` with `major >= 45` (so the big-endian `u32` is `>= 45`),
/// whereas real Fat Mach-O archives hold a small architecture count (`1..45`).
fn fat_macho_header(head: &[u8]) -> Option<(bool, Endian, u32)> {
	let magic: [u8; 4] = head.get(..4)?.try_into().ok()?;
	let (is_64, endian) = match magic {
		[0xca, 0xfe, 0xba, 0xbe] => (false, Endian::Big),
		[0xbe, 0xba, 0xfe, 0xca] => (false, Endian::Little),
		[0xca, 0xfe, 0xba, 0xbf] => (true, Endian::Big),
		[0xbf, 0xba, 0xfe, 0xca] => (true, Endian::Little),
		_ => return None,
	};
	let nfat_arch = read_u32(head, 4, endian)?;
	// Java `.class` files start with `0xcafe_babe` followed by minor (u16) and
	// major (u16 >= 45), so cap 32-bit `0xcafe_babe` at `1..45` architectures.
	let max_arch = if is_64 { 64 } else { 44 };
	if nfat_arch == 0 || nfat_arch > max_arch {
		return None;
	}
	let entry_size = if is_64 { 32 } else { 20 };
	if head.len() >= 8 + entry_size {
		let cputype = read_u32(head, 8, endian)?;
		let align_off = if is_64 { 32 } else { 24 };
		let align = read_u32(head, align_off, endian)?;
		if cputype == 0 || align > 31 {
			return None;
		}
	}
	Some((is_64, endian, nfat_arch))
}

/// Whether `head` begins with a Universal/Fat Mach-O header (and not a Java
/// `.class` file).
fn is_fat_macho_magic(head: &[u8]) -> bool {
	fat_macho_header(head).is_some()
}

/// Whether `head` begins with `MZ` and its `e_lfanew` points to `PE\0\0`
/// within `head`.
fn is_pe_magic(head: &[u8]) -> bool {
	pe_header_offset(head).is_some()
}

/// Returns the offset of `"PE\0\0"` if `head` is a valid DOS `MZ` stub whose
/// `e_lfanew` points to `"PE\0\0"` inside `head`.
fn pe_header_offset(head: &[u8]) -> Option<usize> {
	if head.len() < 64 || head.get(..2) != Some(b"MZ".as_slice()) {
		return None;
	}
	let lfanew = usize::try_from(read_u32_le(head, 60)?).ok()?;
	if lfanew < 4 {
		return None;
	}
	(slice(head, lfanew, 4) == Some(b"PE\0\0".as_slice())).then_some(lfanew)
}

/// Whether `head` begins with the WebAssembly binary magic and version 1
/// (`\0asm\x01\0\0\0`).
fn is_wasm_magic(head: &[u8]) -> bool {
	head.starts_with(b"\0asm\x01\0\0\0")
}

// ---------------------------------------------------------------------------
// Safe binary reading & formatting helpers
// ---------------------------------------------------------------------------

/// Returns a bounded subslice `bytes[off..off + len]`.
fn slice(bytes: &[u8], off: usize, len: usize) -> Option<&[u8]> {
	let end = off.checked_add(len)?;
	bytes.get(off..end)
}

/// Reads a single byte at `off`.
fn read_u8(bytes: &[u8], off: usize) -> Option<u8> {
	bytes.get(off).copied()
}

/// Reads a `u16` at `off` in `endian` byte order.
fn read_u16(bytes: &[u8], off: usize, endian: Endian) -> Option<u16> {
	let arr: [u8; 2] = slice(bytes, off, 2)?.try_into().ok()?;
	Some(match endian {
		Endian::Little => u16::from_le_bytes(arr),
		Endian::Big => u16::from_be_bytes(arr),
	})
}

/// Reads a little-endian `u16` at `off`.
fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
	read_u16(bytes, off, Endian::Little)
}

/// Reads a `u32` at `off` in `endian` byte order.
fn read_u32(bytes: &[u8], off: usize, endian: Endian) -> Option<u32> {
	let arr: [u8; 4] = slice(bytes, off, 4)?.try_into().ok()?;
	Some(match endian {
		Endian::Little => u32::from_le_bytes(arr),
		Endian::Big => u32::from_be_bytes(arr),
	})
}

/// Reads a little-endian `u32` at `off`.
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
	read_u32(bytes, off, Endian::Little)
}

/// Reads a big-endian `u32` at `off`.
fn read_u32_be(bytes: &[u8], off: usize) -> Option<u32> {
	read_u32(bytes, off, Endian::Big)
}

/// Reads a `u64` at `off` in `endian` byte order.
fn read_u64(bytes: &[u8], off: usize, endian: Endian) -> Option<u64> {
	let arr: [u8; 8] = slice(bytes, off, 8)?.try_into().ok()?;
	Some(match endian {
		Endian::Little => u64::from_le_bytes(arr),
		Endian::Big => u64::from_be_bytes(arr),
	})
}

/// Reads a NUL-terminated UTF-8 string starting at `off` inside `table`,
/// bounded by [`MAX_CSTR_LEN`].
fn read_cstr_in(table: &[u8], off: usize) -> Option<String> {
	let rest = table.get(off..)?;
	let limit = rest.len().min(MAX_CSTR_LEN);
	let window = rest.get(..limit)?;
	let nul = window.iter().position(|&b| b == 0).unwrap_or(window.len());
	let raw = window.get(..nul)?;
	if raw.is_empty() {
		return None;
	}
	let text = std::str::from_utf8(raw).ok()?;
	Some(text.to_owned())
}

/// Reads a fixed-width NUL-padded UTF-8 field at `off` of length `len`.
fn read_fixed_str(bytes: &[u8], off: usize, len: usize) -> Option<String> {
	let raw = slice(bytes, off, len)?;
	let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
	let text = std::str::from_utf8(raw.get(..nul)?).ok()?;
	(!text.is_empty()).then(|| text.to_owned())
}

/// Appends one [`FactRow`] to `rows`.
fn push_row(rows: &mut Vec<FactRow>, label: &str, value: impl Into<String>) {
	rows.push(FactRow { label: label.to_owned(), value: value.into() });
}

/// Formats `count` and up to `max_shown` preview `items`, e.g.
/// `"5 (.text, .rodata, .data, .bss, .symtab)"`.
fn format_counted_list(count: usize, items: &[String], max_shown: usize) -> String {
	if items.is_empty() {
		return count.to_string();
	}
	let shown = items.len().min(max_shown);
	let joined = items.get(..shown).unwrap_or_default().join(", ");
	let omitted = count.saturating_sub(shown);
	if omitted > 0 {
		format!("{count} ({joined}, … +{omitted} more)")
	} else {
		format!("{count} ({joined})")
	}
}

/// Truncates `text` to at most `max_bytes` on a UTF-8 character boundary.
fn truncate_utf8(text: &str, max_bytes: usize) -> String {
	if text.len() <= max_bytes {
		return text.to_owned();
	}
	let mut end = max_bytes;
	while end > 0 && !text.is_char_boundary(end) {
		end -= 1;
	}
	let prefix = text.get(..end).unwrap_or("");
	format!("{prefix}…")
}

// ---------------------------------------------------------------------------
// ELF parser (32-bit & 64-bit, little- & big-endian)
// ---------------------------------------------------------------------------

/// Parsed ELF section header summary.
struct ElfSection {
	/// Offset into `.shstrtab`.
	name_off: usize,
	/// `sh_type`.
	sh_type:  u32,
	/// File offset of section contents.
	offset:   usize,
	/// Byte size of section contents.
	size:     usize,
	/// `sh_link` section index.
	link:     usize,
	/// `sh_entsize` entry size.
	entsize:  usize,
}

/// Maps ELF `e_type` to a human-readable type name.
fn elf_type_name(e_type: u16) -> String {
	match e_type {
		1 => String::from("Relocatable object"),
		2 => String::from("Executable"),
		3 => String::from("Shared library"),
		4 => String::from("Core"),
		other => format!("Unknown (0x{other:04x})"),
	}
}

/// Maps ELF `e_machine` to an architecture name.
fn elf_arch_name(machine: u16) -> String {
	match machine {
		2 => String::from("sparc"),
		3 => String::from("x86"),
		4 => String::from("m68k"),
		8 => String::from("mips"),
		20 => String::from("ppc"),
		21 => String::from("ppc64"),
		22 => String::from("s390x"),
		40 => String::from("arm"),
		42 => String::from("sh"),
		43 => String::from("sparc64"),
		50 => String::from("ia64"),
		62 => String::from("x86_64"),
		183 => String::from("aarch64"),
		190 => String::from("cuda"),
		224 => String::from("amdgpu"),
		243 => String::from("riscv"),
		247 => String::from("bpf"),
		258 => String::from("loongarch"),
		other => format!("Unknown (0x{other:04x})"),
	}
}

/// Parses an ELF binary (32-bit or 64-bit, little- or big-endian) into a
/// [`FactSheet`].
fn parse_elf(bytes: &[u8]) -> Option<FactSheet> {
	if bytes.len() < 16 || bytes.get(..4) != Some(b"\x7fELF".as_slice()) {
		return None;
	}
	let is_64 = match read_u8(bytes, 4)? {
		1 => false,
		2 => true,
		_ => return None,
	};
	let endian = match read_u8(bytes, 5)? {
		1 => Endian::Little,
		2 => Endian::Big,
		_ => return None,
	};
	let hdr_size = if is_64 { 64 } else { 52 };
	if bytes.len() < hdr_size {
		return None;
	}

	let e_type = read_u16(bytes, 16, endian)?;
	let e_machine = read_u16(bytes, 18, endian)?;
	let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is_64 {
		(
			usize::try_from(read_u64(bytes, 32, endian)?).unwrap_or(usize::MAX),
			usize::try_from(read_u64(bytes, 40, endian)?).unwrap_or(usize::MAX),
			usize::from(read_u16(bytes, 54, endian)?),
			usize::from(read_u16(bytes, 56, endian)?),
			usize::from(read_u16(bytes, 58, endian)?),
			usize::from(read_u16(bytes, 60, endian)?),
			usize::from(read_u16(bytes, 62, endian)?),
		)
	} else {
		(
			usize::try_from(read_u32(bytes, 28, endian)?).unwrap_or(usize::MAX),
			usize::try_from(read_u32(bytes, 32, endian)?).unwrap_or(usize::MAX),
			usize::from(read_u16(bytes, 42, endian)?),
			usize::from(read_u16(bytes, 44, endian)?),
			usize::from(read_u16(bytes, 46, endian)?),
			usize::from(read_u16(bytes, 48, endian)?),
			usize::from(read_u16(bytes, 50, endian)?),
		)
	};

	let interpreter = parse_elf_interp(bytes, is_64, endian, phoff, phentsize, phnum);
	let sections = parse_elf_sections(bytes, is_64, endian, shoff, shentsize, shnum);

	let shstrtab = sections
		.get(shstrndx)
		.and_then(|s| slice(bytes, s.offset, s.size));
	let mut section_names = Vec::new();
	let mut non_null_sections = 0usize;
	for sec in &sections {
		if sec.sh_type == 0 {
			continue;
		}
		non_null_sections += 1;
		if let Some(tbl) = shstrtab
			&& let Some(name) = read_cstr_in(tbl, sec.name_off)
		{
			section_names.push(name);
		}
	}

	let needed = parse_elf_needed(bytes, is_64, endian, &sections);
	let (total_syms, exported_syms, imported_syms) =
		parse_elf_symbols(bytes, is_64, endian, &sections);

	let type_str = elf_type_name(e_type);
	let arch = elf_arch_name(e_machine);
	let bits = if is_64 { 64 } else { 32 };

	let mut rows = Vec::new();
	push_row(&mut rows, "Architecture", arch);
	push_row(&mut rows, "Format", format!("{bits}-bit, {}", endian.label()));
	push_row(&mut rows, "Type", type_str.as_str());
	if let Some(interp) = interpreter {
		push_row(&mut rows, "Interpreter", interp);
	}
	if non_null_sections > 0 {
		push_row(
			&mut rows,
			"Sections",
			format_counted_list(non_null_sections, &section_names, MAX_LIST_SHOWN),
		);
	}
	if !needed.is_empty() {
		push_row(
			&mut rows,
			"Linked libraries",
			format_counted_list(needed.len(), &needed, MAX_LIST_SHOWN),
		);
	}
	if total_syms > 0 {
		let sym_val = if exported_syms > 0 || imported_syms > 0 {
			format!("{total_syms} ({exported_syms} exported, {imported_syms} imported)")
		} else {
			total_syms.to_string()
		};
		push_row(&mut rows, "Symbols", sym_val);
	}

	Some(FactSheet { kind: Some(format!("ELF {type_str}")), rows, ..FactSheet::default() })
}

/// Scans ELF program headers for `PT_INTERP` (`p_type == 3`).
fn parse_elf_interp(
	bytes: &[u8],
	is_64: bool,
	endian: Endian,
	phoff: usize,
	phentsize: usize,
	phnum: usize,
) -> Option<String> {
	let min_ent = if is_64 { 56 } else { 32 };
	if phoff == 0 || phnum == 0 || phentsize < min_ent {
		return None;
	}
	for i in 0..phnum.min(MAX_ELF_PHDRS) {
		let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
		if off.checked_add(min_ent)? > bytes.len() {
			break;
		}
		let p_type = read_u32(bytes, off, endian)?;
		if p_type != 3 {
			continue;
		}
		let (p_offset, p_filesz) = if is_64 {
			(
				usize::try_from(read_u64(bytes, off + 8, endian)?).ok()?,
				usize::try_from(read_u64(bytes, off + 32, endian)?).ok()?,
			)
		} else {
			(
				usize::try_from(read_u32(bytes, off + 4, endian)?).ok()?,
				usize::try_from(read_u32(bytes, off + 16, endian)?).ok()?,
			)
		};
		let raw = slice(bytes, p_offset, p_filesz.min(MAX_CSTR_LEN))?;
		let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
		let text = std::str::from_utf8(raw.get(..nul)?).ok()?;
		if !text.is_empty() {
			return Some(text.to_owned());
		}
	}
	None
}

/// Parses ELF section headers bounded by [`MAX_ELF_SECTIONS`].
fn parse_elf_sections(
	bytes: &[u8],
	is_64: bool,
	endian: Endian,
	shoff: usize,
	shentsize: usize,
	shnum: usize,
) -> Vec<ElfSection> {
	let min_ent = if is_64 { 64 } else { 40 };
	if shoff == 0 || shnum == 0 || shentsize < min_ent {
		return Vec::new();
	}
	let mut sections = Vec::new();
	for i in 0..shnum.min(MAX_ELF_SECTIONS) {
		let Some(off) = i.checked_mul(shentsize).and_then(|d| shoff.checked_add(d)) else {
			break;
		};
		if off.checked_add(min_ent).is_none_or(|end| end > bytes.len()) {
			break;
		}
		let parsed = if is_64 {
			(|| -> Option<ElfSection> {
				Some(ElfSection {
					name_off: usize::try_from(read_u32(bytes, off, endian)?).ok()?,
					sh_type:  read_u32(bytes, off + 4, endian)?,
					offset:   usize::try_from(read_u64(bytes, off + 24, endian)?).ok()?,
					size:     usize::try_from(read_u64(bytes, off + 32, endian)?).ok()?,
					link:     usize::try_from(read_u32(bytes, off + 40, endian)?).ok()?,
					entsize:  usize::try_from(read_u64(bytes, off + 56, endian)?).ok()?,
				})
			})()
		} else {
			(|| -> Option<ElfSection> {
				Some(ElfSection {
					name_off: usize::try_from(read_u32(bytes, off, endian)?).ok()?,
					sh_type:  read_u32(bytes, off + 4, endian)?,
					offset:   usize::try_from(read_u32(bytes, off + 16, endian)?).ok()?,
					size:     usize::try_from(read_u32(bytes, off + 20, endian)?).ok()?,
					link:     usize::try_from(read_u32(bytes, off + 24, endian)?).ok()?,
					entsize:  usize::try_from(read_u32(bytes, off + 36, endian)?).ok()?,
				})
			})()
		};
		if let Some(sec) = parsed {
			sections.push(sec);
		}
	}
	sections
}

/// Extracts `DT_NEEDED` shared library names from `SHT_DYNAMIC` (`sh_type ==
/// 6`).
fn parse_elf_needed(
	bytes: &[u8],
	is_64: bool,
	endian: Endian,
	sections: &[ElfSection],
) -> Vec<String> {
	let mut libs = Vec::new();
	let ent_size = if is_64 { 16 } else { 8 };
	for sec in sections {
		if sec.sh_type != 6 {
			continue;
		}
		let Some(dyn_bytes) = slice(bytes, sec.offset, sec.size) else {
			continue;
		};
		let Some(strtab_sec) = sections.get(sec.link) else {
			continue;
		};
		let Some(dynstr) = slice(bytes, strtab_sec.offset, strtab_sec.size) else {
			continue;
		};
		let count = (dyn_bytes.len() / ent_size).min(MAX_ELF_DYNAMIC);
		for i in 0..count {
			let off = i * ent_size;
			let (tag, val) = if is_64 {
				let (Some(t), Some(v)) =
					(read_u64(dyn_bytes, off, endian), read_u64(dyn_bytes, off + 8, endian))
				else {
					break;
				};
				(t, v)
			} else {
				let (Some(t), Some(v)) =
					(read_u32(dyn_bytes, off, endian), read_u32(dyn_bytes, off + 4, endian))
				else {
					break;
				};
				(u64::from(t), u64::from(v))
			};
			if tag == 0 {
				break;
			}
			if tag == 1
				&& let Ok(str_off) = usize::try_from(val)
				&& let Some(name) = read_cstr_in(dynstr, str_off)
				&& !libs.contains(&name)
			{
				libs.push(name);
			}
		}
	}
	libs
}

/// Counts symbols across `SHT_SYMTAB` (2) and `SHT_DYNSYM` (11), plus exported
/// and imported symbol counts.
fn parse_elf_symbols(
	bytes: &[u8],
	is_64: bool,
	endian: Endian,
	sections: &[ElfSection],
) -> (usize, usize, usize) {
	let min_ent = if is_64 { 24 } else { 16 };
	let has_dynsym = sections.iter().any(|s| s.sh_type == 11);
	let mut total = 0usize;
	let mut exported = 0usize;
	let mut imported = 0usize;

	for sec in sections {
		if sec.sh_type != 2 && sec.sh_type != 11 {
			continue;
		}
		let Some(tbl) = slice(bytes, sec.offset, sec.size) else {
			continue;
		};
		let ent_size = if sec.entsize >= min_ent {
			sec.entsize
		} else {
			min_ent
		};
		let count = tbl.len() / ent_size;
		if count == 0 {
			continue;
		}
		// Index 0 is `STN_UNDEF` when its name, info and section index are all
		// zero.
		let skip_first = read_elf_sym_meta(tbl, 0, is_64, endian)
			.is_some_and(|(name, info, shndx)| name == 0 && info == 0 && shndx == 0);
		let start = usize::from(skip_first);
		total = total.saturating_add(count.saturating_sub(start));

		// Prefer `.dynsym` for export/import classification so dynamic symbols
		// also present in `.symtab` are not double-counted.
		let classify = sec.sh_type == 11 || !has_dynsym;
		if !classify {
			continue;
		}
		let limit = count.min(MAX_ELF_SYMBOLS);
		for i in start..limit {
			let Some((st_name, st_info, st_shndx)) =
				read_elf_sym_meta(tbl, i * ent_size, is_64, endian)
			else {
				break;
			};
			let bind = st_info >> 4;
			if bind == 1 || bind == 2 {
				if st_shndx != 0 {
					exported += 1;
				} else if st_name != 0 {
					imported += 1;
				}
			}
		}
	}
	(total, exported, imported)
}

/// Reads `(st_name, st_info, st_shndx)` from an ELF symbol table entry.
fn read_elf_sym_meta(
	tbl: &[u8],
	off: usize,
	is_64: bool,
	endian: Endian,
) -> Option<(u32, u8, u16)> {
	let st_name = read_u32(tbl, off, endian)?;
	if is_64 {
		let st_info = read_u8(tbl, off + 4)?;
		let st_shndx = read_u16(tbl, off + 6, endian)?;
		Some((st_name, st_info, st_shndx))
	} else {
		let st_info = read_u8(tbl, off + 12)?;
		let st_shndx = read_u16(tbl, off + 14, endian)?;
		Some((st_name, st_info, st_shndx))
	}
}

// ---------------------------------------------------------------------------
// Mach-O & Universal/Fat Mach-O parser (including code signature &
// entitlements)
// ---------------------------------------------------------------------------

/// Extracted details from a single Mach-O slice.
struct MachOInfo {
	/// Architecture label (`arm64`, `x86_64`, …).
	arch:      String,
	/// 64-bit vs 32-bit.
	is_64:     bool,
	/// Endianness.
	endian:    Endian,
	/// File type label (`Executable`, `Dylib`, `Object`, `Bundle`, …).
	file_type: String,
	/// Segment names (`__TEXT`, `__DATA`, …).
	segments:  Vec<String>,
	/// Section names (`__TEXT,__text`, …).
	sections:  Vec<String>,
	/// Linked dylib paths.
	dylibs:    Vec<String>,
	/// Symbol count from `LC_SYMTAB`.
	nsyms:     u32,
	/// Code signature summary, if `LC_CODE_SIGNATURE` parsed cleanly.
	code_sig:  Option<CodeSignatureInfo>,
}

/// Extracted details from a Mach-O `LC_CODE_SIGNATURE` `SuperBlob`.
struct CodeSignatureInfo {
	/// Signing identifier from `CodeDirectory`.
	identifier:           Option<String>,
	/// Team identifier from `CodeDirectory` (version >= `0x0002_0200`).
	team_id:              Option<String>,
	/// `CodeDirectory` flags.
	flags:                u32,
	/// Entitlement keys parsed from XML plist.
	entitlement_keys:     Vec<String>,
	/// Raw XML entitlements text preview.
	entitlements_xml:     Option<String>,
	/// Whether a DER entitlements blob (`0xfade_7172`) was present.
	has_der_entitlements: bool,
}

impl CodeSignatureInfo {
	/// Formats the `Code signature` fact row value.
	fn summary(&self) -> String {
		let adhoc = self.flags & 0x0000_0002 != 0;
		let hardened = self.flags & 0x0001_0000 != 0;
		let status = if adhoc { "Ad-hoc" } else { "Signed" };
		let mut details = Vec::new();
		if let Some(id) = &self.identifier {
			details.push(id.clone());
		}
		if let Some(team) = &self.team_id {
			details.push(format!("team {team}"));
		}
		if hardened {
			details.push(String::from("hardened runtime"));
		}
		if details.is_empty() {
			status.to_owned()
		} else {
			format!("{status} ({})", details.join(", "))
		}
	}
}

/// Maps Mach-O `(cputype, cpusubtype)` to an architecture name.
fn macho_arch_name(cputype: u32, cpusubtype: u32) -> String {
	match cputype {
		0x0100_000c => {
			if cpusubtype & 0x00ff_ffff == 2 {
				String::from("arm64e")
			} else {
				String::from("arm64")
			}
		},
		0x0200_000c => String::from("arm64_32"),
		0x0100_0007 => String::from("x86_64"),
		7 => String::from("x86"),
		12 => String::from("arm"),
		18 => String::from("ppc"),
		0x0100_0012 => String::from("ppc64"),
		other => format!("Unknown (0x{other:08x})"),
	}
}

/// Maps Mach-O `filetype` to a human-readable type name.
fn macho_file_type_name(filetype: u32) -> String {
	match filetype {
		1 => String::from("Object"),
		2 => String::from("Executable"),
		4 => String::from("Core"),
		5 => String::from("Preload"),
		6 => String::from("Dylib"),
		7 => String::from("Dynamic linker"),
		8 => String::from("Bundle"),
		9 => String::from("Dylib stub"),
		10 => String::from("dSYM"),
		11 => String::from("Kext bundle"),
		other => format!("Unknown ({other})"),
	}
}

/// Parses a Universal/Fat Mach-O binary into a [`FactSheet`].
fn parse_fat_macho(bytes: &[u8]) -> Option<FactSheet> {
	let (is_64, endian, nfat_arch) = fat_macho_header(bytes)?;
	let entry_size = if is_64 { 32usize } else { 20usize };
	let table_bytes = usize::try_from(nfat_arch).ok()?.checked_mul(entry_size)?;
	if 8usize.checked_add(table_bytes)? > bytes.len() {
		return None;
	}

	let mut archs = Vec::new();
	let mut first_slice: Option<MachOInfo> = None;

	for i in 0..usize::try_from(nfat_arch).ok()? {
		let off = 8 + i * entry_size;
		let cputype = read_u32(bytes, off, endian)?;
		let cpusubtype = read_u32(bytes, off + 4, endian)?;
		let (slice_off, slice_size, align) = if is_64 {
			(
				usize::try_from(read_u64(bytes, off + 8, endian)?).ok(),
				usize::try_from(read_u64(bytes, off + 16, endian)?).ok(),
				read_u32(bytes, off + 24, endian)?,
			)
		} else {
			(
				usize::try_from(read_u32(bytes, off + 8, endian)?).ok(),
				usize::try_from(read_u32(bytes, off + 12, endian)?).ok(),
				read_u32(bytes, off + 16, endian)?,
			)
		};
		if align > 31 {
			return None;
		}
		let arch = macho_arch_name(cputype, cpusubtype);
		if !archs.contains(&arch) {
			archs.push(arch);
		}
		if first_slice.is_none()
			&& let (Some(so), Some(ss)) = (slice_off, slice_size)
			&& let Some(inner) = slice(bytes, so, ss)
		{
			first_slice = parse_macho_slice(inner);
		}
	}

	let mut rows = Vec::new();
	push_row(&mut rows, "Architecture", archs.join(", "));
	if let Some(info) = first_slice {
		let kind = format!("Mach-O Universal {}", info.file_type);
		let text_preview = append_macho_rows(&mut rows, &info, false);
		return Some(FactSheet { kind: Some(kind), rows, text_preview, ..FactSheet::default() });
	}
	Some(FactSheet {
		kind: Some(String::from("Mach-O Universal binary")),
		rows,
		..FactSheet::default()
	})
}

/// Parses a single-architecture Mach-O binary into a [`FactSheet`].
fn parse_single_macho(bytes: &[u8]) -> Option<FactSheet> {
	let info = parse_macho_slice(bytes)?;
	let mut rows = Vec::new();
	let text_preview = append_macho_rows(&mut rows, &info, true);
	Some(FactSheet {
		kind: Some(format!("Mach-O {}", info.file_type)),
		rows,
		text_preview,
		..FactSheet::default()
	})
}

/// Appends Mach-O metadata rows and returns an optional entitlements XML
/// preview.
fn append_macho_rows(
	rows: &mut Vec<FactRow>,
	info: &MachOInfo,
	include_arch: bool,
) -> Option<String> {
	if include_arch {
		push_row(rows, "Architecture", info.arch.as_str());
	}
	let bits = if info.is_64 { 64 } else { 32 };
	push_row(rows, "Format", format!("{bits}-bit, {}", info.endian.label()));
	push_row(rows, "Type", info.file_type.as_str());
	if !info.segments.is_empty() {
		push_row(
			rows,
			"Segments",
			format_counted_list(info.segments.len(), &info.segments, MAX_LIST_SHOWN),
		);
	}
	if !info.sections.is_empty() {
		push_row(
			rows,
			"Sections",
			format_counted_list(info.sections.len(), &info.sections, MAX_LIST_SHOWN),
		);
	}
	if !info.dylibs.is_empty() {
		push_row(
			rows,
			"Linked libraries",
			format_counted_list(info.dylibs.len(), &info.dylibs, MAX_LIST_SHOWN),
		);
	}
	if info.nsyms > 0 {
		push_row(rows, "Symbols", info.nsyms.to_string());
	}
	let mut preview = None;
	if let Some(sig) = &info.code_sig {
		push_row(rows, "Code signature", sig.summary());
		if !sig.entitlement_keys.is_empty() {
			push_row(
				rows,
				"Entitlements",
				format_counted_list(sig.entitlement_keys.len(), &sig.entitlement_keys, MAX_LIST_SHOWN),
			);
		} else if sig.has_der_entitlements {
			push_row(rows, "Entitlements", "DER entitlements present");
		}
		preview.clone_from(&sig.entitlements_xml);
	}
	preview
}

/// Parses a single Mach-O header and its load commands.
fn parse_macho_slice(bytes: &[u8]) -> Option<MachOInfo> {
	let magic: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
	let (is_64, endian) = match magic {
		[0xfe, 0xed, 0xfa, 0xce] => (false, Endian::Big),
		[0xce, 0xfa, 0xed, 0xfe] => (false, Endian::Little),
		[0xfe, 0xed, 0xfa, 0xcf] => (true, Endian::Big),
		[0xcf, 0xfa, 0xed, 0xfe] => (true, Endian::Little),
		_ => return None,
	};
	let hdr_size = if is_64 { 32usize } else { 28usize };
	if bytes.len() < hdr_size {
		return None;
	}

	let cputype = read_u32(bytes, 4, endian)?;
	let cpusubtype = read_u32(bytes, 8, endian)?;
	let filetype = read_u32(bytes, 12, endian)?;
	let ncmds = usize::try_from(read_u32(bytes, 16, endian)?).ok()?;
	let sizeofcmds = usize::try_from(read_u32(bytes, 20, endian)?).ok()?;

	let cmds_end = hdr_size.saturating_add(sizeofcmds).min(bytes.len());
	let mut segments = Vec::new();
	let mut sections = Vec::new();
	let mut dylibs = Vec::new();
	let mut nsyms = 0u32;
	let mut code_sig = None;

	let mut pos = hdr_size;
	for _ in 0..ncmds.min(MAX_MACHO_CMDS) {
		if pos.checked_add(8).is_none_or(|end| end > cmds_end) {
			break;
		}
		let Some(cmd) = read_u32(bytes, pos, endian) else {
			break;
		};
		let Some(cmdsize_u32) = read_u32(bytes, pos + 4, endian) else {
			break;
		};
		let Ok(cmdsize) = usize::try_from(cmdsize_u32) else {
			break;
		};
		if cmdsize < 8 || pos.checked_add(cmdsize).is_none_or(|end| end > cmds_end) {
			break;
		}
		let Some(cmd_slice) = slice(bytes, pos, cmdsize) else {
			break;
		};

		match cmd {
			// `LC_SEGMENT` (32-bit)
			0x01 => parse_macho_segment(cmd_slice, false, endian, &mut segments, &mut sections),
			// `LC_SEGMENT_64` (64-bit)
			0x19 => parse_macho_segment(cmd_slice, true, endian, &mut segments, &mut sections),
			// `LC_SYMTAB`
			0x02 => {
				if let Some(n) = read_u32(cmd_slice, 12, endian) {
					nsyms = nsyms.saturating_add(n);
				}
			},
			// `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`,
			// `LC_LAZY_LOAD_DYLIB`, `LC_LOAD_UPWARD_DYLIB`
			0x0c | 0x8000_0018 | 0x8000_001f | 0x20 | 0x8000_0023 => {
				if let Some(name_off_u32) = read_u32(cmd_slice, 8, endian)
					&& let Ok(name_off) = usize::try_from(name_off_u32)
					&& name_off >= 24
					&& let Some(name) = read_cstr_in(cmd_slice, name_off)
					&& !dylibs.contains(&name)
				{
					dylibs.push(name);
				}
			},
			// `LC_CODE_SIGNATURE`
			0x1d => {
				if code_sig.is_none()
					&& let (Some(dataoff), Some(datasize)) =
						(read_u32(cmd_slice, 8, endian), read_u32(cmd_slice, 12, endian))
					&& let (Ok(off), Ok(len)) = (usize::try_from(dataoff), usize::try_from(datasize))
					&& let Some(sig_bytes) = slice(bytes, off, len)
				{
					code_sig = parse_code_signature(sig_bytes);
				}
			},
			_ => {},
		}
		pos += cmdsize;
	}

	Some(MachOInfo {
		arch: macho_arch_name(cputype, cpusubtype),
		is_64,
		endian,
		file_type: macho_file_type_name(filetype),
		segments,
		sections,
		dylibs,
		nsyms,
		code_sig,
	})
}

/// Parses an `LC_SEGMENT` or `LC_SEGMENT_64` load command and its section
/// headers.
fn parse_macho_segment(
	cmd_slice: &[u8],
	is_64: bool,
	endian: Endian,
	segments: &mut Vec<String>,
	sections: &mut Vec<String>,
) {
	let (hdr_len, nsects_off, sect_len) = if is_64 { (72, 64, 80) } else { (56, 48, 68) };
	if cmd_slice.len() < hdr_len {
		return;
	}
	if let Some(seg) = read_fixed_str(cmd_slice, 8, 16)
		&& !segments.contains(&seg)
	{
		segments.push(seg);
	}
	let Some(nsects_u32) = read_u32(cmd_slice, nsects_off, endian) else {
		return;
	};
	let nsects = usize::try_from(nsects_u32)
		.unwrap_or(0)
		.min(MAX_MACHO_SECTS);
	for i in 0..nsects {
		let Some(off) = i.checked_mul(sect_len).and_then(|d| hdr_len.checked_add(d)) else {
			break;
		};
		if off
			.checked_add(sect_len)
			.is_none_or(|end| end > cmd_slice.len())
		{
			break;
		}
		let sect = read_fixed_str(cmd_slice, off, 16);
		let seg = read_fixed_str(cmd_slice, off + 16, 16);
		match (seg, sect) {
			(Some(seg), Some(sect)) => sections.push(format!("{seg},{sect}")),
			(None, Some(sect)) => sections.push(sect),
			_ => {},
		}
	}
}

/// Parses a Mach-O `LC_CODE_SIGNATURE` `SuperBlob` (`0xfade_0cc0`).
///
/// Code signature blobs are always encoded in big-endian byte order.
fn parse_code_signature(sig: &[u8]) -> Option<CodeSignatureInfo> {
	if sig.len() < 12 || read_u32_be(sig, 0)? != 0xfade_0cc0 {
		return None;
	}
	let sb_len = usize::try_from(read_u32_be(sig, 4)?).ok()?.min(sig.len());
	let count = usize::try_from(read_u32_be(sig, 8)?)
		.ok()?
		.min(MAX_CS_BLOBS);

	let mut identifier = None;
	let mut team_id = None;
	let mut flags = 0u32;
	let mut found_cd = false;
	let mut entitlement_keys = Vec::new();
	let mut entitlements_xml = None;
	let mut has_der_entitlements = false;

	for i in 0..count {
		let Some(idx_off) = 12usize.checked_add(i * 8) else {
			break;
		};
		if idx_off.checked_add(8).is_none_or(|end| end > sb_len) {
			break;
		}
		let Some(blob_off_u32) = read_u32_be(sig, idx_off + 4) else {
			continue;
		};
		let Ok(blob_off) = usize::try_from(blob_off_u32) else {
			continue;
		};
		if blob_off.checked_add(8).is_none_or(|end| end > sb_len) {
			continue;
		}
		let (Some(magic), Some(len_u32)) =
			(read_u32_be(sig, blob_off), read_u32_be(sig, blob_off + 4))
		else {
			continue;
		};
		let Ok(blob_len) = usize::try_from(len_u32) else {
			continue;
		};
		if blob_len < 8 {
			continue;
		}
		let blob_end = blob_off.saturating_add(blob_len).min(sb_len);
		let Some(blob) = sig.get(blob_off..blob_end) else {
			continue;
		};

		match magic {
			// `CSMAGIC_CODEDIRECTORY`
			0xfade_0c02 if !found_cd && blob.len() >= 44 => {
				if let (Some(version), Some(cd_flags), Some(ident_off_u32)) =
					(read_u32_be(blob, 8), read_u32_be(blob, 12), read_u32_be(blob, 20))
				{
					found_cd = true;
					flags = cd_flags;
					if let Ok(ident_off) = usize::try_from(ident_off_u32)
						&& ident_off >= 44
					{
						identifier = read_cstr_in(blob, ident_off);
					}
					if version >= 0x0002_0200
						&& blob.len() >= 52
						&& let Some(team_off_u32) = read_u32_be(blob, 48)
						&& let Ok(team_off) = usize::try_from(team_off_u32)
						&& team_off >= 52
					{
						team_id = read_cstr_in(blob, team_off);
					}
				}
			},
			// `CSMAGIC_EMBEDDED_ENTITLEMENTS` (XML plist)
			0xfade_7171 => {
				let payload = blob.get(8..).unwrap_or_default();
				let nul = payload
					.iter()
					.position(|&b| b == 0)
					.unwrap_or(payload.len());
				let xml_bytes = payload.get(..nul).unwrap_or_default();
				if let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_reader_xml(xml_bytes) {
					entitlement_keys = dict.keys().cloned().collect();
				}
				if let Ok(xml_str) = std::str::from_utf8(xml_bytes) {
					let trimmed = xml_str.trim();
					if !trimmed.is_empty() {
						if entitlement_keys.is_empty() {
							entitlement_keys = extract_xml_plist_keys(trimmed);
						}
						entitlements_xml = Some(truncate_utf8(trimmed, MAX_PREVIEW_BYTES));
					}
				}
			},
			// `CSMAGIC_EMBEDDED_DER_ENTITLEMENTS`
			0xfade_7172 => {
				has_der_entitlements = true;
			},
			_ => {},
		}
	}

	(found_cd || !entitlement_keys.is_empty() || has_der_entitlements).then_some(CodeSignatureInfo {
		identifier,
		team_id,
		flags,
		entitlement_keys,
		entitlements_xml,
		has_der_entitlements,
	})
}

/// Fallback XML plist `<key>...</key>` extractor when an entitlements payload
/// is a minimal fragment without a full `<plist>` wrapper.
fn extract_xml_plist_keys(xml: &str) -> Vec<String> {
	let mut keys = Vec::new();
	let mut rest = xml;
	while let Some(start) = rest.find("<key>") {
		rest = rest.get(start + 5..).unwrap_or("");
		let Some(end) = rest.find("</key>") else {
			break;
		};
		let key = rest.get(..end).unwrap_or("").trim();
		if !key.is_empty() {
			keys.push(key.to_owned());
		}
		rest = rest.get(end + 6..).unwrap_or("");
		if keys.len() >= 128 {
			break;
		}
	}
	keys
}

// ---------------------------------------------------------------------------
// PE (PE32 / PE32+) & COFF object parser
// ---------------------------------------------------------------------------

/// Parsed PE/COFF section header.
struct PeSection {
	/// Section name.
	name:         String,
	/// `VirtualSize`.
	virtual_size: u32,
	/// `VirtualAddress` (RVA).
	virtual_addr: u32,
	/// `SizeOfRawData`.
	raw_size:     u32,
	/// `PointerToRawData`.
	raw_ptr:      u32,
}

/// Whether `machine` is a recognized COFF/PE machine ID.
const fn is_known_coff_machine(machine: u16) -> bool {
	matches!(
		machine,
		0x014c | 0x8664 | 0x01c0 | 0x01c4 | 0xaa64 | 0x5032 | 0x5064 | 0x5128 | 0x0200 | 0x0ebc
	)
}

/// Maps a COFF/PE `Machine` value to an architecture name.
fn coff_arch_name(machine: u16) -> String {
	match machine {
		0x014c => String::from("x86"),
		0x8664 => String::from("x86_64"),
		0x01c0 | 0x01c4 => String::from("arm"),
		0xaa64 => String::from("aarch64"),
		0x5032 => String::from("riscv32"),
		0x5064 => String::from("riscv64"),
		0x5128 => String::from("riscv128"),
		0x0200 => String::from("ia64"),
		0x0ebc => String::from("ebc"),
		other => format!("Unknown (0x{other:04x})"),
	}
}

/// Maps a PE `Subsystem` value to a human-readable label.
const fn pe_subsystem_name(subsystem: u16) -> Option<&'static str> {
	Some(match subsystem {
		1 => "Native",
		2 => "Windows GUI",
		3 => "Windows Console",
		5 => "OS/2 Console",
		7 => "POSIX Console",
		9 => "Windows CE GUI",
		10 => "EFI Application",
		11 => "EFI Boot Service Driver",
		12 => "EFI Runtime Driver",
		13 => "EFI ROM",
		14 => "Xbox",
		16 => "Windows Boot Application",
		_ => return None,
	})
}

/// Parses a PE executable or DLL (`MZ` + `PE\0\0`) into a [`FactSheet`].
fn parse_pe(bytes: &[u8]) -> Option<FactSheet> {
	let pe_off = pe_header_offset(bytes)?;
	let coff_off = pe_off.checked_add(4)?;
	if coff_off.checked_add(20)? > bytes.len() {
		return None;
	}

	let machine = read_u16_le(bytes, coff_off)?;
	let num_sections = usize::from(read_u16_le(bytes, coff_off + 2)?);
	let sym_table_ptr = read_u32_le(bytes, coff_off + 8)?;
	let num_symbols = read_u32_le(bytes, coff_off + 12)?;
	let opt_hdr_size = usize::from(read_u16_le(bytes, coff_off + 16)?);
	let characteristics = read_u16_le(bytes, coff_off + 18)?;

	let opt_off = coff_off.checked_add(20)?;
	let opt = slice(bytes, opt_off, opt_hdr_size);

	let mut is_pe32_plus = false;
	let mut format_label: Option<&'static str> = None;
	let mut subsystem: Option<&'static str> = None;
	let mut export_dir = (0u32, 0u32);
	let mut import_dir = (0u32, 0u32);
	let mut security_dir = (0u32, 0u32);

	if let Some(opt_bytes) = opt
		&& let Some(opt_magic) = read_u16_le(opt_bytes, 0)
	{
		let (dd_start, num_rva_off) = match opt_magic {
			0x010b => {
				format_label = Some("PE32 (32-bit)");
				(96usize, 92usize)
			},
			0x020b => {
				is_pe32_plus = true;
				format_label = Some("PE32+ (64-bit)");
				(112usize, 108usize)
			},
			_ => (0, 0),
		};
		if dd_start > 0 {
			if let Some(sub) = read_u16_le(opt_bytes, 68) {
				subsystem = pe_subsystem_name(sub);
			}
			let num_rva = read_u32_le(opt_bytes, num_rva_off)
				.and_then(|n| usize::try_from(n).ok())
				.unwrap_or(0)
				.min(16);
			if num_rva > 0 {
				export_dir = read_pe_data_dir(opt_bytes, dd_start, 0);
			}
			if num_rva > 1 {
				import_dir = read_pe_data_dir(opt_bytes, dd_start, 1);
			}
			if num_rva > 4 {
				security_dir = read_pe_data_dir(opt_bytes, dd_start, 4);
			}
		}
	}

	let sec_off = opt_off.checked_add(opt_hdr_size)?;
	let strtab_off = coff_strtab_offset(sym_table_ptr, num_symbols);
	let sections = parse_pe_sections(bytes, sec_off, num_sections, strtab_off);
	let section_names: Vec<String> = sections.iter().map(|s| s.name.clone()).collect();

	let (import_dlls, import_fn_count) = if import_dir.0 != 0 && import_dir.1 != 0 {
		parse_pe_imports(bytes, &sections, import_dir.0, is_pe32_plus)
	} else {
		(Vec::new(), 0)
	};
	let (export_count, export_names) = if export_dir.0 != 0 && export_dir.1 != 0 {
		parse_pe_exports(bytes, &sections, export_dir.0)
	} else {
		(0, Vec::new())
	};

	let type_str = if characteristics & 0x2000 != 0 {
		"DLL"
	} else {
		"Executable"
	};
	let mut rows = Vec::new();
	push_row(&mut rows, "Architecture", coff_arch_name(machine));
	if let Some(fmt) = format_label {
		push_row(&mut rows, "Format", fmt);
	}
	push_row(&mut rows, "Type", type_str);
	if let Some(sub) = subsystem {
		push_row(&mut rows, "Subsystem", sub);
	}
	if !sections.is_empty() {
		push_row(
			&mut rows,
			"Sections",
			format_counted_list(sections.len(), &section_names, MAX_LIST_SHOWN),
		);
	}
	if !import_dlls.is_empty() {
		let shown = import_dlls.len().min(MAX_LIST_SHOWN);
		let joined = import_dlls.get(..shown).unwrap_or_default().join(", ");
		let omitted = import_dlls.len().saturating_sub(shown);
		let list_part = if omitted > 0 {
			format!("{joined}, … +{omitted} more")
		} else {
			joined
		};
		let dll_word = if import_dlls.len() == 1 {
			"DLL"
		} else {
			"DLLs"
		};
		let fn_word = if import_fn_count == 1 {
			"function"
		} else {
			"functions"
		};
		let value = if import_fn_count > 0 {
			format!("{} {dll_word}, {import_fn_count} {fn_word} ({list_part})", import_dlls.len())
		} else {
			format!("{} {dll_word} ({list_part})", import_dlls.len())
		};
		push_row(&mut rows, "Imports", value);
	}
	if export_count > 0 {
		push_row(
			&mut rows,
			"Exports",
			format_counted_list(export_count, &export_names, MAX_LIST_SHOWN),
		);
	}
	if num_symbols > 0 {
		push_row(&mut rows, "Symbols", num_symbols.to_string());
	}
	if security_dir.0 != 0 && security_dir.1 >= 8 {
		let sig_label = usize::try_from(security_dir.0)
			.ok()
			.and_then(|off| read_u16_le(bytes, off.checked_add(6)?))
			.filter(|&cert_type| cert_type == 0x0002)
			.map_or("Authenticode", |_| "Authenticode (PKCS#7)");
		push_row(&mut rows, "Code signature", sig_label);
	}

	Some(FactSheet { kind: Some(format!("PE {type_str}")), rows, ..FactSheet::default() })
}

/// Parses a standalone COFF object file (`.obj` / `.o`) into a [`FactSheet`].
fn parse_coff(path: &Path, bytes: &[u8]) -> Option<FactSheet> {
	if bytes.len() < 20 {
		return None;
	}
	let machine = read_u16_le(bytes, 0)?;
	if !is_known_coff_machine(machine) {
		return None;
	}
	let num_sections = usize::from(read_u16_le(bytes, 2)?);
	if !(1..=96).contains(&num_sections) {
		return None;
	}
	let sym_table_ptr = read_u32_le(bytes, 8)?;
	let num_symbols = read_u32_le(bytes, 12)?;
	let opt_hdr_size = usize::from(read_u16_le(bytes, 16)?);
	if opt_hdr_size > 256 {
		return None;
	}
	let sec_off = 20usize.checked_add(opt_hdr_size)?;
	let strtab_off = coff_strtab_offset(sym_table_ptr, num_symbols);
	let sections = parse_pe_sections(bytes, sec_off, num_sections, strtab_off);

	if !has_coff_extension(path) {
		// Without a `.obj`/`.o` extension, require full section headers and a
		// printable section name to avoid false positives on arbitrary binaries.
		if opt_hdr_size != 0 || sections.len() != num_sections {
			return None;
		}
		let valid_name = sections
			.first()
			.is_some_and(|s| s.name.starts_with('.') || s.name.bytes().all(|b| b.is_ascii_graphic()));
		if !valid_name {
			return None;
		}
	}

	let section_names: Vec<String> = sections.iter().map(|s| s.name.clone()).collect();
	let mut rows = Vec::new();
	push_row(&mut rows, "Architecture", coff_arch_name(machine));
	push_row(&mut rows, "Type", "COFF Object");
	if sections.is_empty() {
		push_row(&mut rows, "Sections", num_sections.to_string());
	} else {
		push_row(
			&mut rows,
			"Sections",
			format_counted_list(sections.len(), &section_names, MAX_LIST_SHOWN),
		);
	}
	if num_symbols > 0 {
		push_row(&mut rows, "Symbols", num_symbols.to_string());
	}

	Some(FactSheet { kind: Some(String::from("COFF Object")), rows, ..FactSheet::default() })
}

/// Returns whether `bytes` contains non-text binary bytes, guarding raw `.com`
/// detection against plain text files.
fn is_binary_com(bytes: &[u8]) -> bool {
	let window = bytes.get(..bytes.len().min(SNIFF_LEN)).unwrap_or(bytes);
	match std::str::from_utf8(window) {
		Err(_) => true,
		Ok(text) => text
			.bytes()
			.any(|b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c)),
	}
}

/// Parses a legacy 16-bit DOS `MZ` executable (`.exe`/`.com`) or raw 16-bit
/// DOS `.com` binary into a [`FactSheet`].
fn parse_dos(path: &Path, bytes: &[u8]) -> Option<FactSheet> {
	if has_dos_extension(path) && is_dos_mz_header(bytes) {
		let relocs = read_u16_le(bytes, 6).unwrap_or(0);
		let ip = read_u16_le(bytes, 20).unwrap_or(0);
		let cs = read_u16_le(bytes, 22).unwrap_or(0);
		let mut rows = Vec::new();
		push_row(&mut rows, "Architecture", "x86 (16-bit)");
		push_row(&mut rows, "Format", "DOS MZ");
		push_row(&mut rows, "Type", "Executable");
		if relocs > 0 {
			push_row(&mut rows, "Relocations", relocs.to_string());
		}
		if cs != 0 || ip != 0 {
			push_row(&mut rows, "Entry point", format!("{cs:04x}:{ip:04x}"));
		}
		return Some(FactSheet {
			kind: Some(String::from("DOS Executable")),
			rows,
			..FactSheet::default()
		});
	}
	if has_com_extension(path) && !bytes.is_empty() && bytes.len() <= 65_280 && is_binary_com(bytes)
	{
		let mut rows = Vec::new();
		push_row(&mut rows, "Architecture", "x86 (16-bit)");
		push_row(&mut rows, "Format", "DOS COM (raw 16-bit)");
		push_row(&mut rows, "Type", "Executable");
		push_row(&mut rows, "Load address", "0x0100");
		return Some(FactSheet {
			kind: Some(String::from("DOS COM Executable")),
			rows,
			..FactSheet::default()
		});
	}
	None
}

/// Reads `(VirtualAddress, Size)` for PE Data Directory entry `index`.
fn read_pe_data_dir(opt: &[u8], dd_start: usize, index: usize) -> (u32, u32) {
	let Some(off) = dd_start.checked_add(index * 8) else {
		return (0, 0);
	};
	let (Some(va), Some(size)) = (read_u32_le(opt, off), read_u32_le(opt, off + 4)) else {
		return (0, 0);
	};
	(va, size)
}

/// Computes the file offset of the COFF string table immediately following the
/// symbol table (`PointerToSymbolTable + NumberOfSymbols * 18`).
fn coff_strtab_offset(sym_table_ptr: u32, num_symbols: u32) -> Option<usize> {
	if sym_table_ptr == 0 {
		return None;
	}
	let sym_bytes = u64::from(num_symbols).checked_mul(18)?;
	let off = u64::from(sym_table_ptr).checked_add(sym_bytes)?;
	usize::try_from(off).ok()
}

/// Parses PE/COFF section headers (40 bytes each).
fn parse_pe_sections(
	bytes: &[u8],
	sec_off: usize,
	num_sections: usize,
	strtab_off: Option<usize>,
) -> Vec<PeSection> {
	let mut sections = Vec::new();
	for i in 0..num_sections.min(MAX_PE_SECTIONS) {
		let Some(off) = i.checked_mul(40).and_then(|d| sec_off.checked_add(d)) else {
			break;
		};
		if off.checked_add(40).is_none_or(|end| end > bytes.len()) {
			break;
		}
		let name =
			read_pe_section_name(bytes, off, strtab_off).unwrap_or_else(|| format!("section_{i}"));
		let (Some(virtual_size), Some(virtual_addr), Some(raw_size), Some(raw_ptr)) = (
			read_u32_le(bytes, off + 8),
			read_u32_le(bytes, off + 12),
			read_u32_le(bytes, off + 16),
			read_u32_le(bytes, off + 20),
		) else {
			break;
		};
		sections.push(PeSection { name, virtual_size, virtual_addr, raw_size, raw_ptr });
	}
	sections
}

/// Decodes an 8-byte PE/COFF section name, resolving `/NNN` COFF string-table
/// references when available.
fn read_pe_section_name(bytes: &[u8], off: usize, strtab_off: Option<usize>) -> Option<String> {
	let short = read_fixed_str(bytes, off, 8)?;
	if let Some(rest) = short.strip_prefix('/')
		&& let Ok(rel) = rest.parse::<usize>()
		&& let Some(base) = strtab_off
		&& let Some(str_off) = base.checked_add(rel)
		&& let Some(long_name) = read_cstr_in(bytes, str_off)
	{
		return Some(long_name);
	}
	Some(short)
}

/// Translates a PE relative virtual address (`rva`) to a raw file offset using
/// the section table.
fn rva_to_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
	for sec in sections {
		let span = sec.virtual_size.max(sec.raw_size);
		if rva >= sec.virtual_addr
			&& let Some(end) = sec.virtual_addr.checked_add(span)
			&& rva < end
		{
			let delta = rva - sec.virtual_addr;
			if delta < sec.raw_size {
				return usize::try_from(sec.raw_ptr.checked_add(delta)?).ok();
			}
		}
	}
	None
}

/// Parses PE `IMAGE_IMPORT_DESCRIPTOR` entries to collect DLL names and total
/// imported function count.
fn parse_pe_imports(
	bytes: &[u8],
	sections: &[PeSection],
	import_rva: u32,
	is_pe32_plus: bool,
) -> (Vec<String>, usize) {
	let Some(base_off) = rva_to_offset(sections, import_rva) else {
		return (Vec::new(), 0);
	};
	let mut dlls = Vec::new();
	let mut total_fns = 0usize;
	let thunk_size = if is_pe32_plus { 8usize } else { 4usize };

	for i in 0..MAX_PE_IMPORT_DLLS {
		let Some(off) = i.checked_mul(20).and_then(|d| base_off.checked_add(d)) else {
			break;
		};
		if off.checked_add(20).is_none_or(|end| end > bytes.len()) {
			break;
		}
		let (Some(ilt_rva), Some(name_rva), Some(iat_rva)) =
			(read_u32_le(bytes, off), read_u32_le(bytes, off + 12), read_u32_le(bytes, off + 16))
		else {
			break;
		};
		if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
			break;
		}
		if let Some(name_off) = rva_to_offset(sections, name_rva)
			&& let Some(dll) = read_cstr_in(bytes, name_off)
		{
			dlls.push(dll);
		}
		let thunk_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
		if thunk_rva != 0
			&& let Some(thunk_off) = rva_to_offset(sections, thunk_rva)
		{
			for t in 0..MAX_PE_THUNKS_PER_DLL {
				let Some(t_off) = t
					.checked_mul(thunk_size)
					.and_then(|d| thunk_off.checked_add(d))
				else {
					break;
				};
				let entry = if is_pe32_plus {
					read_u64(bytes, t_off, Endian::Little)
				} else {
					read_u32_le(bytes, t_off).map(u64::from)
				};
				match entry {
					Some(0) | None => break,
					Some(_) => total_fns = total_fns.saturating_add(1),
				}
			}
		}
	}
	(dlls, total_fns)
}

/// Parses PE `IMAGE_EXPORT_DIRECTORY` for total export count and sample export
/// names.
fn parse_pe_exports(bytes: &[u8], sections: &[PeSection], export_rva: u32) -> (usize, Vec<String>) {
	let Some(off) = rva_to_offset(sections, export_rva) else {
		return (0, Vec::new());
	};
	if off.checked_add(40).is_none_or(|end| end > bytes.len()) {
		return (0, Vec::new());
	}
	let (Some(num_fns), Some(num_names), Some(names_rva)) =
		(read_u32_le(bytes, off + 20), read_u32_le(bytes, off + 24), read_u32_le(bytes, off + 32))
	else {
		return (0, Vec::new());
	};
	let total = usize::try_from(num_fns.max(num_names)).unwrap_or(0);
	let mut names = Vec::new();
	if num_names > 0
		&& let Some(names_off) = rva_to_offset(sections, names_rva)
	{
		let limit = usize::try_from(num_names)
			.unwrap_or(0)
			.min(MAX_PE_EXPORT_NAMES);
		for i in 0..limit {
			let Some(entry_off) = i.checked_mul(4).and_then(|d| names_off.checked_add(d)) else {
				break;
			};
			let Some(rva) = read_u32_le(bytes, entry_off) else {
				break;
			};
			if let Some(str_off) = rva_to_offset(sections, rva)
				&& let Some(name) = read_cstr_in(bytes, str_off)
			{
				names.push(name);
			}
		}
	}
	(total, names)
}

// ---------------------------------------------------------------------------
// WebAssembly binary module parser (`\0asm\x01\0\0\0`)
// ---------------------------------------------------------------------------

/// Maps a WebAssembly section ID to its standard section name.
const fn wasm_section_name(id: u8) -> Option<&'static str> {
	Some(match id {
		0 => "Custom",
		1 => "Type",
		2 => "Import",
		3 => "Function",
		4 => "Table",
		5 => "Memory",
		6 => "Global",
		7 => "Export",
		8 => "Start",
		9 => "Element",
		10 => "Code",
		11 => "Data",
		12 => "DataCount",
		_ => return None,
	})
}

/// Reads a single byte at `*pos` and advances `*pos` by 1.
fn read_u8_adv(bytes: &[u8], pos: &mut usize) -> Option<u8> {
	let b = read_u8(bytes, *pos)?;
	*pos += 1;
	Some(b)
}

/// Reads an unsigned LEB128 `u32` (at most 5 bytes), advancing `pos`.
fn read_leb128_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
	let mut result = 0u32;
	let mut shift = 0u32;
	for _ in 0..5 {
		let byte = read_u8(bytes, *pos)?;
		*pos += 1;
		let part = u32::from(byte & 0x7f).checked_shl(shift)?;
		result |= part;
		if byte & 0x80 == 0 {
			return Some(result);
		}
		shift += 7;
	}
	None
}

/// Reads an unsigned LEB128 `u64` (at most 10 bytes), advancing `pos`.
fn read_leb128_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
	let mut result = 0u64;
	let mut shift = 0u32;
	for _ in 0..10 {
		let byte = read_u8(bytes, *pos)?;
		*pos += 1;
		let part = u64::from(byte & 0x7f).checked_shl(shift)?;
		result |= part;
		if byte & 0x80 == 0 {
			return Some(result);
		}
		shift += 7;
	}
	None
}

/// Reads a length-prefixed UTF-8 WebAssembly name, advancing `pos`.
fn read_wasm_name<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a str> {
	let len = usize::try_from(read_leb128_u32(bytes, pos)?).ok()?;
	let end = pos.checked_add(len)?;
	let raw = bytes.get(*pos..end)?;
	let text = std::str::from_utf8(raw).ok()?;
	*pos = end;
	Some(text)
}

/// Skips a WebAssembly `limits` encoding (including memory64/shared flags).
fn skip_wasm_limits(bytes: &[u8], pos: &mut usize) -> Option<()> {
	let flags = read_u8(bytes, *pos)?;
	*pos += 1;
	if flags & 0x04 != 0 {
		let _min = read_leb128_u64(bytes, pos)?;
		if flags & 0x01 != 0 {
			let _max = read_leb128_u64(bytes, pos)?;
		}
	} else {
		let _min = read_leb128_u32(bytes, pos)?;
		if flags & 0x01 != 0 {
			let _max = read_leb128_u32(bytes, pos)?;
		}
	}
	Some(())
}

/// Skips a WebAssembly `valtype` (including typed GC reference types).
fn skip_wasm_valtype(bytes: &[u8], pos: &mut usize) -> Option<()> {
	let vt = read_u8(bytes, *pos)?;
	*pos += 1;
	if vt == 0x63 || vt == 0x64 {
		let _heap = read_leb128_u32(bytes, pos)?;
	}
	Some(())
}

/// Parses a WebAssembly binary module (`\0asm\x01\0\0\0`) into a [`FactSheet`].
fn parse_wasm(bytes: &[u8]) -> Option<FactSheet> {
	if bytes.len() < 8 || bytes.get(..4) != Some(b"\0asm".as_slice()) {
		return None;
	}
	let version = read_u32_le(bytes, 4)?;
	if version != 1 {
		return None;
	}

	let mut section_names = Vec::new();
	let mut custom_sections = Vec::new();
	let mut import_count = 0usize;
	let mut import_items = Vec::new();
	let mut imported_funcs = 0usize;
	let mut defined_funcs = 0usize;
	let mut export_count = 0usize;
	let mut export_items = Vec::new();

	let mut pos = 8usize;
	for _ in 0..MAX_WASM_SECTIONS {
		if pos >= bytes.len() {
			break;
		}
		let Some(id) = read_u8(bytes, pos) else {
			break;
		};
		pos += 1;
		let Some(size_u32) = read_leb128_u32(bytes, &mut pos) else {
			break;
		};
		let Ok(size) = usize::try_from(size_u32) else {
			break;
		};
		let Some(payload) = slice(bytes, pos, size) else {
			break;
		};
		pos += size;

		if let Some(name) = wasm_section_name(id) {
			section_names.push(name.to_owned());
		} else {
			section_names.push(format!("Section {id}"));
		}

		match id {
			// Custom section
			0 => {
				let mut p = 0usize;
				if let Some(name) = read_wasm_name(payload, &mut p)
					&& !name.is_empty()
				{
					custom_sections.push(name.to_owned());
				}
			},
			// Import section
			2 => {
				let mut p = 0usize;
				if let Some(count_u32) = read_leb128_u32(payload, &mut p)
					&& let Ok(count) = usize::try_from(count_u32)
				{
					import_count = import_count.saturating_add(count);
					for _ in 0..count.min(MAX_WASM_ENTRIES) {
						let (Some(module), Some(field), Some(kind)) = (
							read_wasm_name(payload, &mut p),
							read_wasm_name(payload, &mut p),
							read_u8(payload, p),
						) else {
							break;
						};
						p += 1;
						let ok = match kind {
							// Function import
							0x00 => {
								imported_funcs += 1;
								read_leb128_u32(payload, &mut p).is_some()
							},
							// Table import
							0x01 => {
								skip_wasm_valtype(payload, &mut p).is_some()
									&& skip_wasm_limits(payload, &mut p).is_some()
							},
							// Memory import
							0x02 => skip_wasm_limits(payload, &mut p).is_some(),
							// Global import
							0x03 => {
								skip_wasm_valtype(payload, &mut p).is_some()
									&& read_u8_adv(payload, &mut p).is_some()
							},
							// Tag import
							0x04 => {
								read_u8_adv(payload, &mut p).is_some()
									&& read_leb128_u32(payload, &mut p).is_some()
							},
							_ => false,
						};
						import_items.push(format!("{module}.{field}"));
						if !ok {
							break;
						}
					}
				}
			},
			// Function section
			3 => {
				let mut p = 0usize;
				if let Some(count_u32) = read_leb128_u32(payload, &mut p)
					&& let Ok(count) = usize::try_from(count_u32)
				{
					defined_funcs = defined_funcs.saturating_add(count);
				}
			},
			// Export section
			7 => {
				let mut p = 0usize;
				if let Some(count_u32) = read_leb128_u32(payload, &mut p)
					&& let Ok(count) = usize::try_from(count_u32)
				{
					export_count = export_count.saturating_add(count);
					for _ in 0..count.min(MAX_WASM_ENTRIES) {
						let Some(name) = read_wasm_name(payload, &mut p) else {
							break;
						};
						if read_u8(payload, p).is_none() {
							break;
						}
						p += 1;
						if read_leb128_u32(payload, &mut p).is_none() {
							break;
						}
						export_items.push(name.to_owned());
					}
				}
			},
			_ => {},
		}
	}

	let mut rows = Vec::new();
	push_row(&mut rows, "Version", version.to_string());
	if !section_names.is_empty() {
		push_row(
			&mut rows,
			"Sections",
			format_counted_list(section_names.len(), &section_names, MAX_LIST_SHOWN),
		);
	}
	let total_funcs = defined_funcs.saturating_add(imported_funcs);
	if total_funcs > 0 {
		let val = if imported_funcs > 0 && defined_funcs > 0 {
			format!("{total_funcs} ({defined_funcs} defined, {imported_funcs} imported)")
		} else {
			total_funcs.to_string()
		};
		push_row(&mut rows, "Functions", val);
	}
	if import_count > 0 {
		push_row(
			&mut rows,
			"Imports",
			format_counted_list(import_count, &import_items, MAX_LIST_SHOWN),
		);
	}
	if export_count > 0 {
		push_row(
			&mut rows,
			"Exports",
			format_counted_list(export_count, &export_items, MAX_LIST_SHOWN),
		);
	}
	if !custom_sections.is_empty() {
		push_row(
			&mut rows,
			"Custom sections",
			format_counted_list(custom_sections.len(), &custom_sections, MAX_LIST_SHOWN),
		);
	}

	Some(FactSheet { kind: Some(String::from("WebAssembly module")), rows, ..FactSheet::default() })
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Looks up a row value by label in `sheet`.
	fn row<'a>(sheet: &'a FactSheet, label: &str) -> Option<&'a str> {
		sheet
			.rows
			.iter()
			.find(|r| r.label == label)
			.map(|r| r.value.as_str())
	}

	/// Appends a `u16` in `endian` order.
	fn put_u16(buf: &mut Vec<u8>, v: u16, endian: Endian) {
		match endian {
			Endian::Little => buf.extend_from_slice(&v.to_le_bytes()),
			Endian::Big => buf.extend_from_slice(&v.to_be_bytes()),
		}
	}

	/// Appends a `u32` in `endian` order.
	fn put_u32(buf: &mut Vec<u8>, v: u32, endian: Endian) {
		match endian {
			Endian::Little => buf.extend_from_slice(&v.to_le_bytes()),
			Endian::Big => buf.extend_from_slice(&v.to_be_bytes()),
		}
	}

	/// Appends a `u64` in `endian` order.
	fn put_u64(buf: &mut Vec<u8>, v: u64, endian: Endian) {
		match endian {
			Endian::Little => buf.extend_from_slice(&v.to_le_bytes()),
			Endian::Big => buf.extend_from_slice(&v.to_be_bytes()),
		}
	}

	/// Encodes `v` as unsigned LEB128.
	fn put_leb128(buf: &mut Vec<u8>, mut v: u32) {
		loop {
			let mut b = (v & 0x7f) as u8;
			v >>= 7;
			if v != 0 {
				b |= 0x80;
			}
			buf.push(b);
			if v == 0 {
				break;
			}
		}
	}

	/// Builds a synthetic ELF64 binary with optional `PT_INTERP`, `.dynamic` /
	/// `.dynstr` (`DT_NEEDED`), `.dynsym` and `.symtab`.
	fn build_elf64(
		endian: Endian,
		e_type: u16,
		e_machine: u16,
		interp: Option<&str>,
		needed: &[&str],
	) -> Vec<u8> {
		let mut buf = vec![0u8; 64];
		buf[..4].copy_from_slice(b"\x7fELF");
		buf[4] = 2; // ELFCLASS64
		buf[5] = match endian {
			Endian::Little => 1,
			Endian::Big => 2,
		};
		buf[6] = 1; // EV_CURRENT

		// Optional PT_INTERP payload and program header.
		let mut phoff = 0u64;
		let mut phnum = 0u16;
		if let Some(interp_str) = interp {
			let interp_off = buf.len() as u64;
			buf.extend_from_slice(interp_str.as_bytes());
			buf.push(0);
			let interp_len = (buf.len() as u64) - interp_off;
			phoff = buf.len() as u64;
			phnum = 1;
			put_u32(&mut buf, 3, endian); // PT_INTERP
			put_u32(&mut buf, 4, endian); // PF_R
			put_u64(&mut buf, interp_off, endian);
			put_u64(&mut buf, 0, endian);
			put_u64(&mut buf, 0, endian);
			put_u64(&mut buf, interp_len, endian);
			put_u64(&mut buf, interp_len, endian);
			put_u64(&mut buf, 1, endian);
		}

		// `.shstrtab`
		let mut shstrtab = vec![0u8];
		let add_str = |table: &mut Vec<u8>, s: &str| -> u32 {
			let off = table.len() as u32;
			table.extend_from_slice(s.as_bytes());
			table.push(0);
			off
		};
		let sh_text = add_str(&mut shstrtab, ".text");
		let sh_dynamic = add_str(&mut shstrtab, ".dynamic");
		let sh_dynstr = add_str(&mut shstrtab, ".dynstr");
		let sh_dynsym = add_str(&mut shstrtab, ".dynsym");
		let sh_symtab = add_str(&mut shstrtab, ".symtab");
		let sh_shstrtab = add_str(&mut shstrtab, ".shstrtab");

		// `.dynstr`
		let mut dynstr = vec![0u8];
		let needed_offs: Vec<u64> = needed
			.iter()
			.map(|lib| u64::from(add_str(&mut dynstr, lib)))
			.collect();
		let exp_name = add_str(&mut dynstr, "my_export");
		let imp_name = add_str(&mut dynstr, "printf");

		// `.dynamic`
		let mut dynamic = Vec::new();
		for lib_off in needed_offs {
			put_u64(&mut dynamic, 1, endian); // DT_NEEDED
			put_u64(&mut dynamic, lib_off, endian);
		}
		put_u64(&mut dynamic, 0, endian); // DT_NULL
		put_u64(&mut dynamic, 0, endian);

		// `.dynsym` (3 entries: STN_UNDEF, 1 exported global, 1 imported global)
		let mut dynsym = vec![0u8; 24]; // STN_UNDEF
		// Exported global symbol (STB_GLOBAL = 1, shndx = 1)
		put_u32(&mut dynsym, exp_name, endian);
		dynsym.push(0x12); // STB_GLOBAL | STT_FUNC
		dynsym.push(0);
		put_u16(&mut dynsym, 1, endian);
		put_u64(&mut dynsym, 0x1000, endian);
		put_u64(&mut dynsym, 16, endian);
		// Imported global symbol (STB_GLOBAL = 1, shndx = 0)
		put_u32(&mut dynsym, imp_name, endian);
		dynsym.push(0x12);
		dynsym.push(0);
		put_u16(&mut dynsym, 0, endian);
		put_u64(&mut dynsym, 0, endian);
		put_u64(&mut dynsym, 0, endian);

		// `.symtab` (2 entries: STN_UNDEF + 1 local symbol)
		let mut symtab = vec![0u8; 24];
		put_u32(&mut symtab, 1, endian);
		symtab.push(0x02); // STB_LOCAL | STT_FUNC
		symtab.push(0);
		put_u16(&mut symtab, 1, endian);
		put_u64(&mut symtab, 0x1010, endian);
		put_u64(&mut symtab, 8, endian);

		let text_off = buf.len() as u64;
		buf.extend_from_slice(&[0xc3, 0x90, 0x90, 0x90]);
		let dynstr_off = buf.len() as u64;
		buf.extend_from_slice(&dynstr);
		let dynamic_off = buf.len() as u64;
		buf.extend_from_slice(&dynamic);
		let dynsym_off = buf.len() as u64;
		buf.extend_from_slice(&dynsym);
		let symtab_off = buf.len() as u64;
		buf.extend_from_slice(&symtab);
		let shstrtab_off = buf.len() as u64;
		buf.extend_from_slice(&shstrtab);

		let shoff = buf.len() as u64;
		let write_shdr = |out: &mut Vec<u8>,
		                  name: u32,
		                  ty: u32,
		                  offset: u64,
		                  size: u64,
		                  link: u32,
		                  entsize: u64| {
			put_u32(out, name, endian);
			put_u32(out, ty, endian);
			put_u64(out, 0, endian); // flags
			put_u64(out, 0, endian); // addr
			put_u64(out, offset, endian);
			put_u64(out, size, endian);
			put_u32(out, link, endian);
			put_u32(out, 0, endian); // info
			put_u64(out, 1, endian); // addralign
			put_u64(out, entsize, endian);
		};
		// 0: SHT_NULL
		write_shdr(&mut buf, 0, 0, 0, 0, 0, 0);
		// 1: .text
		write_shdr(&mut buf, sh_text, 1, text_off, 4, 0, 0);
		// 2: .dynstr
		write_shdr(&mut buf, sh_dynstr, 3, dynstr_off, dynstr.len() as u64, 0, 0);
		// 3: .dynamic (sh_link = 2 -> .dynstr)
		write_shdr(&mut buf, sh_dynamic, 6, dynamic_off, dynamic.len() as u64, 2, 16);
		// 4: .dynsym (sh_link = 2)
		write_shdr(&mut buf, sh_dynsym, 11, dynsym_off, dynsym.len() as u64, 2, 24);
		// 5: .symtab (sh_link = 2)
		write_shdr(&mut buf, sh_symtab, 2, symtab_off, symtab.len() as u64, 2, 24);
		// 6: .shstrtab
		write_shdr(&mut buf, sh_shstrtab, 3, shstrtab_off, shstrtab.len() as u64, 0, 0);

		// Patch ELF64 header.
		let patch_u16 = |b: &mut [u8], off: usize, v: u16| {
			let arr = match endian {
				Endian::Little => v.to_le_bytes(),
				Endian::Big => v.to_be_bytes(),
			};
			b[off..off + 2].copy_from_slice(&arr);
		};
		let patch_u64 = |b: &mut [u8], off: usize, v: u64| {
			let arr = match endian {
				Endian::Little => v.to_le_bytes(),
				Endian::Big => v.to_be_bytes(),
			};
			b[off..off + 8].copy_from_slice(&arr);
		};
		patch_u16(&mut buf, 16, e_type);
		patch_u16(&mut buf, 18, e_machine);
		patch_u64(&mut buf, 32, phoff);
		patch_u64(&mut buf, 40, shoff);
		patch_u16(&mut buf, 54, 56);
		patch_u16(&mut buf, 56, phnum);
		patch_u16(&mut buf, 58, 64);
		patch_u16(&mut buf, 60, 7);
		patch_u16(&mut buf, 62, 6);
		buf
	}

	/// Builds a synthetic ELF32 binary.
	fn build_elf32(endian: Endian, e_type: u16, e_machine: u16) -> Vec<u8> {
		let mut buf = vec![0u8; 52];
		buf[..4].copy_from_slice(b"\x7fELF");
		buf[4] = 1; // ELFCLASS32
		buf[5] = match endian {
			Endian::Little => 1,
			Endian::Big => 2,
		};
		buf[6] = 1;
		let e_type_bytes = match endian {
			Endian::Little => e_type.to_le_bytes(),
			Endian::Big => e_type.to_be_bytes(),
		};
		let e_mach_bytes = match endian {
			Endian::Little => e_machine.to_le_bytes(),
			Endian::Big => e_machine.to_be_bytes(),
		};
		buf[16..18].copy_from_slice(&e_type_bytes);
		buf[18..20].copy_from_slice(&e_mach_bytes);
		buf
	}

	/// Builds a synthetic 64-bit Mach-O binary with segments/sections, linked
	/// dylibs, `LC_SYMTAB`, and an `LC_CODE_SIGNATURE` containing a
	/// `CodeDirectory` and XML entitlements plist.
	fn build_macho64(
		endian: Endian,
		cputype: u32,
		filetype: u32,
		dylibs: &[&str],
		sign_id: Option<&str>,
		team_id: Option<&str>,
		entitlements_xml: Option<&str>,
	) -> Vec<u8> {
		let mut cmds = Vec::new();
		let mut ncmds = 0u32;

		// LC_SEGMENT_64 (__TEXT with 1 section __text)
		{
			ncmds += 1;
			let mut seg = Vec::new();
			put_u32(&mut seg, 0x19, endian); // LC_SEGMENT_64
			put_u32(&mut seg, 72 + 80, endian); // cmdsize
			let mut segname = [0u8; 16];
			segname[..6].copy_from_slice(b"__TEXT");
			seg.extend_from_slice(&segname);
			put_u64(&mut seg, 0x1_0000_0000, endian);
			put_u64(&mut seg, 0x4000, endian);
			put_u64(&mut seg, 0, endian);
			put_u64(&mut seg, 0x4000, endian);
			put_u32(&mut seg, 5, endian);
			put_u32(&mut seg, 5, endian);
			put_u32(&mut seg, 1, endian); // nsects
			put_u32(&mut seg, 0, endian);
			let mut sectname = [0u8; 16];
			sectname[..6].copy_from_slice(b"__text");
			seg.extend_from_slice(&sectname);
			seg.extend_from_slice(&segname);
			seg.extend_from_slice(&[0u8; 48]);
			cmds.extend_from_slice(&seg);
		}

		// LC_LOAD_DYLIB entries
		for &lib in dylibs {
			ncmds += 1;
			let mut raw = lib.as_bytes().to_vec();
			raw.push(0);
			while raw.len() % 8 != 0 {
				raw.push(0);
			}
			let cmdsize = (24 + raw.len()) as u32;
			put_u32(&mut cmds, 0x0c, endian); // LC_LOAD_DYLIB
			put_u32(&mut cmds, cmdsize, endian);
			put_u32(&mut cmds, 24, endian); // name offset
			put_u32(&mut cmds, 0, endian);
			put_u32(&mut cmds, 0, endian);
			put_u32(&mut cmds, 0, endian);
			cmds.extend_from_slice(&raw);
		}

		// LC_SYMTAB (nsyms = 42)
		{
			ncmds += 1;
			put_u32(&mut cmds, 0x02, endian);
			put_u32(&mut cmds, 24, endian);
			put_u32(&mut cmds, 0, endian); // symoff
			put_u32(&mut cmds, 42, endian); // nsyms
			put_u32(&mut cmds, 0, endian); // stroff
			put_u32(&mut cmds, 0, endian); // strsize
		}

		// Optional LC_CODE_SIGNATURE (always big-endian SuperBlob)
		let mut sig_blob = Vec::new();
		if sign_id.is_some() || entitlements_xml.is_some() {
			let mut sub_blobs: Vec<(u32, Vec<u8>)> = Vec::new();

			if let Some(id) = sign_id {
				let mut cd = Vec::new();
				let ident_off = 52u32;
				let mut strings = id.as_bytes().to_vec();
				strings.push(0);
				let team_off = if let Some(team) = team_id {
					let off = ident_off + (strings.len() as u32);
					strings.extend_from_slice(team.as_bytes());
					strings.push(0);
					off
				} else {
					0
				};
				let total_len = ident_off + (strings.len() as u32);
				cd.extend_from_slice(&0xfade_0c02u32.to_be_bytes());
				cd.extend_from_slice(&total_len.to_be_bytes());
				cd.extend_from_slice(&0x0002_0400u32.to_be_bytes()); // version
				let flags: u32 = if team_id.is_some() {
					0x0001_0000
				} else {
					0x0000_0002
				};
				cd.extend_from_slice(&flags.to_be_bytes());
				cd.extend_from_slice(&total_len.to_be_bytes()); // hashOffset
				cd.extend_from_slice(&ident_off.to_be_bytes());
				cd.extend_from_slice(&0u32.to_be_bytes()); // nSpecialSlots
				cd.extend_from_slice(&0u32.to_be_bytes()); // nCodeSlots
				cd.extend_from_slice(&0u32.to_be_bytes()); // codeLimit
				cd.extend_from_slice(&[32, 2, 0, 12]); // sha256, 4096 page
				cd.extend_from_slice(&0u32.to_be_bytes()); // spare2
				cd.extend_from_slice(&0u32.to_be_bytes()); // scatterOffset
				cd.extend_from_slice(&team_off.to_be_bytes());
				cd.extend_from_slice(&strings);
				sub_blobs.push((0, cd));
			}

			if let Some(xml) = entitlements_xml {
				let mut ent = Vec::new();
				let total_len = (8 + xml.len()) as u32;
				ent.extend_from_slice(&0xfade_7171u32.to_be_bytes());
				ent.extend_from_slice(&total_len.to_be_bytes());
				ent.extend_from_slice(xml.as_bytes());
				sub_blobs.push((5, ent));
			}

			let header_len = 12 + sub_blobs.len() * 8;
			let total_len: usize = header_len + sub_blobs.iter().map(|(_, b)| b.len()).sum::<usize>();
			sig_blob.extend_from_slice(&0xfade_0cc0u32.to_be_bytes());
			sig_blob.extend_from_slice(&(total_len as u32).to_be_bytes());
			sig_blob.extend_from_slice(&(sub_blobs.len() as u32).to_be_bytes());
			let mut cursor = header_len as u32;
			for (slot, b) in &sub_blobs {
				sig_blob.extend_from_slice(&slot.to_be_bytes());
				sig_blob.extend_from_slice(&cursor.to_be_bytes());
				cursor += b.len() as u32;
			}
			for (_, b) in sub_blobs {
				sig_blob.extend_from_slice(&b);
			}

			ncmds += 1;
			let sig_off = (32 + cmds.len() + 16) as u32;
			put_u32(&mut cmds, 0x1d, endian); // LC_CODE_SIGNATURE
			put_u32(&mut cmds, 16, endian);
			put_u32(&mut cmds, sig_off, endian);
			put_u32(&mut cmds, sig_blob.len() as u32, endian);
		}

		let mut out = Vec::new();
		match endian {
			Endian::Little => out.extend_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]),
			Endian::Big => out.extend_from_slice(&[0xfe, 0xed, 0xfa, 0xcf]),
		}
		put_u32(&mut out, cputype, endian);
		put_u32(&mut out, 0, endian); // cpusubtype
		put_u32(&mut out, filetype, endian);
		put_u32(&mut out, ncmds, endian);
		put_u32(&mut out, cmds.len() as u32, endian);
		put_u32(&mut out, 0, endian); // flags
		put_u32(&mut out, 0, endian); // reserved
		out.extend_from_slice(&cmds);
		out.extend_from_slice(&sig_blob);
		out
	}

	/// Builds a synthetic PE32 or PE32+ executable/DLL with sections, imports,
	/// exports, symbols and optional Authenticode certificate directory.
	fn build_pe(is_pe32_plus: bool, is_dll: bool, signed: bool) -> Vec<u8> {
		let mut buf = vec![0u8; 0x400];
		buf[..2].copy_from_slice(b"MZ");
		let pe_off = 0x80usize;
		buf[60..64].copy_from_slice(&(pe_off as u32).to_le_bytes());
		buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");

		let coff_off = pe_off + 4;
		let machine: u16 = if is_pe32_plus { 0x8664 } else { 0x014c };
		let opt_size: u16 = if is_pe32_plus { 240 } else { 224 };
		let chars: u16 = if is_dll { 0x2002 } else { 0x0002 };
		buf[coff_off..coff_off + 2].copy_from_slice(&machine.to_le_bytes());
		buf[coff_off + 2..coff_off + 4].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
		buf[coff_off + 12..coff_off + 16].copy_from_slice(&7u32.to_le_bytes()); // 7 symbols
		buf[coff_off + 16..coff_off + 18].copy_from_slice(&opt_size.to_le_bytes());
		buf[coff_off + 18..coff_off + 20].copy_from_slice(&chars.to_le_bytes());

		let opt_off = coff_off + 20;
		let opt_magic: u16 = if is_pe32_plus { 0x020b } else { 0x010b };
		buf[opt_off..opt_off + 2].copy_from_slice(&opt_magic.to_le_bytes());
		buf[opt_off + 68..opt_off + 70].copy_from_slice(&3u16.to_le_bytes()); // Console
		let (num_rva_off, dd_start) = if is_pe32_plus { (108, 112) } else { (92, 96) };
		buf[opt_off + num_rva_off..opt_off + num_rva_off + 4].copy_from_slice(&16u32.to_le_bytes());

		// Section `.rdata` at RVA 0x2000, raw offset 0x280, size 0x180.
		let rdata_rva = 0x2000u32;
		let rdata_raw = 0x280usize;

		// DataDirectory[0]: Export Table at RVA 0x2000 (raw 0x280)
		let exp_rva = rdata_rva;
		buf[opt_off + dd_start..opt_off + dd_start + 4].copy_from_slice(&exp_rva.to_le_bytes());
		buf[opt_off + dd_start + 4..opt_off + dd_start + 8].copy_from_slice(&64u32.to_le_bytes());

		// DataDirectory[1]: Import Table at RVA 0x2080 (raw 0x300)
		let imp_rva = rdata_rva + 0x80;
		buf[opt_off + dd_start + 8..opt_off + dd_start + 12].copy_from_slice(&imp_rva.to_le_bytes());
		buf[opt_off + dd_start + 12..opt_off + dd_start + 16].copy_from_slice(&40u32.to_le_bytes());

		// DataDirectory[4]: Authenticode Certificate Table (raw file offset!)
		if signed {
			let cert_off = buf.len() as u32;
			let mut cert = Vec::new();
			cert.extend_from_slice(&16u32.to_le_bytes()); // dwLength
			cert.extend_from_slice(&0x0200u16.to_le_bytes()); // wRevision
			cert.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
			cert.extend_from_slice(&[0u8; 8]);
			buf[opt_off + dd_start + 32..opt_off + dd_start + 36]
				.copy_from_slice(&cert_off.to_le_bytes());
			buf[opt_off + dd_start + 36..opt_off + dd_start + 40]
				.copy_from_slice(&(cert.len() as u32).to_le_bytes());
			buf.extend_from_slice(&cert);
		}

		// Section headers (immediately after Optional Header)
		let sec_off = opt_off + usize::from(opt_size);
		// Section 0: `.text`
		buf[sec_off..sec_off + 5].copy_from_slice(b".text");
		buf[sec_off + 8..sec_off + 12].copy_from_slice(&0x100u32.to_le_bytes());
		buf[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
		buf[sec_off + 16..sec_off + 20].copy_from_slice(&0x40u32.to_le_bytes());
		buf[sec_off + 20..sec_off + 24].copy_from_slice(&0x240u32.to_le_bytes());
		// Section 1: `.rdata`
		let sec1 = sec_off + 40;
		buf[sec1..sec1 + 6].copy_from_slice(b".rdata");
		buf[sec1 + 8..sec1 + 12].copy_from_slice(&0x180u32.to_le_bytes());
		buf[sec1 + 12..sec1 + 16].copy_from_slice(&rdata_rva.to_le_bytes());
		buf[sec1 + 16..sec1 + 20].copy_from_slice(&0x180u32.to_le_bytes());
		buf[sec1 + 20..sec1 + 24].copy_from_slice(&(rdata_raw as u32).to_le_bytes());

		// Export directory at raw 0x280 (RVA 0x2000): 2 exports (`init`, `run`)
		let exp_names_rva = rdata_rva + 0x40;
		let name0_rva = rdata_rva + 0x50;
		let name1_rva = rdata_rva + 0x58;
		buf[rdata_raw + 20..rdata_raw + 24].copy_from_slice(&2u32.to_le_bytes());
		buf[rdata_raw + 24..rdata_raw + 28].copy_from_slice(&2u32.to_le_bytes());
		buf[rdata_raw + 32..rdata_raw + 36].copy_from_slice(&exp_names_rva.to_le_bytes());
		buf[rdata_raw + 0x40..rdata_raw + 0x44].copy_from_slice(&name0_rva.to_le_bytes());
		buf[rdata_raw + 0x44..rdata_raw + 0x48].copy_from_slice(&name1_rva.to_le_bytes());
		buf[rdata_raw + 0x50..rdata_raw + 0x55].copy_from_slice(b"init\0");
		buf[rdata_raw + 0x58..rdata_raw + 0x5c].copy_from_slice(b"run\0");

		// Import directory at raw 0x300 (RVA 0x2080): 1 DLL (`KERNEL32.dll`) with
		// 2 thunks
		let imp_raw = rdata_raw + 0x80;
		let ilt_rva = rdata_rva + 0xc0;
		let dll_name_rva = rdata_rva + 0xe0;
		buf[imp_raw..imp_raw + 4].copy_from_slice(&ilt_rva.to_le_bytes());
		buf[imp_raw + 12..imp_raw + 16].copy_from_slice(&dll_name_rva.to_le_bytes());
		// 2 non-zero thunk entries + null terminator
		let ilt_raw = rdata_raw + 0xc0;
		if is_pe32_plus {
			buf[ilt_raw..ilt_raw + 8].copy_from_slice(&1u64.to_le_bytes());
			buf[ilt_raw + 8..ilt_raw + 16].copy_from_slice(&2u64.to_le_bytes());
		} else {
			buf[ilt_raw..ilt_raw + 4].copy_from_slice(&1u32.to_le_bytes());
			buf[ilt_raw + 4..ilt_raw + 8].copy_from_slice(&2u32.to_le_bytes());
		}
		buf[rdata_raw + 0xe0..rdata_raw + 0xed].copy_from_slice(b"KERNEL32.dll\0");

		buf
	}

	#[test]
	fn elf64_le_and_be_extract_full_metadata() {
		let le = build_elf64(
			Endian::Little,
			2,  // ET_EXEC
			62, // EM_X86_64
			Some("/lib64/ld-linux-x86-64.so.2"),
			&["libc.so.6", "libm.so.6"],
		);
		let sheet = extract(Path::new("app"), &le).expect("ELF64 LE parses");
		assert_eq!(sheet.kind.as_deref(), Some("ELF Executable"));
		assert_eq!(row(&sheet, "Architecture"), Some("x86_64"));
		assert_eq!(row(&sheet, "Format"), Some("64-bit, little-endian"));
		assert_eq!(row(&sheet, "Type"), Some("Executable"));
		assert_eq!(row(&sheet, "Interpreter"), Some("/lib64/ld-linux-x86-64.so.2"));
		assert!(row(&sheet, "Sections").unwrap().contains(".text"));
		assert!(
			row(&sheet, "Linked libraries")
				.unwrap()
				.contains("libc.so.6")
		);
		assert!(
			row(&sheet, "Linked libraries")
				.unwrap()
				.contains("libm.so.6")
		);
		assert_eq!(row(&sheet, "Symbols"), Some("3 (1 exported, 1 imported)"));

		let be = build_elf64(
			Endian::Big,
			3,   // ET_DYN
			183, // EM_AARCH64
			None,
			&["libz.so.1"],
		);
		let sheet = extract(Path::new("libfoo.so"), &be).expect("ELF64 BE parses");
		assert_eq!(sheet.kind.as_deref(), Some("ELF Shared library"));
		assert_eq!(row(&sheet, "Architecture"), Some("aarch64"));
		assert_eq!(row(&sheet, "Format"), Some("64-bit, big-endian"));
		assert_eq!(row(&sheet, "Type"), Some("Shared library"));
		assert!(
			row(&sheet, "Linked libraries")
				.unwrap()
				.contains("libz.so.1")
		);
	}

	#[test]
	fn elf32_le_and_be_extract_arch_and_type() {
		let obj = build_elf32(Endian::Little, 1, 243); // ET_REL, EM_RISCV
		let sheet = extract(Path::new("mod.o"), &obj).expect("ELF32 LE parses");
		assert_eq!(sheet.kind.as_deref(), Some("ELF Relocatable object"));
		assert_eq!(row(&sheet, "Architecture"), Some("riscv"));
		assert_eq!(row(&sheet, "Format"), Some("32-bit, little-endian"));

		let core = build_elf32(Endian::Big, 4, 40); // ET_CORE, EM_ARM
		let sheet = extract(Path::new("core"), &core).expect("ELF32 BE parses");
		assert_eq!(sheet.kind.as_deref(), Some("ELF Core"));
		assert_eq!(row(&sheet, "Architecture"), Some("arm"));
		assert_eq!(row(&sheet, "Format"), Some("32-bit, big-endian"));
	}

	#[test]
	fn macho64_extracts_sections_dylibs_symbols_codesig_and_entitlements() {
		let entitlements = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>com.apple.security.network.client</key>
	<true/>
</dict>
</plist>"#;
		let bin = build_macho64(
			Endian::Little,
			0x0100_000c, // arm64
			2,           // MH_EXECUTE
			&["/usr/lib/libSystem.B.dylib", "/usr/lib/libc++.1.dylib"],
			Some("com.stencil.tern"),
			Some("ABCDE12345"),
			Some(entitlements),
		);
		let sheet = extract(Path::new("tern"), &bin).expect("Mach-O 64 LE parses");
		assert_eq!(sheet.kind.as_deref(), Some("Mach-O Executable"));
		assert_eq!(row(&sheet, "Architecture"), Some("arm64"));
		assert_eq!(row(&sheet, "Format"), Some("64-bit, little-endian"));
		assert!(row(&sheet, "Segments").unwrap().contains("__TEXT"));
		assert!(row(&sheet, "Sections").unwrap().contains("__TEXT,__text"));
		assert!(
			row(&sheet, "Linked libraries")
				.unwrap()
				.contains("libSystem.B.dylib")
		);
		assert_eq!(row(&sheet, "Symbols"), Some("42"));
		let sig = row(&sheet, "Code signature").expect("code signature present");
		assert!(sig.contains("Signed"));
		assert!(sig.contains("com.stencil.tern"));
		assert!(sig.contains("ABCDE12345"));
		assert!(sig.contains("hardened runtime"));
		let ent = row(&sheet, "Entitlements").expect("entitlements present");
		assert!(ent.contains("com.apple.security.app-sandbox"));
		assert!(ent.contains("com.apple.security.network.client"));
		assert!(
			sheet
				.text_preview
				.as_deref()
				.unwrap()
				.contains("app-sandbox")
		);

		// Big-endian Mach-O dylib with ad-hoc signature
		let be_dylib = build_macho64(
			Endian::Big,
			0x0100_0007, // x86_64
			6,           // MH_DYLIB
			&[],
			Some("libdemo"),
			None,
			None,
		);
		let sheet = extract(Path::new("libdemo.dylib"), &be_dylib).expect("Mach-O 64 BE parses");
		assert_eq!(sheet.kind.as_deref(), Some("Mach-O Dylib"));
		assert_eq!(row(&sheet, "Architecture"), Some("x86_64"));
		assert_eq!(row(&sheet, "Format"), Some("64-bit, big-endian"));
		assert_eq!(row(&sheet, "Code signature"), Some("Ad-hoc (libdemo)"));
	}

	#[test]
	fn universal_fat_macho_32_and_64_distinguish_java_class() {
		let slice_arm64 = build_macho64(
			Endian::Little,
			0x0100_000c,
			2,
			&["/usr/lib/libSystem.B.dylib"],
			None,
			None,
			None,
		);
		let slice_x64 = build_macho64(
			Endian::Little,
			0x0100_0007,
			2,
			&["/usr/lib/libSystem.B.dylib"],
			None,
			None,
			None,
		);

		// 32-bit Fat Mach-O (0xcafe_babe)
		let mut fat32 = Vec::new();
		fat32.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
		fat32.extend_from_slice(&2u32.to_be_bytes());
		let off1 = 8 + 40;
		let off2 = off1 + slice_arm64.len();
		// arch 1: arm64
		fat32.extend_from_slice(&0x0100_000cu32.to_be_bytes());
		fat32.extend_from_slice(&0u32.to_be_bytes());
		fat32.extend_from_slice(&(off1 as u32).to_be_bytes());
		fat32.extend_from_slice(&(slice_arm64.len() as u32).to_be_bytes());
		fat32.extend_from_slice(&14u32.to_be_bytes());
		// arch 2: x86_64
		fat32.extend_from_slice(&0x0100_0007u32.to_be_bytes());
		fat32.extend_from_slice(&3u32.to_be_bytes());
		fat32.extend_from_slice(&(off2 as u32).to_be_bytes());
		fat32.extend_from_slice(&(slice_x64.len() as u32).to_be_bytes());
		fat32.extend_from_slice(&12u32.to_be_bytes());
		fat32.extend_from_slice(&slice_arm64);
		fat32.extend_from_slice(&slice_x64);

		let sheet = extract(Path::new("universal"), &fat32).expect("Fat32 parses");
		assert_eq!(sheet.kind.as_deref(), Some("Mach-O Universal Executable"));
		assert_eq!(row(&sheet, "Architecture"), Some("arm64, x86_64"));
		assert!(
			row(&sheet, "Linked libraries")
				.unwrap()
				.contains("libSystem.B.dylib")
		);

		// 64-bit Fat Mach-O (0xcafe_babf)
		let mut fat64 = Vec::new();
		fat64.extend_from_slice(&0xcafe_babfu32.to_be_bytes());
		fat64.extend_from_slice(&1u32.to_be_bytes());
		let off = 8 + 32;
		fat64.extend_from_slice(&0x0100_000cu32.to_be_bytes());
		fat64.extend_from_slice(&0u32.to_be_bytes());
		fat64.extend_from_slice(&(off as u64).to_be_bytes());
		fat64.extend_from_slice(&(slice_arm64.len() as u64).to_be_bytes());
		fat64.extend_from_slice(&14u32.to_be_bytes());
		fat64.extend_from_slice(&0u32.to_be_bytes());
		fat64.extend_from_slice(&slice_arm64);

		let sheet = extract(Path::new("universal64"), &fat64).expect("Fat64 parses");
		assert_eq!(sheet.kind.as_deref(), Some("Mach-O Universal Executable"));
		assert_eq!(row(&sheet, "Architecture"), Some("arm64"));

		// Java `.class` files (Java 8 = 52, Java 17 = 61, Java 21 = 65) MUST NOT
		// match!
		for major in [45u16, 52, 61, 65] {
			let mut class_bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00];
			class_bytes.extend_from_slice(&major.to_be_bytes());
			class_bytes.extend_from_slice(&[0x00, 0x10, 0x0a, 0x00, 0x02, 0x00, 0x03]);
			assert_eq!(sniff_magic(Path::new("Main.class"), &class_bytes), None, "major {major}");
			assert_eq!(extract(Path::new("Main.class"), &class_bytes), None, "major {major}");
		}
	}

	#[test]
	fn pe32_pe32plus_and_coff_object_extract_metadata() {
		let pe64 = build_pe(true, false, true);
		let sheet = extract(Path::new("app.exe"), &pe64).expect("PE32+ parses");
		assert_eq!(sheet.kind.as_deref(), Some("PE Executable"));
		assert_eq!(row(&sheet, "Architecture"), Some("x86_64"));
		assert_eq!(row(&sheet, "Format"), Some("PE32+ (64-bit)"));
		assert_eq!(row(&sheet, "Type"), Some("Executable"));
		assert_eq!(row(&sheet, "Subsystem"), Some("Windows Console"));
		assert!(row(&sheet, "Sections").unwrap().contains(".text"));
		assert!(row(&sheet, "Sections").unwrap().contains(".rdata"));
		assert_eq!(row(&sheet, "Imports"), Some("1 DLL, 2 functions (KERNEL32.dll)"));
		assert_eq!(row(&sheet, "Exports"), Some("2 (init, run)"));
		assert_eq!(row(&sheet, "Symbols"), Some("7"));
		assert_eq!(row(&sheet, "Code signature"), Some("Authenticode (PKCS#7)"));

		let pe32_dll = build_pe(false, true, false);
		let sheet = extract(Path::new("mod.dll"), &pe32_dll).expect("PE32 DLL parses");
		assert_eq!(sheet.kind.as_deref(), Some("PE DLL"));
		assert_eq!(row(&sheet, "Architecture"), Some("x86"));
		assert_eq!(row(&sheet, "Format"), Some("PE32 (32-bit)"));
		assert_eq!(row(&sheet, "Type"), Some("DLL"));
		assert_eq!(row(&sheet, "Code signature"), None);

		// Standalone COFF `.obj` (ARM64, 2 sections, 5 symbols)
		let mut coff = Vec::new();
		coff.extend_from_slice(&0xaa64u16.to_le_bytes()); // aarch64
		coff.extend_from_slice(&2u16.to_le_bytes()); // 2 sections
		coff.extend_from_slice(&0u32.to_le_bytes()); // timestamp
		coff.extend_from_slice(&0u32.to_le_bytes()); // symtab ptr
		coff.extend_from_slice(&5u32.to_le_bytes()); // 5 symbols
		coff.extend_from_slice(&0u16.to_le_bytes()); // opt header size = 0
		coff.extend_from_slice(&0u16.to_le_bytes()); // characteristics
		for name in [b".text\0\0\0", b".rdata\0\0"] {
			let mut sec = [0u8; 40];
			sec[..8].copy_from_slice(name);
			coff.extend_from_slice(&sec);
		}
		assert!(is_coff_object(&coff));
		let sheet = extract(Path::new("main.obj"), &coff).expect("COFF obj parses");
		assert_eq!(sheet.kind.as_deref(), Some("COFF Object"));
		assert_eq!(row(&sheet, "Architecture"), Some("aarch64"));
		assert_eq!(row(&sheet, "Type"), Some("COFF Object"));
		assert_eq!(row(&sheet, "Sections"), Some("2 (.text, .rdata)"));
		assert_eq!(row(&sheet, "Symbols"), Some("5"));
	}

	#[test]
	fn cuda_cubin_elf_extracts_cuda_arch_and_sections() {
		let cubin = build_elf64(
			Endian::Little,
			2,   // ET_EXEC
			190, // EM_CUDA
			None,
			&[],
		);
		assert_eq!(sniff_magic(Path::new("kernel.cubin"), &cubin), Some(Kind::Unsupported));
		let sheet = extract(Path::new("kernel.cubin"), &cubin).expect("CUDA ELF cubin parses");
		assert_eq!(sheet.kind.as_deref(), Some("ELF Executable"));
		assert_eq!(row(&sheet, "Architecture"), Some("cuda"));
		assert_eq!(row(&sheet, "Format"), Some("64-bit, little-endian"));
		assert_eq!(row(&sheet, "Type"), Some("Executable"));
		assert!(row(&sheet, "Sections").unwrap().contains(".text"));

		// Relocatable device object (`ET_REL`, `EM_CUDA`) and `EM_AMDGPU`.
		let rel_cubin = build_elf64(Endian::Little, 1, 190, None, &[]);
		let rel_sheet = extract(Path::new("device.cubin"), &rel_cubin).expect("relocatable cubin");
		assert_eq!(rel_sheet.kind.as_deref(), Some("ELF Relocatable object"));
		assert_eq!(row(&rel_sheet, "Architecture"), Some("cuda"));

		let amdgpu = build_elf64(Endian::Little, 3, 224, None, &[]);
		let amd_sheet = extract(Path::new("shader.hsaco"), &amdgpu).expect("AMDGPU ELF");
		assert_eq!(row(&amd_sheet, "Architecture"), Some("amdgpu"));
	}

	#[test]
	fn com_pe_dos_mz_and_raw_dos_com_extract_metadata() {
		// Windows PE `.com` console launcher (e.g. `tern.com`).
		let pe_com = build_pe(true, false, true);
		assert_eq!(sniff_magic(Path::new("tern.com"), &pe_com), Some(Kind::Unsupported));
		let pe_sheet = extract(Path::new("tern.com"), &pe_com).expect("PE .com parses");
		assert_eq!(pe_sheet.kind.as_deref(), Some("PE Executable"));
		assert_eq!(row(&pe_sheet, "Architecture"), Some("x86_64"));
		assert_eq!(row(&pe_sheet, "Format"), Some("PE32+ (64-bit)"));
		assert_eq!(row(&pe_sheet, "Subsystem"), Some("Windows Console"));
		assert_eq!(row(&pe_sheet, "Code signature"), Some("Authenticode (PKCS#7)"));

		// Legacy 16-bit DOS MZ `.com` executable.
		let mut dos_mz = vec![0u8; 64];
		dos_mz[..2].copy_from_slice(b"MZ");
		dos_mz[2..4].copy_from_slice(&64u16.to_le_bytes()); // e_cblp
		dos_mz[4..6].copy_from_slice(&1u16.to_le_bytes()); // e_cp
		dos_mz[6..8].copy_from_slice(&2u16.to_le_bytes()); // e_crlc (2 relocations)
		dos_mz[8..10].copy_from_slice(&2u16.to_le_bytes()); // e_cparhdr (32 bytes)
		dos_mz[20..22].copy_from_slice(&0x0100u16.to_le_bytes()); // e_ip
		dos_mz[22..24].copy_from_slice(&0x0000u16.to_le_bytes()); // e_cs
		assert_eq!(sniff_magic(Path::new("legacy.com"), &dos_mz), Some(Kind::Unsupported));
		let mz_sheet = extract(Path::new("legacy.com"), &dos_mz).expect("DOS MZ .com parses");
		assert_eq!(mz_sheet.kind.as_deref(), Some("DOS Executable"));
		assert_eq!(row(&mz_sheet, "Architecture"), Some("x86 (16-bit)"));
		assert_eq!(row(&mz_sheet, "Format"), Some("DOS MZ"));
		assert_eq!(row(&mz_sheet, "Relocations"), Some("2"));
		assert_eq!(row(&mz_sheet, "Entry point"), Some("0000:0100"));

		// Raw 16-bit DOS `.com` binary (`mov ah, 9; mov dx, 0109h; int 21h;
		// ret`).
		let raw_com = b"\xb4\x09\xba\x09\x01\xcd\x21\xc3Hello$";
		let com_sheet = extract(Path::new("hello.com"), raw_com).expect("raw DOS .com parses");
		assert_eq!(com_sheet.kind.as_deref(), Some("DOS COM Executable"));
		assert_eq!(row(&com_sheet, "Architecture"), Some("x86 (16-bit)"));
		assert_eq!(row(&com_sheet, "Format"), Some("DOS COM (raw 16-bit)"));
		assert_eq!(row(&com_sheet, "Load address"), Some("0x0100"));

		// Plain text with `.com` extension does not false-positive.
		assert_eq!(extract(Path::new("domains.com"), b"example.com\n"), None);
	}

	#[test]
	fn wasm_extracts_sections_imports_exports_functions_and_custom() {
		let mut wasm = b"\0asm\x01\0\0\0".to_vec();
		let push_sec = |out: &mut Vec<u8>, id: u8, payload: &[u8]| {
			out.push(id);
			put_leb128(out, payload.len() as u32);
			out.extend_from_slice(payload);
		};
		let push_name = |out: &mut Vec<u8>, s: &str| {
			put_leb128(out, s.len() as u32);
			out.extend_from_slice(s.as_bytes());
		};

		// Type section (1 type: () -> ())
		push_sec(&mut wasm, 1, &[1, 0x60, 0, 0]);

		// Import section: 2 imports (`env.log` func, `env.mem` memory)
		let mut imp = Vec::new();
		put_leb128(&mut imp, 2);
		push_name(&mut imp, "env");
		push_name(&mut imp, "log");
		imp.push(0x00); // func
		put_leb128(&mut imp, 0);
		push_name(&mut imp, "env");
		push_name(&mut imp, "mem");
		imp.push(0x02); // memory
		imp.push(0x00); // flags: min only
		put_leb128(&mut imp, 1);
		push_sec(&mut wasm, 2, &imp);

		// Function section: 2 defined functions
		push_sec(&mut wasm, 3, &[2, 0, 0]);

		// Export section: 2 exports (`_start`, `add`)
		let mut exp = Vec::new();
		put_leb128(&mut exp, 2);
		push_name(&mut exp, "_start");
		exp.push(0x00);
		put_leb128(&mut exp, 1);
		push_name(&mut exp, "add");
		exp.push(0x00);
		put_leb128(&mut exp, 2);
		push_sec(&mut wasm, 7, &exp);

		// Code section (minimal stub)
		push_sec(&mut wasm, 10, &[2, 2, 0, 0x0b, 2, 0, 0x0b]);

		// Custom section (`producers`)
		let mut custom = Vec::new();
		push_name(&mut custom, "producers");
		custom.push(0);
		push_sec(&mut wasm, 0, &custom);

		let sheet = extract(Path::new("mod.wasm"), &wasm).expect("Wasm parses");
		assert_eq!(sheet.kind.as_deref(), Some("WebAssembly module"));
		assert_eq!(row(&sheet, "Version"), Some("1"));
		assert_eq!(row(&sheet, "Sections"), Some("6 (Type, Import, Function, Export, Code, Custom)"));
		assert_eq!(row(&sheet, "Functions"), Some("3 (2 defined, 1 imported)"));
		assert_eq!(row(&sheet, "Imports"), Some("2 (env.log, env.mem)"));
		assert_eq!(row(&sheet, "Exports"), Some("2 (_start, add)"));
		assert_eq!(row(&sheet, "Custom sections"), Some("1 (producers)"));
	}

	#[test]
	fn truncated_and_corrupt_inputs_never_panic() {
		let samples: &[(&str, &[u8])] = &[
			("empty.elf", b""),
			("short.elf", b"\x7fELF\x02\x01\x01\0"),
			("bad_class.elf", b"\x7fELF\x99\x01\x01\0\0\0\0\0\0\0\0\0"),
			("bad_endian.elf", b"\x7fELF\x02\x99\x01\0\0\0\0\0\0\0\0\0"),
			("short.macho", b"\xcf\xfa\xed\xfe\x0c\0\0\x01"),
			("bad_fat.bin", b"\xca\xfe\xba\xbe\0\0\0\x02\0\0"),
			("zero_fat.bin", b"\xca\xfe\xba\xbe\0\0\0\0"),
			("short.exe", b"MZ\x90\0"),
			("bad_lfanew.exe", &[b'M', b'Z', 0, 0]),
			("short.obj", b"\x64\x86\x03\0\0\0\0\0.text\0\0\0"),
			("short.wasm", b"\0asm\x01\0"),
			("bad_ver.wasm", b"\0asm\x02\0\0\0"),
			("trunc_sec.wasm", b"\0asm\x01\0\0\0\x02\x7f\x01\x03env"),
		];
		for (name, data) in samples {
			let _ = sniff_magic(Path::new(name), data);
			let _ = extract(Path::new(name), data);
		}

		// Crafted ELF with huge section count / offsets pointing past EOF
		let mut bad_elf = vec![0u8; 64];
		bad_elf[..4].copy_from_slice(b"\x7fELF");
		bad_elf[4] = 2;
		bad_elf[5] = 1;
		bad_elf[16..18].copy_from_slice(&2u16.to_le_bytes());
		bad_elf[18..20].copy_from_slice(&62u16.to_le_bytes());
		bad_elf[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
		bad_elf[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
		bad_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
		bad_elf[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
		bad_elf[58..60].copy_from_slice(&64u16.to_le_bytes());
		bad_elf[60..62].copy_from_slice(&u16::MAX.to_le_bytes());
		let sheet = extract(Path::new("crafted.elf"), &bad_elf).expect("header still parses");
		assert_eq!(row(&sheet, "Architecture"), Some("x86_64"));

		// Crafted Mach-O with cmdsize = 0 (must not infinite-loop!)
		let mut bad_macho = vec![0u8; 48];
		bad_macho[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
		bad_macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
		bad_macho[12..16].copy_from_slice(&2u32.to_le_bytes());
		bad_macho[16..20].copy_from_slice(&100u32.to_le_bytes());
		bad_macho[20..24].copy_from_slice(&16u32.to_le_bytes());
		let sheet = extract(Path::new("loop.macho"), &bad_macho).expect("header still parses");
		assert_eq!(row(&sheet, "Architecture"), Some("arm64"));

		// Crafted PE with huge e_lfanew and corrupt DataDirectory RVAs
		let mut bad_pe = vec![0u8; 128];
		bad_pe[..2].copy_from_slice(b"MZ");
		bad_pe[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
		assert_eq!(extract(Path::new("bad.exe"), &bad_pe), None);

		// Crafted Wasm with unbounded LEB128 / truncated section payload
		let bad_wasm = b"\0asm\x01\0\0\0\x02\xff\xff\xff\xff\xff\xff\xff";
		let sheet = extract(Path::new("bad.wasm"), bad_wasm).expect("header still parses");
		assert_eq!(row(&sheet, "Version"), Some("1"));
	}
}
