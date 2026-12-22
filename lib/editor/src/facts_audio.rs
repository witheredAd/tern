//! Audio tag and cover-art fact extraction (`ID3v1`, `ID3v2`, `FLAC`, `Ogg`
//! Vorbis/Opus, `MP4`/`M4A`/`M4B` `ilst`, `WAV`, `AIFF`/`AIFC`, and
//! `WMA`/`ASF`) for [`crate::facts`].
//!
//! All parsers operate synchronously over untrusted byte slices,
//! bounds-checking every read so truncated or corrupt inputs never panic.

use std::{borrow::Cow, path::Path, sync::Arc};

use stencil_code::Kind;

use crate::facts::{FactProvider, FactRow, FactSheet};

/// Maximum bytes scanned from audio start when looking for an MPEG frame sync.
const MPEG_SCAN_MAX: usize = 8 * 1024;
/// Maximum reassembled Ogg packet size (16 MiB) to guard against hostile files.
const OGG_MAX_PACKET: usize = 16 * 1024 * 1024;
/// Maximum Ogg pages scanned while collecting identification and comment
/// headers.
const OGG_MAX_HEADER_PAGES: usize = 2048;
/// Maximum comment entries parsed from a Vorbis comment block.
const VORBIS_MAX_COMMENTS: u32 = 4096;
/// Maximum ASF header child objects walked.
const ASF_MAX_OBJECTS: usize = 1024;
/// Maximum ASF Extended Content Description descriptors parsed.
const ASF_MAX_DESCRIPTORS: usize = 1024;
/// Maximum ASF Header Extension recursion depth.
const ASF_MAX_DEPTH: usize = 4;

/// ASF Header Object GUID (`75B22630-668E-11CF-A6D9-00AA0062CE6C`).
const ASF_HEADER_GUID: [u8; 16] =
	[0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c];
/// ASF File Properties Object GUID (`8CABDCA1-A947-11CF-8EE4-00C00C205365`).
const ASF_FILE_PROPS_GUID: [u8; 16] =
	[0xa1, 0xdc, 0xab, 0x8c, 0x47, 0xa9, 0xcf, 0x11, 0x8e, 0xe4, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65];
/// ASF Stream Properties Object GUID (`B7DC0791-A9B7-11CF-8EE6-00C00C205365`).
const ASF_STREAM_PROPS_GUID: [u8; 16] =
	[0x91, 0x07, 0xdc, 0xb7, 0xb7, 0xa9, 0xcf, 0x11, 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65];
/// ASF Header Extension Object GUID (`5FBF03B5-A92E-11CF-8EE3-00C00C205365`).
const ASF_HEADER_EXT_GUID: [u8; 16] =
	[0xb5, 0x03, 0xbf, 0x5f, 0x2e, 0xa9, 0xcf, 0x11, 0x8e, 0xe3, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65];
/// ASF Content Description Object GUID
/// (`75B22633-668E-11CF-A6D9-00AA0062CE6C`).
const ASF_CONTENT_DESC_GUID: [u8; 16] =
	[0x33, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c];
/// ASF Extended Content Description Object GUID
/// (`D2D0A440-E307-11D2-97F0-00A0C95EA850`).
const ASF_EXT_CONTENT_DESC_GUID: [u8; 16] =
	[0x40, 0xa4, 0xd0, 0xd2, 0x07, 0xe3, 0xd2, 0x11, 0x97, 0xf0, 0x00, 0xa0, 0xc9, 0x5e, 0xa8, 0x50];
/// ASF Video Media Stream Type GUID (`BC19EFC0-5B4D-11CF-A8FD-00805F5C442B`).
const ASF_VIDEO_MEDIA_GUID: [u8; 16] =
	[0xc0, 0xef, 0x19, 0xbc, 0x4d, 0x5b, 0xcf, 0x11, 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b];
/// ASF Audio Media Stream Type GUID (`F8699E40-5B4D-11CF-A8FD-00805F5C442B`).
const ASF_AUDIO_MEDIA_GUID: [u8; 16] =
	[0x40, 0x9e, 0x69, 0xf8, 0x4d, 0x5b, 0xcf, 0x11, 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b];

/// Standard `ID3v1` + Winamp 1.91 genre table (indices `0..=125`).
const ID3V1_GENRES: &[&str] = &[
	"Blues",
	"Classic Rock",
	"Country",
	"Dance",
	"Disco",
	"Funk",
	"Grunge",
	"Hip-Hop",
	"Jazz",
	"Metal",
	"New Age",
	"Oldies",
	"Other",
	"Pop",
	"R&B",
	"Rap",
	"Reggae",
	"Rock",
	"Techno",
	"Industrial",
	"Alternative",
	"Ska",
	"Death Metal",
	"Pranks",
	"Soundtrack",
	"Euro-Techno",
	"Ambient",
	"Trip-Hop",
	"Vocal",
	"Jazz+Funk",
	"Fusion",
	"Trance",
	"Classical",
	"Instrumental",
	"Acid",
	"House",
	"Game",
	"Sound Clip",
	"Gospel",
	"Noise",
	"AlternRock",
	"Bass",
	"Soul",
	"Punk",
	"Space",
	"Meditative",
	"Instrumental Pop",
	"Instrumental Rock",
	"Ethnic",
	"Gothic",
	"Darkwave",
	"Techno-Industrial",
	"Electronic",
	"Pop-Folk",
	"Eurodance",
	"Dream",
	"Southern Rock",
	"Comedy",
	"Cult",
	"Gangsta",
	"Top 40",
	"Christian Rap",
	"Pop/Funk",
	"Jungle",
	"Native American",
	"Cabaret",
	"New Wave",
	"Psychedelic",
	"Rave",
	"Showtunes",
	"Trailer",
	"Lo-Fi",
	"Tribal",
	"Acid Punk",
	"Acid Jazz",
	"Polka",
	"Retro",
	"Musical",
	"Rock & Roll",
	"Hard Rock",
	"Folk",
	"Folk-Rock",
	"National Folk",
	"Swing",
	"Fast Fusion",
	"Bebob",
	"Latin",
	"Revival",
	"Celtic",
	"Bluegrass",
	"Avantgarde",
	"Gothic Rock",
	"Progressive Rock",
	"Psychedelic Rock",
	"Symphonic Rock",
	"Slow Rock",
	"Big Band",
	"Chorus",
	"Easy Listening",
	"Acoustic",
	"Humour",
	"Speech",
	"Chanson",
	"Opera",
	"Chamber Music",
	"Sonata",
	"Symphony",
	"Booty Bass",
	"Primus",
	"Porn Groove",
	"Satire",
	"Slow Jam",
	"Club",
	"Tango",
	"Samba",
	"Folklore",
	"Ballad",
	"Power Ballad",
	"Rhythmic Soul",
	"Freestyle",
	"Duet",
	"Punk Rock",
	"Drum Solo",
	"A cappella",
	"Euro-House",
	"Dance Hall",
];

/// Registered [`FactProvider`] for audio tags and cover art.
pub const PROVIDER: FactProvider = FactProvider { name: "audio", extract };

/// Sniffs unambiguous audio container/tag magic numbers for [`crate::sniff`]:
/// - `fLaC` (`FLAC`) -> [`Kind::Audio`]
/// - `OggS` (`Ogg` Vorbis / Opus) -> [`Kind::Audio`]
/// - `ID3` (`ID3v2.2`..=`ID3v2.4`) -> [`Kind::Audio`]
/// - `FORM....AIFF` / `FORM....AIFC` (`AIFF`) -> [`Kind::Audio`]
/// - `caff\x00\x01` (Core Audio Format) -> [`Kind::Audio`]
/// - MPEG audio frame sync (`FF FB`/`FF F3`/`FF F2`/`FF FA`) -> [`Kind::Audio`]
pub fn sniff_magic(_path: &Path, head: &[u8]) -> Option<Kind> {
	if head.starts_with(b"fLaC") || head.starts_with(b"OggS") {
		return Some(Kind::Audio);
	}
	if head.starts_with(b"ID3")
		&& head.get(3).is_some_and(|&v| matches!(v, 2..=4))
		&& head.get(4).is_some_and(|&r| r != 0xff)
	{
		return Some(Kind::Audio);
	}
	if head.len() >= 12 && &head[..4] == b"FORM" && matches!(&head[8..12], b"AIFF" | b"AIFC") {
		return Some(Kind::Audio);
	}
	if head.len() >= 8 && &head[..4] == b"caff" && head[4] == 0 && head[5] == 1 {
		return Some(Kind::Audio);
	}
	if head.len() >= 4
		&& head[0] == 0xff
		&& matches!(head[1], 0xfb | 0xf3 | 0xf2 | 0xfa)
		&& (head[2] & 0xf0) != 0xf0
		&& (head[2] & 0x0c) != 0x0c
	{
		return Some(Kind::Audio);
	}
	None
}

/// Extracted audio metadata before formatting into a [`FactSheet`].
#[derive(Default)]
struct AudioMeta {
	format:          Option<&'static str>,
	codec:           Option<String>,
	title:           Option<String>,
	artist:          Option<String>,
	album_artist:    Option<String>,
	album:           Option<String>,
	date:            Option<String>,
	track:           Option<String>,
	genre:           Option<String>,
	comment:         Option<String>,
	copyright:       Option<String>,
	duration_secs:   Option<f64>,
	bitrate_kbps:    Option<u32>,
	sample_rate_hz:  Option<u32>,
	channels:        Option<String>,
	bits_per_sample: Option<u16>,
	cover:           Option<Arc<[u8]>>,
}

impl AudioMeta {
	/// Merges any missing fields from `fallback` into `self`.
	fn merge_fallback(&mut self, fallback: Self) {
		if self.title.is_none() {
			self.title = fallback.title;
		}
		if self.artist.is_none() {
			self.artist = fallback.artist;
		}
		if self.album_artist.is_none() {
			self.album_artist = fallback.album_artist;
		}
		if self.album.is_none() {
			self.album = fallback.album;
		}
		if self.date.is_none() {
			self.date = fallback.date;
		}
		if self.track.is_none() {
			self.track = fallback.track;
		}
		if self.genre.is_none() {
			self.genre = fallback.genre;
		}
		if self.comment.is_none() {
			self.comment = fallback.comment;
		}
		if self.copyright.is_none() {
			self.copyright = fallback.copyright;
		}
		if self.cover.is_none() {
			self.cover = fallback.cover;
		}
	}

	/// Converts the collected audio metadata into a [`FactSheet`].
	fn into_fact_sheet(self) -> Option<FactSheet> {
		let mut rows = Vec::new();
		if let Some(title) = self.title {
			rows.push(FactRow { label: String::from("Title"), value: title });
		}
		let shown_artist = self.artist.or_else(|| self.album_artist.clone());
		if let Some(artist) = &shown_artist {
			rows.push(FactRow { label: String::from("Artist"), value: artist.clone() });
		}
		if let Some(album_artist) = self.album_artist
			&& shown_artist.as_deref() != Some(album_artist.as_str())
		{
			rows.push(FactRow { label: String::from("Album artist"), value: album_artist });
		}
		if let Some(album) = self.album {
			rows.push(FactRow { label: String::from("Album"), value: album });
		}
		if let Some(date) = self.date {
			rows.push(FactRow { label: String::from("Date"), value: date });
		}
		if let Some(track) = self.track {
			rows.push(FactRow { label: String::from("Track"), value: track });
		}
		if let Some(genre) = self.genre {
			rows.push(FactRow { label: String::from("Genre"), value: genre });
		}
		if let Some(secs) = self.duration_secs
			&& secs.is_finite()
			&& secs >= 0.0
		{
			rows.push(FactRow { label: String::from("Duration"), value: format_duration(secs) });
		}
		if let Some(codec) = self.codec {
			rows.push(FactRow { label: String::from("Codec"), value: codec });
		}
		if let Some(kbps) = self.bitrate_kbps
			&& kbps > 0
		{
			rows.push(FactRow { label: String::from("Bitrate"), value: format!("{kbps} kbps") });
		}
		if let Some(hz) = self.sample_rate_hz
			&& hz > 0
		{
			rows.push(FactRow { label: String::from("Sample rate"), value: format_sample_rate(hz) });
		}
		if let Some(bits) = self.bits_per_sample
			&& bits > 0
		{
			rows.push(FactRow { label: String::from("Bit depth"), value: format!("{bits}-bit") });
		}
		if let Some(channels) = self.channels {
			rows.push(FactRow { label: String::from("Channels"), value: channels });
		}
		if let Some(comment) = self.comment {
			rows.push(FactRow { label: String::from("Comment"), value: comment });
		}
		if let Some(copyright) = self.copyright {
			rows.push(FactRow { label: String::from("Copyright"), value: copyright });
		}
		if rows.is_empty() && self.cover.is_none() && self.format.is_none() {
			return None;
		}
		Some(FactSheet {
			kind: self.format.map(String::from),
			rows,
			cover: self.cover,
			..FactSheet::default()
		})
	}
}

/// Extracts audio metadata and cover art from `bytes` at `path`.
pub fn extract(path: &Path, bytes: &[u8]) -> Option<FactSheet> {
	if bytes.is_empty() {
		return None;
	}
	if bytes.starts_with(b"fLaC") {
		return parse_flac(bytes, 0, None);
	}
	if bytes.starts_with(b"OggS") {
		return parse_ogg(bytes);
	}
	if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
		return parse_wav(bytes);
	}
	if bytes.len() >= 12 && &bytes[..4] == b"FORM" && matches!(&bytes[8..12], b"AIFF" | b"AIFC") {
		return parse_aiff(bytes);
	}
	if bytes.len() >= 30 && bytes[..16] == ASF_HEADER_GUID {
		return parse_asf_audio(path, bytes);
	}
	if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
		return parse_mp4_audio(path, bytes);
	}
	if is_id3v2_header(bytes) {
		if let Some(after) = id3v2_total_len(bytes)
			&& bytes.get(after..after.saturating_add(4)) == Some(b"fLaC".as_slice())
		{
			let mut id3_fallback = AudioMeta::default();
			let mut cover_is_front = false;
			parse_id3v2(bytes, &mut id3_fallback, &mut cover_is_front);
			return parse_flac(bytes, after, Some(id3_fallback));
		}
		return parse_mp3(bytes);
	}
	if has_id3v1_tail(bytes) && is_plausible_id3v1(path, bytes) {
		return parse_mp3(bytes);
	}
	if is_mpeg_audio_ext(path) && find_mpeg_frame(bytes, 0, bytes.len()).is_some() {
		return parse_mp3(bytes);
	}
	None
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/// Formats a duration in seconds as `M:SS` or `H:MM:SS`.
fn format_duration(secs: f64) -> String {
	let total = secs.round() as u64;
	let hours = total / 3600;
	let mins = (total % 3600) / 60;
	let rem = total % 60;
	if hours > 0 {
		format!("{hours}:{mins:02}:{rem:02}")
	} else {
		format!("{mins}:{rem:02}")
	}
}

/// Formats a sample rate in Hz as `44.1 kHz`, `48 kHz`, or `{hz} Hz`.
fn format_sample_rate(hz: u32) -> String {
	if hz < 1000 {
		return format!("{hz} Hz");
	}
	let whole = hz / 1000;
	let rem = hz % 1000;
	if rem == 0 {
		format!("{whole} kHz")
	} else if rem.is_multiple_of(100) {
		format!("{whole}.{} kHz", rem / 100)
	} else if rem.is_multiple_of(10) {
		format!("{whole}.{:02} kHz", rem / 10)
	} else {
		format!("{whole}.{rem:03} kHz")
	}
}

/// Formats a numeric channel count (`1` -> `"Mono"`, `2` -> `"Stereo"`).
fn format_channels(count: u16) -> String {
	match count {
		1 => String::from("Mono"),
		2 => String::from("Stereo"),
		n => format!("{n} channels"),
	}
}

/// Returns the lowercased file extension of `path`, if ASCII UTF-8.
fn extension(path: &Path) -> Option<String> {
	path.extension()?.to_str().map(str::to_ascii_lowercase)
}

/// Whether `path` carries an MPEG Layer I/II/III audio extension.
fn is_mpeg_audio_ext(path: &Path) -> bool {
	matches!(extension(path).as_deref(), Some("mp3" | "mp2" | "mp1"))
}

/// Trims trailing NULs and surrounding whitespace, returning `None` if empty.
fn clean_text(raw: &str) -> Option<String> {
	let trimmed = raw.trim_end_matches('\0').trim();
	if trimmed.is_empty() {
		return None;
	}
	if trimmed.contains('\0') {
		let joined: Vec<&str> = trimmed
			.split('\0')
			.map(str::trim)
			.filter(|s| !s.is_empty())
			.collect();
		if joined.is_empty() {
			None
		} else {
			Some(joined.join(", "))
		}
	} else {
		Some(trimmed.to_owned())
	}
}

/// Decodes `ISO-8859-1` (Latin-1) bytes into a `String`.
fn decode_latin1(bytes: &[u8]) -> String {
	bytes.iter().map(|&b| char::from(b)).collect()
}

/// Decodes UTF-16 bytes in big-endian (`be == true`) or little-endian order.
fn decode_utf16(bytes: &[u8], be: bool) -> String {
	let units = bytes.as_chunks::<2>().0.iter().map(|&c| {
		if be {
			u16::from_be_bytes(c)
		} else {
			u16::from_le_bytes(c)
		}
	});
	char::decode_utf16(units)
		.map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
		.collect()
}

/// Decodes UTF-16 with optional BOM (defaults to little-endian when absent).
fn decode_utf16_bom(bytes: &[u8]) -> String {
	match bytes {
		[0xfe, 0xff, rest @ ..] => decode_utf16(rest, true),
		[0xff, 0xfe, rest @ ..] => decode_utf16(rest, false),
		_ => decode_utf16(bytes, false),
	}
}

/// Decodes UTF-8 when valid, falling back to `ISO-8859-1`.
fn decode_utf8_or_latin1(bytes: &[u8]) -> String {
	std::str::from_utf8(bytes).map_or_else(|_| decode_latin1(bytes), str::to_owned)
}

// ---------------------------------------------------------------------------
// Little/big-endian safe readers
// ---------------------------------------------------------------------------

/// Reads a big-endian `u32` from `data` at `*pos` and advances `*pos` by 4.
fn read_be_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
	let end = pos.checked_add(4)?;
	let slice = data.get(*pos..end)?;
	*pos = end;
	Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Reads a little-endian `u16` from `data` at `*pos` and advances `*pos` by 2.
fn read_le_u16(data: &[u8], pos: &mut usize) -> Option<u16> {
	let end = pos.checked_add(2)?;
	let slice = data.get(*pos..end)?;
	*pos = end;
	Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// Reads a little-endian `u32` from `data` at `*pos` and advances `*pos` by 4.
fn read_le_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
	let end = pos.checked_add(4)?;
	let slice = data.get(*pos..end)?;
	*pos = end;
	Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Reads a little-endian `u64` from `data` at `*pos` and advances `*pos` by 8.
fn read_le_u64(data: &[u8], pos: &mut usize) -> Option<u64> {
	let end = pos.checked_add(8)?;
	let slice = data.get(*pos..end)?;
	*pos = end;
	Some(u64::from_le_bytes([
		slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
	]))
}

/// Reads `len` bytes from `data` at `*pos` and advances `*pos` by `len`.
fn read_slice<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
	let end = pos.checked_add(len)?;
	let slice = data.get(*pos..end)?;
	*pos = end;
	Some(slice)
}

/// Decodes a 4-byte `ID3v2` synchsafe integer (each byte has bit 7 cleared).
const fn synchsafe_u32(b: [u8; 4]) -> Option<u32> {
	if (b[0] | b[1] | b[2] | b[3]) & 0x80 != 0 {
		return None;
	}
	Some(((b[0] as u32) << 21) | ((b[1] as u32) << 14) | ((b[2] as u32) << 7) | (b[3] as u32))
}

/// Decodes an `ID3v1` numeric genre index (`0..=125`).
fn lookup_id3_genre(index: usize) -> Option<String> {
	ID3V1_GENRES.get(index).map(|&g| g.to_owned())
}

/// Resolves an `ID3v2` `TCON`/`TCO` genre string such as `"(17)"`, `"17"`,
/// `"(17)Classic Rock"`, `"(RX)"`, or plain text.
fn decode_id3_genre(raw: &str) -> Option<String> {
	let trimmed = clean_text(raw)?;
	if let Ok(idx) = trimmed.parse::<usize>() {
		return Some(lookup_id3_genre(idx).unwrap_or(trimmed));
	}
	if let Some(escaped) = trimmed.strip_prefix("((") {
		return clean_text(&format!("({escaped}"));
	}
	if let Some(after_open) = trimmed.strip_prefix('(')
		&& let Some(close) = after_open.find(')')
	{
		let code = &after_open[..close];
		let rest = after_open[close + 1..].trim();
		if !rest.is_empty() && !rest.starts_with('(') {
			return Some(rest.to_owned());
		}
		if code == "RX" {
			return Some(String::from("Remix"));
		}
		if code == "CR" {
			return Some(String::from("Cover"));
		}
		if let Ok(idx) = code.parse::<usize>()
			&& let Some(name) = lookup_id3_genre(idx)
		{
			return Some(name);
		}
	}
	Some(trimmed)
}

// ---------------------------------------------------------------------------
// ID3v2 + ID3v1 + MPEG audio frame header (MP3)
// ---------------------------------------------------------------------------

/// Whether `bytes` begins with a valid 10-byte `ID3v2` header (`v2.2..=v2.4`).
const fn is_id3v2_header(bytes: &[u8]) -> bool {
	bytes.len() >= 10
		&& bytes[0] == b'I'
		&& bytes[1] == b'D'
		&& bytes[2] == b'3'
		&& matches!(bytes[3], 2..=4)
		&& bytes[4] != 0xff
		&& bytes[6] < 0x80
		&& bytes[7] < 0x80
		&& bytes[8] < 0x80
		&& bytes[9] < 0x80
}

/// Total byte span occupied by an `ID3v2` tag at the start of `bytes`
/// (including header and optional `v2.4` footer).
const fn id3v2_total_len(bytes: &[u8]) -> Option<usize> {
	if !is_id3v2_header(bytes) {
		return None;
	}
	let Some(size) = synchsafe_u32([bytes[6], bytes[7], bytes[8], bytes[9]]) else {
		return None;
	};
	let footer: usize = if bytes[3] == 4 && (bytes[5] & 0x10) != 0 {
		10
	} else {
		0
	};
	Some(10usize.saturating_add(size as usize).saturating_add(footer))
}

/// Whether `bytes` ends with a 128-byte `ID3v1` `TAG` block.
fn has_id3v1_tail(bytes: &[u8]) -> bool {
	bytes.len() >= 128 && &bytes[bytes.len() - 128..bytes.len() - 125] == b"TAG"
}

/// Heuristic guarding `ID3v1`-only matching so random binary files with `"TAG"`
/// at `len - 128` do not false-positive.
fn is_plausible_id3v1(path: &Path, bytes: &[u8]) -> bool {
	if is_mpeg_audio_ext(path) {
		return true;
	}
	let audio_end = bytes.len().saturating_sub(128);
	if find_mpeg_frame(bytes, 0, audio_end).is_some() {
		return true;
	}
	let tag = &bytes[audio_end..];
	let field_ok = |slice: &[u8]| {
		let trimmed = slice
			.iter()
			.take_while(|&&b| b != 0)
			.copied()
			.collect::<Vec<_>>();
		!trimmed.is_empty() && trimmed.iter().all(|&b| b >= 0x20)
	};
	field_ok(&tag[3..33]) || field_ok(&tag[33..63]) || field_ok(&tag[63..93])
}

/// Reverses `ID3v2` unsynchronization (`0xff 0x00` -> `0xff`).
fn undo_unsync(data: &[u8]) -> Vec<u8> {
	let mut out = Vec::with_capacity(data.len());
	let mut i = 0;
	while i < data.len() {
		out.push(data[i]);
		if data[i] == 0xff && data.get(i + 1) == Some(&0x00) {
			i += 2;
		} else {
			i += 1;
		}
	}
	out
}

/// Decodes an `ID3v2` text string given its encoding byte (`0..=3`).
fn decode_id3_text(encoding: u8, bytes: &[u8]) -> Option<String> {
	let decoded = match encoding {
		0 => decode_latin1(bytes),
		1 => decode_utf16_bom(bytes),
		2 => decode_utf16(bytes, true),
		3 => String::from_utf8_lossy(bytes).into_owned(),
		_ => return None,
	};
	clean_text(&decoded)
}

/// Splits a NUL-terminated string in `encoding` into `(before_nul, after_nul)`.
fn split_id3_nul(encoding: u8, data: &[u8]) -> Option<(&[u8], &[u8])> {
	match encoding {
		0 | 3 => {
			let nul = data.iter().position(|&b| b == 0)?;
			Some((&data[..nul], &data[nul + 1..]))
		},
		1 | 2 => {
			let mut i = 0;
			while i + 1 < data.len() {
				if data[i] == 0 && data[i + 1] == 0 {
					return Some((&data[..i], &data[i + 2..]));
				}
				i += 2;
			}
			None
		},
		_ => None,
	}
}

/// Parses an `ID3v2` (`v2.2`, `v2.3`, or `v2.4`) tag at the start of `bytes`
/// into `meta`, returning the byte offset immediately after the tag.
fn parse_id3v2(bytes: &[u8], meta: &mut AudioMeta, cover_is_front: &mut bool) -> Option<usize> {
	if !is_id3v2_header(bytes) {
		return None;
	}
	let major = bytes[3];
	let flags = bytes[5];
	let tag_size = synchsafe_u32([bytes[6], bytes[7], bytes[8], bytes[9]])? as usize;
	let unsync_tag = (flags & 0x80) != 0;
	let has_ext = major >= 3 && (flags & 0x40) != 0;
	let footer = if major == 4 && (flags & 0x10) != 0 {
		10
	} else {
		0
	};
	let raw_end = 10usize.saturating_add(tag_size).min(bytes.len());
	let raw_body = &bytes[10..raw_end];

	let body: Cow<'_, [u8]> = if unsync_tag && major < 4 {
		Cow::Owned(undo_unsync(raw_body))
	} else {
		Cow::Borrowed(raw_body)
	};

	let mut pos = 0usize;
	if has_ext && body.len() >= 4 {
		let ext_skip = if major == 4 {
			synchsafe_u32([body[0], body[1], body[2], body[3]]).map(|s| s as usize)
		} else {
			let sz = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
			Some(4usize.saturating_add(sz))
		};
		if let Some(skip) = ext_skip
			&& skip <= body.len()
		{
			pos = skip;
		} else {
			return Some(10usize.saturating_add(tag_size).saturating_add(footer));
		}
	}

	if major == 2 {
		while pos + 6 <= body.len() {
			if body[pos] == 0 {
				break;
			}
			let id = &body[pos..pos + 3];
			if !id
				.iter()
				.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
			{
				break;
			}
			let frame_size = ((body[pos + 3] as usize) << 16)
				| ((body[pos + 4] as usize) << 8)
				| (body[pos + 5] as usize);
			pos += 6;
			let Some(frame_end) = pos.checked_add(frame_size) else {
				break;
			};
			if frame_end > body.len() {
				break;
			}
			let payload = &body[pos..frame_end];
			pos = frame_end;
			apply_id3v22_frame(id, payload, meta, cover_is_front);
		}
	} else {
		while pos + 10 <= body.len() {
			if body[pos] == 0 {
				break;
			}
			let id = &body[pos..pos + 4];
			if !id
				.iter()
				.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
			{
				break;
			}
			let size_bytes = [body[pos + 4], body[pos + 5], body[pos + 6], body[pos + 7]];
			let frame_size = if major == 4 {
				let Some(sz) = synchsafe_u32(size_bytes) else {
					break;
				};
				sz as usize
			} else {
				u32::from_be_bytes(size_bytes) as usize
			};
			let flags_lo = body[pos + 9];
			pos += 10;
			if frame_size == 0 {
				continue;
			}
			let Some(frame_end) = pos.checked_add(frame_size) else {
				break;
			};
			if frame_end > body.len() {
				break;
			}
			let mut payload = &body[pos..frame_end];
			pos = frame_end;

			let frame_unsync = if major == 4 {
				// Skip compressed or encrypted frames.
				if (flags_lo & 0x0c) != 0 {
					continue;
				}
				if (flags_lo & 0x40) != 0 {
					let Some(rest) = payload.get(1..) else {
						continue;
					};
					payload = rest;
				}
				if (flags_lo & 0x01) != 0 {
					let Some(rest) = payload.get(4..) else {
						continue;
					};
					payload = rest;
				}
				unsync_tag || (flags_lo & 0x02) != 0
			} else {
				if (flags_lo & 0xc0) != 0 {
					continue;
				}
				if (flags_lo & 0x20) != 0 {
					let Some(rest) = payload.get(1..) else {
						continue;
					};
					payload = rest;
				}
				false
			};

			let owned: Cow<'_, [u8]> = if frame_unsync {
				Cow::Owned(undo_unsync(payload))
			} else {
				Cow::Borrowed(payload)
			};
			apply_id3v23_frame(id, &owned, meta, cover_is_front);
		}
	}

	Some(10usize.saturating_add(tag_size).saturating_add(footer))
}

/// Applies one `ID3v2.2` 3-character frame to `meta`.
fn apply_id3v22_frame(id: &[u8], payload: &[u8], meta: &mut AudioMeta, cover_is_front: &mut bool) {
	if payload.is_empty() {
		return;
	}
	let enc = payload[0];
	let rest = &payload[1..];
	match id {
		b"TT2" => {
			if meta.title.is_none() {
				meta.title = decode_id3_text(enc, rest);
			}
		},
		b"TP1" => {
			if meta.artist.is_none() {
				meta.artist = decode_id3_text(enc, rest);
			}
		},
		b"TP2" => {
			if meta.album_artist.is_none() {
				meta.album_artist = decode_id3_text(enc, rest);
			}
		},
		b"TAL" => {
			if meta.album.is_none() {
				meta.album = decode_id3_text(enc, rest);
			}
		},
		b"TYE" => {
			if meta.date.is_none() {
				meta.date = decode_id3_text(enc, rest);
			}
		},
		b"TRK" => {
			if meta.track.is_none() {
				meta.track = decode_id3_text(enc, rest);
			}
		},
		b"TCO" => {
			if meta.genre.is_none()
				&& let Some(raw) = decode_id3_text(enc, rest)
			{
				meta.genre = decode_id3_genre(&raw);
			}
		},
		b"COM" => {
			if meta.comment.is_none()
				&& let Some(after_lang) = rest.get(3..)
				&& let Some((_, text)) = split_id3_nul(enc, after_lang)
			{
				meta.comment = decode_id3_text(enc, text);
			}
		},
		b"PIC" if rest.len() >= 5 => {
			let fmt = &rest[..3];
			if fmt == b"-->" {
				return;
			}
			let pic_type = rest[3];
			if let Some((_, img)) = split_id3_nul(enc, &rest[4..]) {
				store_cover(meta, cover_is_front, pic_type == 3, img);
			}
		},
		_ => {},
	}
}

/// Applies one `ID3v2.3`/`ID3v2.4` 4-character frame to `meta`.
fn apply_id3v23_frame(id: &[u8], payload: &[u8], meta: &mut AudioMeta, cover_is_front: &mut bool) {
	if payload.is_empty() {
		return;
	}
	let enc = payload[0];
	let rest = &payload[1..];
	match id {
		b"TIT2" => {
			if meta.title.is_none() {
				meta.title = decode_id3_text(enc, rest);
			}
		},
		b"TPE1" => {
			if meta.artist.is_none() {
				meta.artist = decode_id3_text(enc, rest);
			}
		},
		b"TPE2" => {
			if meta.album_artist.is_none() {
				meta.album_artist = decode_id3_text(enc, rest);
			}
		},
		b"TALB" => {
			if meta.album.is_none() {
				meta.album = decode_id3_text(enc, rest);
			}
		},
		b"TDRC" => {
			if let Some(date) = decode_id3_text(enc, rest) {
				meta.date = Some(date);
			}
		},
		b"TYER" => {
			if meta.date.is_none() {
				meta.date = decode_id3_text(enc, rest);
			}
		},
		b"TRCK" => {
			if meta.track.is_none() {
				meta.track = decode_id3_text(enc, rest);
			}
		},
		b"TCON" => {
			if meta.genre.is_none()
				&& let Some(raw) = decode_id3_text(enc, rest)
			{
				meta.genre = decode_id3_genre(&raw);
			}
		},
		b"COMM" => {
			if meta.comment.is_none()
				&& let Some(after_lang) = rest.get(3..)
				&& let Some((_, text)) = split_id3_nul(enc, after_lang)
			{
				meta.comment = decode_id3_text(enc, text);
			}
		},
		b"APIC" => {
			let Some((mime, after_mime)) = split_id3_nul(0, rest) else {
				return;
			};
			if mime == b"-->" || after_mime.is_empty() {
				return;
			}
			let pic_type = after_mime[0];
			if let Some((_, img)) = split_id3_nul(enc, &after_mime[1..]) {
				store_cover(meta, cover_is_front, pic_type == 3, img);
			}
		},
		_ => {},
	}
}

/// Stores `img` as cover art, preferring front cover (`is_front`) over others.
fn store_cover(meta: &mut AudioMeta, cover_is_front: &mut bool, is_front: bool, img: &[u8]) {
	if !img.is_empty() && (meta.cover.is_none() || (is_front && !*cover_is_front)) {
		meta.cover = Some(Arc::from(img));
		*cover_is_front = is_front;
	}
}

/// Parses a trailing 128-byte `ID3v1`/`ID3v1.1` tag into [`AudioMeta`].
fn parse_id3v1(bytes: &[u8]) -> Option<AudioMeta> {
	if !has_id3v1_tail(bytes) {
		return None;
	}
	let tag = &bytes[bytes.len() - 128..];
	let field = |slice: &[u8]| clean_text(&decode_latin1(slice));
	let mut meta = AudioMeta {
		title: field(&tag[3..33]),
		artist: field(&tag[33..63]),
		album: field(&tag[63..93]),
		date: field(&tag[93..97]),
		genre: lookup_id3_genre(usize::from(tag[127])),
		..AudioMeta::default()
	};
	if tag[125] == 0 && tag[126] != 0 {
		meta.comment = field(&tag[97..125]);
		meta.track = Some(tag[126].to_string());
	} else {
		meta.comment = field(&tag[97..127]);
	}
	Some(meta)
}

/// Parsed fields of a single MPEG audio frame header.
#[derive(Clone, Copy)]
struct MpegFrame {
	version:           u8,
	layer:             u8,
	bitrate_kbps:      u32,
	sample_rate_hz:    u32,
	samples_per_frame: u32,
	frame_len:         usize,
	channel_mode:      &'static str,
	is_mono:           bool,
}

/// Decodes an MPEG audio bitrate (kbps) from version, layer and bitrate index.
const fn mpeg_bitrate(version: u8, layer: u8, idx: usize) -> Option<u32> {
	const V1_L1: [u32; 15] = [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448];
	const V1_L2: [u32; 15] = [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384];
	const V1_L3: [u32; 15] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
	const V2_L1: [u32; 15] = [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256];
	const V2_L23: [u32; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];

	if idx == 0 || idx >= 15 {
		return None;
	}
	let kbps = match (version, layer) {
		(3, 3) => V1_L1[idx],
		(3, 2) => V1_L2[idx],
		(3, 1) => V1_L3[idx],
		(0 | 2, 3) => V2_L1[idx],
		(0 | 2, 1 | 2) => V2_L23[idx],
		_ => return None,
	};
	Some(kbps)
}

/// Decodes an MPEG audio sample rate (Hz) from version and sample-rate index.
const fn mpeg_sample_rate(version: u8, idx: usize) -> Option<u32> {
	const V1: [u32; 3] = [44_100, 48_000, 32_000];
	const V2: [u32; 3] = [22_050, 24_000, 16_000];
	const V25: [u32; 3] = [11_025, 12_000, 8_000];

	if idx >= 3 {
		return None;
	}
	match version {
		3 => Some(V1[idx]),
		2 => Some(V2[idx]),
		0 => Some(V25[idx]),
		_ => None,
	}
}

/// Human-readable MPEG codec name (`"MPEG-1 Layer III"`, etc.).
const fn mpeg_codec_name(version: u8, layer: u8) -> &'static str {
	match (version, layer) {
		(3, 3) => "MPEG-1 Layer I",
		(3, 2) => "MPEG-1 Layer II",
		(3, 1) => "MPEG-1 Layer III",
		(2, 3) => "MPEG-2 Layer I",
		(2, 2) => "MPEG-2 Layer II",
		(2, 1) => "MPEG-2 Layer III",
		(0, 3) => "MPEG-2.5 Layer I",
		(0, 2) => "MPEG-2.5 Layer II",
		_ => "MPEG-2.5 Layer III",
	}
}

/// Parses a 4-byte MPEG audio frame header.
const fn parse_mpeg_header(hdr: [u8; 4]) -> Option<MpegFrame> {
	if hdr[0] != 0xff || (hdr[1] & 0xe0) != 0xe0 {
		return None;
	}
	let version = (hdr[1] >> 3) & 0x03;
	let layer = (hdr[1] >> 1) & 0x03;
	if version == 1 || layer == 0 {
		return None;
	}
	let bitrate_idx = ((hdr[2] >> 4) & 0x0f) as usize;
	let sr_idx = ((hdr[2] >> 2) & 0x03) as usize;
	let padding = ((hdr[2] >> 1) & 0x01) as u32;
	let Some(bitrate_kbps) = mpeg_bitrate(version, layer, bitrate_idx) else {
		return None;
	};
	let Some(sample_rate_hz) = mpeg_sample_rate(version, sr_idx) else {
		return None;
	};
	let samples_per_frame = match (version, layer) {
		(_, 3) => 384,
		(3, _) | (_, 2) => 1152,
		_ => 576,
	};
	let bitrate_bps = bitrate_kbps * 1000;
	let frame_len = if layer == 3 {
		((12 * bitrate_bps / sample_rate_hz + padding) * 4) as usize
	} else {
		((samples_per_frame / 8) * bitrate_bps / sample_rate_hz + padding) as usize
	};
	if frame_len < 4 {
		return None;
	}
	let mode = (hdr[3] >> 6) & 0x03;
	let channel_mode = match mode {
		0 => "Stereo",
		1 => "Joint Stereo",
		2 => "Dual Channel",
		_ => "Mono",
	};
	Some(MpegFrame {
		version,
		layer,
		bitrate_kbps,
		sample_rate_hz,
		samples_per_frame,
		frame_len,
		channel_mode,
		is_mono: mode == 3,
	})
}

/// Scans `bytes[start..end]` (up to [`MPEG_SCAN_MAX`]) for the first valid MPEG
/// audio frame, preferring one confirmed by a matching subsequent frame sync.
fn find_mpeg_frame(bytes: &[u8], start: usize, end: usize) -> Option<(usize, MpegFrame)> {
	let end = end.min(bytes.len());
	if start + 4 > end {
		return None;
	}
	let scan_end = start.saturating_add(MPEG_SCAN_MAX).min(end - 3);
	let mut fallback = None;
	for pos in start..scan_end {
		if bytes[pos] != 0xff || (bytes[pos + 1] & 0xe0) != 0xe0 {
			continue;
		}
		let hdr = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
		let Some(frame) = parse_mpeg_header(hdr) else {
			continue;
		};
		let next_pos = pos.saturating_add(frame.frame_len);
		if next_pos + 4 <= end {
			let next_hdr =
				[bytes[next_pos], bytes[next_pos + 1], bytes[next_pos + 2], bytes[next_pos + 3]];
			if let Some(next) = parse_mpeg_header(next_hdr)
				&& next.version == frame.version
				&& next.layer == frame.layer
				&& next.sample_rate_hz == frame.sample_rate_hz
			{
				return Some((pos, frame));
			}
		}
		if fallback.is_none() {
			fallback = Some((pos, frame));
		}
	}
	fallback
}

/// Reads optional `Xing`, `Info`, or `VBRI` frame count and byte count from the
/// first MPEG Layer III frame.
fn parse_mpeg_vbr_header(
	bytes: &[u8],
	frame_pos: usize,
	frame: MpegFrame,
) -> Option<(u32, Option<u32>)> {
	let side_info = match (frame.version, frame.is_mono) {
		(3, false) => 32,
		(3, true) | (_, false) => 17,
		(_, true) => 9,
	};
	let xing_pos = frame_pos.checked_add(4)?.checked_add(side_info)?;
	if let Some(tag) = bytes.get(xing_pos..xing_pos.checked_add(8)?)
		&& (&tag[..4] == b"Xing" || &tag[..4] == b"Info")
	{
		let flags = u32::from_be_bytes([tag[4], tag[5], tag[6], tag[7]]);
		let mut p = xing_pos + 8;
		let frames = if (flags & 0x01) != 0 {
			read_be_u32(bytes, &mut p)?
		} else {
			return None;
		};
		let total_bytes = if (flags & 0x02) != 0 {
			read_be_u32(bytes, &mut p)
		} else {
			None
		};
		if frames > 0 {
			return Some((frames, total_bytes));
		}
	}
	let vbri_pos = frame_pos.checked_add(36)?;
	if let Some(hdr) = bytes.get(vbri_pos..vbri_pos.checked_add(18)?)
		&& &hdr[..4] == b"VBRI"
	{
		let total_bytes = u32::from_be_bytes([hdr[10], hdr[11], hdr[12], hdr[13]]);
		let frames = u32::from_be_bytes([hdr[14], hdr[15], hdr[16], hdr[17]]);
		if frames > 0 {
			return Some((frames, (total_bytes > 0).then_some(total_bytes)));
		}
	}
	None
}

/// Parses an MP3/MPEG file with `ID3v2`, trailing `ID3v1`, and MPEG frame
/// header.
fn parse_mp3(bytes: &[u8]) -> Option<FactSheet> {
	let mut meta = AudioMeta { format: Some("MP3 audio"), ..AudioMeta::default() };
	let mut cover_is_front = false;
	let audio_start = parse_id3v2(bytes, &mut meta, &mut cover_is_front).unwrap_or(0);
	let has_v1 = has_id3v1_tail(bytes);
	if let Some(v1) = parse_id3v1(bytes) {
		meta.merge_fallback(v1);
	}
	let audio_end = if has_v1 {
		bytes.len().saturating_sub(128)
	} else {
		bytes.len()
	};
	if let Some((frame_pos, frame)) = find_mpeg_frame(bytes, audio_start, audio_end) {
		meta.codec = Some(String::from(mpeg_codec_name(frame.version, frame.layer)));
		meta.sample_rate_hz = Some(frame.sample_rate_hz);
		meta.channels = Some(String::from(frame.channel_mode));
		meta.bitrate_kbps = Some(frame.bitrate_kbps);
		if let Some((total_frames, total_bytes)) = parse_mpeg_vbr_header(bytes, frame_pos, frame) {
			let duration = f64::from(total_frames) * f64::from(frame.samples_per_frame)
				/ f64::from(frame.sample_rate_hz);
			meta.duration_secs = Some(duration);
			if let Some(tb) = total_bytes
				&& tb > 0
				&& duration > 0.0
			{
				meta.bitrate_kbps = Some(((f64::from(tb) * 8.0 / duration) / 1000.0).round() as u32);
			}
		} else {
			let audio_len = audio_end.saturating_sub(frame_pos);
			if audio_len >= frame.frame_len && frame.bitrate_kbps > 0 {
				meta.duration_secs =
					Some((audio_len as f64 * 8.0) / (f64::from(frame.bitrate_kbps) * 1000.0));
			}
		}
	}
	meta.into_fact_sheet()
}

// ---------------------------------------------------------------------------
// FLAC + shared Vorbis comment & FLAC picture parsers
// ---------------------------------------------------------------------------

/// Parses a `FLAC` metadata block stream starting at `start` (`b"fLaC"`).
fn parse_flac(bytes: &[u8], start: usize, id3_fallback: Option<AudioMeta>) -> Option<FactSheet> {
	if bytes.get(start..start.saturating_add(4)) != Some(b"fLaC".as_slice()) {
		return None;
	}
	let mut meta = AudioMeta {
		format: Some("FLAC audio"),
		codec: Some(String::from("FLAC")),
		..AudioMeta::default()
	};
	let mut cover_is_front = false;
	let mut pos = start + 4;
	while pos + 4 <= bytes.len() {
		let header = bytes[pos];
		let is_last = (header & 0x80) != 0;
		let block_type = header & 0x7f;
		let block_len = ((bytes[pos + 1] as usize) << 16)
			| ((bytes[pos + 2] as usize) << 8)
			| (bytes[pos + 3] as usize);
		pos += 4;
		if block_type == 127 {
			break;
		}
		let Some(block_end) = pos.checked_add(block_len) else {
			break;
		};
		if block_end > bytes.len() {
			break;
		}
		let block = &bytes[pos..block_end];
		pos = block_end;
		match block_type {
			0 => parse_flac_streaminfo(block, &mut meta),
			4 => parse_vorbis_comments(block, &mut meta, &mut cover_is_front),
			6 => parse_flac_picture(block, &mut meta, &mut cover_is_front),
			_ => {},
		}
		if is_last {
			break;
		}
	}
	if let Some(fallback) = id3_fallback {
		meta.merge_fallback(fallback);
	}
	meta.into_fact_sheet()
}

/// Parses a `FLAC` `STREAMINFO` block (minimum 18 bytes for sample/channel
/// fields).
fn parse_flac_streaminfo(block: &[u8], meta: &mut AudioMeta) {
	let Some(bits) = block.get(10..18) else {
		return;
	};
	let packed =
		u64::from_be_bytes([bits[0], bits[1], bits[2], bits[3], bits[4], bits[5], bits[6], bits[7]]);
	let sample_rate = ((packed >> 44) & 0x0f_ffff) as u32;
	let channels = (((packed >> 41) & 0x07) as u16) + 1;
	let bps = (((packed >> 36) & 0x1f) as u16) + 1;
	let total_samples = packed & 0x000f_ffff_ffff;
	if sample_rate > 0 {
		meta.sample_rate_hz = Some(sample_rate);
		if total_samples > 0 {
			meta.duration_secs = Some(total_samples as f64 / f64::from(sample_rate));
		}
	}
	meta.channels = Some(format_channels(channels));
	meta.bits_per_sample = Some(bps);
}

/// Parses a `FLAC` `PICTURE` metadata block (used by both `FLAC` block type 6
/// and `Ogg` `METADATA_BLOCK_PICTURE` base64 comments).
fn parse_flac_picture(data: &[u8], meta: &mut AudioMeta, cover_is_front: &mut bool) {
	let mut pos = 0usize;
	let Some(pic_type) = read_be_u32(data, &mut pos) else {
		return;
	};
	let Some(mime_len) = read_be_u32(data, &mut pos) else {
		return;
	};
	let Some(mime) = read_slice(data, &mut pos, mime_len as usize) else {
		return;
	};
	if mime == b"-->" {
		return;
	}
	let Some(desc_len) = read_be_u32(data, &mut pos) else {
		return;
	};
	if read_slice(data, &mut pos, desc_len as usize).is_none() {
		return;
	}
	// Width, height, color depth, indexed color count (4 x u32 BE).
	if read_slice(data, &mut pos, 16).is_none() {
		return;
	}
	let Some(img_len) = read_be_u32(data, &mut pos) else {
		return;
	};
	let Some(img_data) = read_slice(data, &mut pos, img_len as usize) else {
		return;
	};
	store_cover(meta, cover_is_front, pic_type == 3, img_data);
}

/// Parses a Vorbis comment block (`vendor_length` + `vendor` + `count` +
/// `KEY=VALUE` comments) used by `FLAC`, `Ogg` Vorbis and `Ogg` Opus.
fn parse_vorbis_comments(block: &[u8], meta: &mut AudioMeta, cover_is_front: &mut bool) {
	let mut pos = 0usize;
	let Some(vendor_len) = read_le_u32(block, &mut pos) else {
		return;
	};
	if read_slice(block, &mut pos, vendor_len as usize).is_none() {
		return;
	}
	let Some(count) = read_le_u32(block, &mut pos) else {
		return;
	};
	let count = count.min(VORBIS_MAX_COMMENTS);
	let mut track_num: Option<String> = None;
	let mut track_total: Option<String> = None;

	for _ in 0..count {
		let Some(len) = read_le_u32(block, &mut pos) else {
			break;
		};
		let Some(entry) = read_slice(block, &mut pos, len as usize) else {
			break;
		};
		let Some(eq) = entry.iter().position(|&b| b == b'=') else {
			continue;
		};
		let Ok(key) = std::str::from_utf8(&entry[..eq]) else {
			continue;
		};
		let val_bytes = &entry[eq + 1..];
		if key.eq_ignore_ascii_case("METADATA_BLOCK_PICTURE") {
			if let Ok(decoded) = stencil_encoding::base64::decode_forgiving(val_bytes) {
				parse_flac_picture(&decoded, meta, cover_is_front);
			} else {
				let decoded = stencil_encoding::base64::decode_lenient(val_bytes);
				if !decoded.is_empty() {
					parse_flac_picture(&decoded, meta, cover_is_front);
				}
			}
			continue;
		}
		let val_str = String::from_utf8_lossy(val_bytes);
		let Some(val) = clean_text(&val_str) else {
			continue;
		};
		if key.eq_ignore_ascii_case("TITLE") {
			if meta.title.is_none() {
				meta.title = Some(val);
			}
		} else if key.eq_ignore_ascii_case("ARTIST") {
			if meta.artist.is_none() {
				meta.artist = Some(val);
			}
		} else if key.eq_ignore_ascii_case("ALBUMARTIST")
			|| key.eq_ignore_ascii_case("ALBUM_ARTIST")
			|| key.eq_ignore_ascii_case("ALBUM ARTIST")
		{
			if meta.album_artist.is_none() {
				meta.album_artist = Some(val);
			}
		} else if key.eq_ignore_ascii_case("ALBUM") {
			if meta.album.is_none() {
				meta.album = Some(val);
			}
		} else if key.eq_ignore_ascii_case("DATE") || key.eq_ignore_ascii_case("YEAR") {
			if meta.date.is_none() {
				meta.date = Some(val);
			}
		} else if key.eq_ignore_ascii_case("TRACKNUMBER") {
			if track_num.is_none() {
				track_num = Some(val);
			}
		} else if key.eq_ignore_ascii_case("TRACKTOTAL") || key.eq_ignore_ascii_case("TOTALTRACKS") {
			if track_total.is_none() {
				track_total = Some(val);
			}
		} else if key.eq_ignore_ascii_case("GENRE") {
			if meta.genre.is_none() {
				meta.genre = Some(val);
			}
		} else if (key.eq_ignore_ascii_case("COMMENT") || key.eq_ignore_ascii_case("DESCRIPTION"))
			&& meta.comment.is_none()
		{
			meta.comment = Some(val);
		}
	}

	if meta.track.is_none()
		&& let Some(num) = track_num
	{
		meta.track = match track_total {
			Some(total) if !num.contains('/') => Some(format!("{num}/{total}")),
			_ => Some(num),
		};
	}
}

// ---------------------------------------------------------------------------
// Ogg Vorbis & Ogg Opus
// ---------------------------------------------------------------------------

/// One parsed `OggS` page.
struct OggPage<'a> {
	header_type: u8,
	granule:     u64,
	serial:      u32,
	segments:    &'a [u8],
	body:        &'a [u8],
	next_offset: usize,
}

/// Parses a single `OggS` page starting at `offset` in `bytes`.
fn parse_ogg_page(bytes: &[u8], offset: usize) -> Option<OggPage<'_>> {
	let hdr = bytes.get(offset..offset.checked_add(27)?)?;
	if &hdr[..4] != b"OggS" || hdr[4] != 0 {
		return None;
	}
	let header_type = hdr[5];
	let granule =
		u64::from_le_bytes([hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13]]);
	let serial = u32::from_le_bytes([hdr[14], hdr[15], hdr[16], hdr[17]]);
	let num_segments = usize::from(hdr[26]);
	let seg_start = offset + 27;
	let body_start = seg_start.checked_add(num_segments)?;
	let segments = bytes.get(seg_start..body_start)?;
	let body_len: usize = segments.iter().map(|&s| usize::from(s)).sum();
	let next_offset = body_start.checked_add(body_len)?;
	let body = bytes.get(body_start..next_offset)?;
	Some(OggPage { header_type, granule, serial, segments, body, next_offset })
}

/// Finds the last non-sentinel granule position for logical bitstream `serial`
/// by scanning backwards from the end of `bytes`.
fn find_ogg_last_granule(bytes: &[u8], serial: u32) -> Option<u64> {
	if bytes.len() < 27 {
		return None;
	}
	let mut pos = bytes.len() - 27;
	loop {
		if &bytes[pos..pos + 4] == b"OggS"
			&& let Some(page) = parse_ogg_page(bytes, pos)
			&& page.serial == serial
			&& page.granule != u64::MAX
			&& page.granule > 0
		{
			return Some(page.granule);
		}
		if pos == 0 {
			break;
		}
		pos -= 1;
	}
	None
}

/// Parses an `Ogg` container carrying Vorbis (`\x01vorbis`/`\x03vorbis`) or
/// Opus (`OpusHead`/`OpusTags`).
fn parse_ogg(bytes: &[u8]) -> Option<FactSheet> {
	let mut offset = 0usize;
	let mut target_serial: Option<u32> = None;
	let mut packets: Vec<Vec<u8>> = Vec::new();
	let mut current_packet: Vec<u8> = Vec::new();

	for _ in 0..OGG_MAX_HEADER_PAGES {
		let Some(page) = parse_ogg_page(bytes, offset) else {
			break;
		};
		offset = page.next_offset;

		if target_serial.is_none() {
			// Wait for a BOS page whose first packet identifies Vorbis or Opus.
			if (page.header_type & 0x02) != 0
				&& (page.body.starts_with(b"\x01vorbis") || page.body.starts_with(b"OpusHead"))
			{
				target_serial = Some(page.serial);
			} else {
				continue;
			}
		}

		if Some(page.serial) != target_serial {
			continue;
		}

		let mut body_pos = 0usize;
		for &seg_len_u8 in page.segments {
			let seg_len = usize::from(seg_len_u8);
			let Some(seg_end) = body_pos.checked_add(seg_len) else {
				break;
			};
			let Some(seg) = page.body.get(body_pos..seg_end) else {
				break;
			};
			body_pos = seg_end;
			if current_packet.len().saturating_add(seg.len()) > OGG_MAX_PACKET {
				return None;
			}
			current_packet.extend_from_slice(seg);
			if seg_len < 255 {
				packets.push(std::mem::take(&mut current_packet));
				if packets.len() >= 2 {
					break;
				}
			}
		}
		if packets.len() >= 2 {
			break;
		}
	}

	let serial = target_serial?;
	let ident = packets.first()?;
	let last_granule = find_ogg_last_granule(bytes, serial);
	let mut cover_is_front = false;

	if ident.starts_with(b"\x01vorbis") && ident.len() >= 30 {
		let channels = u16::from(ident[11]);
		let sample_rate = u32::from_le_bytes([ident[12], ident[13], ident[14], ident[15]]);
		let bitrate_nominal = i32::from_le_bytes([ident[20], ident[21], ident[22], ident[23]]);
		let mut meta = AudioMeta {
			format: Some("Ogg Vorbis audio"),
			codec: Some(String::from("Vorbis")),
			channels: (channels > 0).then(|| format_channels(channels)),
			sample_rate_hz: (sample_rate > 0).then_some(sample_rate),
			bitrate_kbps: (bitrate_nominal > 0)
				.then(|| ((bitrate_nominal as u32).saturating_add(500)) / 1000),
			duration_secs: last_granule
				.filter(|_| sample_rate > 0)
				.map(|g| g as f64 / f64::from(sample_rate)),
			..AudioMeta::default()
		};
		if let Some(comment_pkt) = packets.get(1)
			&& let Some(comment_body) = comment_pkt.strip_prefix(b"\x03vorbis")
		{
			parse_vorbis_comments(comment_body, &mut meta, &mut cover_is_front);
		}
		return meta.into_fact_sheet();
	}

	if ident.starts_with(b"OpusHead") && ident.len() >= 19 {
		let channels = u16::from(ident[9]);
		let pre_skip = u16::from_le_bytes([ident[10], ident[11]]);
		let input_sr = u32::from_le_bytes([ident[12], ident[13], ident[14], ident[15]]);
		let sample_rate = if input_sr > 0 { input_sr } else { 48_000 };
		let duration_secs = last_granule.and_then(|g| {
			let samples = g.checked_sub(u64::from(pre_skip))?;
			(samples > 0).then_some(samples as f64 / 48_000.0)
		});
		let mut meta = AudioMeta {
			format: Some("Ogg Opus audio"),
			codec: Some(String::from("Opus")),
			channels: (channels > 0).then(|| format_channels(channels)),
			sample_rate_hz: Some(sample_rate),
			duration_secs,
			..AudioMeta::default()
		};
		if let Some(tags_pkt) = packets.get(1)
			&& let Some(tags_body) = tags_pkt.strip_prefix(b"OpusTags")
		{
			parse_vorbis_comments(tags_body, &mut meta, &mut cover_is_front);
		}
		return meta.into_fact_sheet();
	}

	None
}

// ---------------------------------------------------------------------------
// MP4 / M4A ISO-BMFF (`moov`, `mvhd`, `mp4a`, `udta -> meta -> ilst`)
// ---------------------------------------------------------------------------

/// Iterator over sibling ISO-BMFF boxes inside `data`.
struct BoxIter<'a> {
	data: &'a [u8],
	pos:  usize,
}

impl<'a> BoxIter<'a> {
	const fn new(data: &'a [u8]) -> Self {
		Self { data, pos: 0 }
	}
}

impl<'a> Iterator for BoxIter<'a> {
	type Item = ([u8; 4], &'a [u8]);

	fn next(&mut self) -> Option<Self::Item> {
		let hdr = self.data.get(self.pos..self.pos.checked_add(8)?)?;
		let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
		let kind = [hdr[4], hdr[5], hdr[6], hdr[7]];
		let (header_len, box_size) = match size32 {
			0 => (8usize, self.data.len() - self.pos),
			1 => {
				let ext = self.data.get(self.pos + 8..self.pos.checked_add(16)?)?;
				let size64 =
					u64::from_be_bytes([ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7]]);
				let sz = usize::try_from(size64).ok()?;
				if sz < 16 {
					self.pos = self.data.len();
					return None;
				}
				(16, sz)
			},
			2..=7 => {
				self.pos = self.data.len();
				return None;
			},
			sz => (8, sz as usize),
		};
		let end = self.pos.checked_add(box_size)?;
		if end > self.data.len() {
			self.pos = self.data.len();
			return None;
		}
		let payload = &self.data[self.pos + header_len..end];
		self.pos = end;
		Some((kind, payload))
	}
}

/// Whether `brand` is a still-image HEIF/AVIF brand (not audio).
const fn is_still_image_brand(brand: [u8; 4]) -> bool {
	matches!(
		&brand,
		b"heic"
			| b"heix"
			| b"hevc"
			| b"hevx"
			| b"heim"
			| b"heis"
			| b"mif1"
			| b"msf1"
			| b"avif"
			| b"avis"
	)
}

/// Whether `brand` is an audio-specific `MP4`/`M4A` brand.
const fn is_audio_brand(brand: [u8; 4]) -> bool {
	matches!(&brand, b"M4A " | b"M4B " | b"M4P " | b"M4R ")
}

/// Locates the `moov` box payload at the top level of `bytes`, falling back to
/// a tail scan when a huge `mdat` box was truncated by head+tail sampling.
fn find_moov(bytes: &[u8]) -> Option<&[u8]> {
	for (kind, payload) in BoxIter::new(bytes) {
		if &kind == b"moov" {
			return Some(payload);
		}
	}
	// Fallback scan for `moov` in sampled tail.
	if bytes.len() < 16 {
		return None;
	}
	let mut i = 4usize;
	while i + 4 <= bytes.len() {
		if &bytes[i..i + 4] == b"moov" {
			let sz =
				u32::from_be_bytes([bytes[i - 4], bytes[i - 3], bytes[i - 2], bytes[i - 1]]) as usize;
			let start = i - 4;
			if sz >= 16
				&& let Some(end) = start.checked_add(sz)
				&& end <= bytes.len()
			{
				let payload = &bytes[start + 8..end];
				if let Some((first_child, _)) = BoxIter::new(payload).next()
					&& matches!(&first_child, b"mvhd" | b"trak" | b"udta" | b"iods" | b"mvex" | b"meta")
				{
					return Some(payload);
				}
			}
		}
		i += 1;
	}
	None
}

/// Parses `mvhd` or `mdhd` `FullBox` duration (version 0 or 1).
fn parse_mp4_header_duration(payload: &[u8]) -> Option<f64> {
	let version = *payload.first()?;
	let (timescale, duration) = if version == 0 {
		if payload.len() < 20 {
			return None;
		}
		let ts = u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]);
		let dur = u64::from(u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]));
		(ts, dur)
	} else if version == 1 {
		if payload.len() < 32 {
			return None;
		}
		let ts = u32::from_be_bytes([payload[20], payload[21], payload[22], payload[23]]);
		let dur = u64::from_be_bytes([
			payload[24],
			payload[25],
			payload[26],
			payload[27],
			payload[28],
			payload[29],
			payload[30],
			payload[31],
		]);
		(ts, dur)
	} else {
		return None;
	};
	(timescale > 0 && duration > 0).then(|| duration as f64 / f64::from(timescale))
}

/// Reads an ISO 14496-1 expandable descriptor length (1..=4 bytes).
fn read_mp4_descr_len(data: &[u8], pos: &mut usize) -> Option<usize> {
	let mut len = 0usize;
	for _ in 0..4 {
		let b = *data.get(*pos)?;
		*pos += 1;
		len = (len << 7) | usize::from(b & 0x7f);
		if (b & 0x80) == 0 {
			return Some(len);
		}
	}
	Some(len)
}

/// Parses an `esds` `FullBox` payload for average bitrate (kbps).
fn parse_mp4_esds_bitrate(payload: &[u8]) -> Option<u32> {
	let data = payload.get(4..)?;
	let mut pos = 0usize;
	while pos < data.len() {
		let tag = data[pos];
		pos += 1;
		let len = read_mp4_descr_len(data, &mut pos)?;
		let end = pos.checked_add(len)?.min(data.len());
		let body = &data[pos..end];
		match tag {
			0x03 => {
				// ES_Descriptor: ES_ID (2), flags (1), optional fields, then
				// children.
				if body.len() < 3 {
					return None;
				}
				let flags = body[2];
				let mut p = 3usize;
				if (flags & 0x80) != 0 {
					p = p.checked_add(2)?;
				}
				if (flags & 0x40) != 0 {
					let url_len = usize::from(*body.get(p)?);
					p = p.checked_add(1)?.checked_add(url_len)?;
				}
				if (flags & 0x20) != 0 {
					p = p.checked_add(2)?;
				}
				pos += p;
			},
			0x04 => {
				// DecoderConfigDescriptor: objectType (1), streamType (1),
				// bufferSizeDB (3), maxBitrate (4), avgBitrate (4).
				if body.len() >= 13 {
					let max_br = u32::from_be_bytes([body[5], body[6], body[7], body[8]]);
					let avg_br = u32::from_be_bytes([body[9], body[10], body[11], body[12]]);
					let br = if avg_br > 0 { avg_br } else { max_br };
					if br > 0 {
						return Some((br.saturating_add(500)) / 1000);
					}
				}
				return None;
			},
			_ => pos = end,
		}
	}
	None
}

/// Parses audio sample entry fields inside an `stsd` `FullBox`.
fn parse_mp4_stsd(payload: &[u8], meta: &mut AudioMeta) {
	let Some(entries) = payload.get(8..) else {
		return;
	};
	for (fourcc, entry) in BoxIter::new(entries) {
		let codec = match &fourcc {
			b"mp4a" => Some("AAC"),
			b"alac" => Some("ALAC"),
			b"fLaC" => Some("FLAC"),
			b"Opus" => Some("Opus"),
			b"ac-3" => Some("AC-3"),
			b"ec-3" => Some("E-AC-3"),
			_ => None,
		};
		let Some(codec_name) = codec else {
			continue;
		};
		if meta.codec.is_none() {
			meta.codec = Some(String::from(codec_name));
		}
		if entry.len() >= 28 {
			let channels = u16::from_be_bytes([entry[16], entry[17]]);
			let bits = u16::from_be_bytes([entry[18], entry[19]]);
			let sr_fixed = u32::from_be_bytes([entry[24], entry[25], entry[26], entry[27]]);
			let sample_rate = sr_fixed >> 16;
			if channels > 0 && meta.channels.is_none() {
				meta.channels = Some(format_channels(channels));
			}
			if bits > 0 && codec_name != "AAC" && meta.bits_per_sample.is_none() {
				meta.bits_per_sample = Some(bits);
			}
			if sample_rate > 0 && meta.sample_rate_hz.is_none() {
				meta.sample_rate_hz = Some(sample_rate);
			}
			for (child_kind, child_payload) in BoxIter::new(&entry[28..]) {
				if &child_kind == b"esds"
					&& meta.bitrate_kbps.is_none()
					&& let Some(kbps) = parse_mp4_esds_bitrate(child_payload)
				{
					meta.bitrate_kbps = Some(kbps);
				} else if &child_kind == b"alac" && child_payload.len() >= 28 {
					let alac_bits = u16::from(child_payload[9]);
					let alac_ch = u16::from(child_payload[13]);
					let alac_sr = u32::from_be_bytes([
						child_payload[24],
						child_payload[25],
						child_payload[26],
						child_payload[27],
					]);
					if alac_bits > 0 {
						meta.bits_per_sample = Some(alac_bits);
					}
					if alac_ch > 0 {
						meta.channels = Some(format_channels(alac_ch));
					}
					if alac_sr > 0 {
						meta.sample_rate_hz = Some(alac_sr);
					}
				}
			}
		}
		break;
	}
}

/// Parses an `ilst` metadata container into `meta`, returning `true` if any
/// recognized item was found.
fn parse_mp4_ilst(ilst_payload: &[u8], meta: &mut AudioMeta) -> bool {
	let mut found_any = false;
	for (atom_id, atom_payload) in BoxIter::new(ilst_payload) {
		for (sub_kind, data_payload) in BoxIter::new(atom_payload) {
			if &sub_kind != b"data" || data_payload.len() < 8 {
				continue;
			}
			let data_type = u32::from_be_bytes([
				data_payload[0],
				data_payload[1],
				data_payload[2],
				data_payload[3],
			]);
			let val = &data_payload[8..];
			let decode_text = || -> Option<String> {
				let raw = if data_type == 2 {
					decode_utf16(val, true)
				} else {
					String::from_utf8_lossy(val).into_owned()
				};
				clean_text(&raw)
			};
			match &atom_id {
				b"\xa9nam" => {
					if let Some(v) = decode_text() {
						meta.title = Some(v);
						found_any = true;
					}
				},
				b"\xa9ART" => {
					if let Some(v) = decode_text() {
						meta.artist = Some(v);
						found_any = true;
					}
				},
				b"aART" => {
					if let Some(v) = decode_text() {
						meta.album_artist = Some(v);
						found_any = true;
					}
				},
				b"\xa9alb" => {
					if let Some(v) = decode_text() {
						meta.album = Some(v);
						found_any = true;
					}
				},
				b"\xa9day" => {
					if let Some(v) = decode_text() {
						meta.date = Some(v);
						found_any = true;
					}
				},
				b"\xa9gen" => {
					if let Some(v) = decode_text() {
						meta.genre = Some(v);
						found_any = true;
					}
				},
				b"\xa9cmt" => {
					if let Some(v) = decode_text() {
						meta.comment = Some(v);
						found_any = true;
					}
				},
				b"gnre" => {
					if val.len() >= 2 {
						let idx = usize::from(u16::from_be_bytes([val[0], val[1]]));
						if let Some(name) = idx.checked_sub(1).and_then(lookup_id3_genre) {
							if meta.genre.is_none() {
								meta.genre = Some(name);
							}
							found_any = true;
						}
					}
				},
				b"trkn" => {
					if val.len() >= 4 {
						let num = u16::from_be_bytes([val[2], val[3]]);
						let total = if val.len() >= 6 {
							u16::from_be_bytes([val[4], val[5]])
						} else {
							0
						};
						if num > 0 {
							meta.track = Some(if total > 0 {
								format!("{num}/{total}")
							} else {
								num.to_string()
							});
							found_any = true;
						}
					}
				},
				b"covr" if !val.is_empty() && meta.cover.is_none() => {
					meta.cover = Some(Arc::from(val));
					found_any = true;
				},
				_ => {},
			}
		}
	}
	found_any
}

/// Walks a `meta` box (handling both ISO `FullBox` with 4-byte version/flags
/// and headerless `QuickTime` `meta`) to parse its child `ilst`.
fn parse_mp4_meta(meta_payload: &[u8], meta: &mut AudioMeta) -> bool {
	let children =
		if meta_payload.len() >= 8 && matches!(&meta_payload[4..8], b"hdlr" | b"ilst" | b"keys") {
			meta_payload
		} else if let Some(rest) = meta_payload.get(4..) {
			rest
		} else {
			return false;
		};
	let mut found = false;
	for (kind, payload) in BoxIter::new(children) {
		if &kind == b"ilst" {
			found |= parse_mp4_ilst(payload, meta);
		}
	}
	found
}

/// Parses an ISO-BMFF `MP4`/`M4A` audio file, returning `None` for video
/// containers (tracks with handler `vide`) so video providers handle them.
fn parse_mp4_audio(path: &Path, bytes: &[u8]) -> Option<FactSheet> {
	if bytes.len() < 12 || &bytes[4..8] != b"ftyp" {
		return None;
	}
	let major_brand = [bytes[8], bytes[9], bytes[10], bytes[11]];
	if is_still_image_brand(major_brand) {
		return None;
	}
	let moov = find_moov(bytes)?;
	let mut meta = AudioMeta::default();
	let mut has_video = false;
	let mut has_audio = false;
	let mut has_ilst = false;
	let mut mdhd_duration: Option<f64> = None;

	for (kind, payload) in BoxIter::new(moov) {
		match &kind {
			b"mvhd" => {
				if meta.duration_secs.is_none() {
					meta.duration_secs = parse_mp4_header_duration(payload);
				}
			},
			b"trak" => {
				for (tk_kind, tk_payload) in BoxIter::new(payload) {
					if &tk_kind != b"mdia" {
						continue;
					}
					let mut track_handler: Option<[u8; 4]> = None;
					let mut track_stsd: Option<&[u8]> = None;
					for (md_kind, md_payload) in BoxIter::new(tk_payload) {
						match &md_kind {
							b"hdlr" if md_payload.len() >= 12 => {
								let h = [md_payload[8], md_payload[9], md_payload[10], md_payload[11]];
								track_handler = Some(h);
								if &h == b"vide" {
									has_video = true;
								} else if &h == b"soun" {
									has_audio = true;
								}
							},
							b"mdhd" => {
								if mdhd_duration.is_none() {
									mdhd_duration = parse_mp4_header_duration(md_payload);
								}
							},
							b"minf" => {
								for (mi_kind, mi_payload) in BoxIter::new(md_payload) {
									if &mi_kind == b"stbl" {
										for (st_kind, st_payload) in BoxIter::new(mi_payload) {
											if &st_kind == b"stsd" {
												track_stsd = Some(st_payload);
											}
										}
									}
								}
							},
							_ => {},
						}
					}
					if let Some(stsd) = track_stsd
						&& track_handler != Some(*b"vide")
					{
						parse_mp4_stsd(stsd, &mut meta);
						if meta.codec.is_some() {
							has_audio = true;
						}
					}
				}
			},
			b"udta" => {
				for (ud_kind, ud_payload) in BoxIter::new(payload) {
					if &ud_kind == b"meta" {
						has_ilst |= parse_mp4_meta(ud_payload, &mut meta);
					}
				}
			},
			b"meta" => {
				has_ilst |= parse_mp4_meta(payload, &mut meta);
			},
			_ => {},
		}
	}

	let ext = extension(path);
	let is_audio_ext =
		matches!(ext.as_deref(), Some("m4a" | "m4b" | "m4p" | "m4r" | "aac" | "alac"));
	let audio_brand = is_audio_brand(major_brand);

	if has_video && !is_audio_ext && !audio_brand {
		return None;
	}
	if !has_audio && !has_ilst && !is_audio_ext && !audio_brand {
		return None;
	}
	if meta.duration_secs.is_none() {
		meta.duration_secs = mdhd_duration;
	}
	meta.format = Some(if ext.as_deref() == Some("m4b") || major_brand == *b"M4B " {
		"M4B audiobook"
	} else if is_audio_ext || audio_brand {
		"M4A audio"
	} else {
		"MP4 audio"
	});
	meta.into_fact_sheet()
}

// ---------------------------------------------------------------------------
// WAV (`RIFF....WAVE`: `fmt `, `data`, `LIST`/`INFO`, embedded `id3 `)
// ---------------------------------------------------------------------------

/// Human-readable `WAV` format tag name.
const fn wav_codec_name(fmt_tag: u16, ext_subformat: Option<u16>) -> Option<&'static str> {
	match fmt_tag {
		1 => Some("PCM"),
		3 => Some("IEEE Float"),
		6 => Some("A-law"),
		7 => Some("mu-law"),
		0xfffe => match ext_subformat {
			Some(1) => Some("PCM"),
			Some(3) => Some("IEEE Float"),
			_ => Some("Extensible"),
		},
		_ => None,
	}
}

/// Parses a `LIST`/`INFO` sub-chunk sequence into `meta`.
fn parse_wav_info(info_bytes: &[u8], meta: &mut AudioMeta) {
	let mut pos = 0usize;
	while pos + 8 <= info_bytes.len() {
		let id = &info_bytes[pos..pos + 4];
		let size = u32::from_le_bytes([
			info_bytes[pos + 4],
			info_bytes[pos + 5],
			info_bytes[pos + 6],
			info_bytes[pos + 7],
		]) as usize;
		pos += 8;
		let end = pos.saturating_add(size).min(info_bytes.len());
		let raw = &info_bytes[pos..end];
		if let Some(val) = clean_text(&decode_utf8_or_latin1(raw)) {
			match id {
				b"INAM" => {
					if meta.title.is_none() {
						meta.title = Some(val);
					}
				},
				b"IART" => {
					if meta.artist.is_none() {
						meta.artist = Some(val);
					}
				},
				b"IPRD" => {
					if meta.album.is_none() {
						meta.album = Some(val);
					}
				},
				b"ICRD" => {
					if meta.date.is_none() {
						meta.date = Some(val);
					}
				},
				b"IGNR" => {
					if meta.genre.is_none() {
						meta.genre = Some(val);
					}
				},
				b"ITRK" | b"IPRT" => {
					if meta.track.is_none() {
						meta.track = Some(val);
					}
				},
				b"ICMT" if meta.comment.is_none() => {
					meta.comment = Some(val);
				},
				_ => {},
			}
		}
		let padded = size.saturating_add(size & 1);
		let Some(next) = pos.checked_add(padded) else {
			break;
		};
		if next > info_bytes.len() {
			break;
		}
		pos = next;
	}
}

/// Parses a `RIFF`/`WAVE` file (`fmt `, `data`, `LIST`/`INFO`, and embedded
/// `id3 `/`ID3 ` chunks).
fn parse_wav(bytes: &[u8]) -> Option<FactSheet> {
	if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
		return None;
	}
	let mut meta = AudioMeta { format: Some("WAV audio"), ..AudioMeta::default() };
	let mut byte_rate = 0u32;
	let mut data_size: Option<u64> = None;
	let mut id3_meta: Option<AudioMeta> = None;
	let mut cover_is_front = false;
	let mut truncated_chunk = false;

	let mut pos = 12usize;
	while pos + 8 <= bytes.len() {
		let id = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
		let size =
			u32::from_le_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]])
				as usize;
		let data_start = pos + 8;
		let avail_end = data_start.saturating_add(size).min(bytes.len());
		let chunk = &bytes[data_start..avail_end];

		match &id {
			b"fmt " if chunk.len() >= 16 => {
				let fmt_tag = u16::from_le_bytes([chunk[0], chunk[1]]);
				let channels = u16::from_le_bytes([chunk[2], chunk[3]]);
				let sample_rate = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
				byte_rate = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
				let bits = u16::from_le_bytes([chunk[14], chunk[15]]);
				let ext_sub = (chunk.len() >= 26).then(|| u16::from_le_bytes([chunk[24], chunk[25]]));
				if let Some(codec) = wav_codec_name(fmt_tag, ext_sub) {
					meta.codec = Some(String::from(codec));
				}
				if channels > 0 {
					meta.channels = Some(format_channels(channels));
				}
				if sample_rate > 0 {
					meta.sample_rate_hz = Some(sample_rate);
				}
				if bits > 0 {
					meta.bits_per_sample = Some(bits);
				}
			},
			b"data" => {
				data_size = Some(size as u64);
			},
			b"LIST" => {
				if let Some(info) = chunk.strip_prefix(b"INFO") {
					parse_wav_info(info, &mut meta);
				}
			},
			b"id3 " | b"ID3 " => {
				let mut parsed = AudioMeta::default();
				if parse_id3v2(chunk, &mut parsed, &mut cover_is_front).is_some() {
					id3_meta = Some(parsed);
				}
			},
			_ => {},
		}

		let padded = size.saturating_add(size & 1);
		let Some(next) = data_start.checked_add(padded) else {
			truncated_chunk = true;
			break;
		};
		if next > bytes.len() {
			truncated_chunk = true;
			break;
		}
		pos = next;
	}

	// If a huge `data` chunk was truncated by head+tail sampling, check the tail
	// for trailing `LIST`/`INFO` or `id3 ` chunks.
	if truncated_chunk && bytes.len() >= 16 {
		let scan_start = bytes.len().saturating_sub(256 * 1024);
		let mut i = scan_start;
		while i + 12 <= bytes.len() {
			if &bytes[i..i + 4] == b"LIST" && &bytes[i + 8..i + 12] == b"INFO" {
				let sz = u32::from_le_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]])
					as usize;
				if sz >= 4
					&& let Some(end) = (i + 8).checked_add(sz)
					&& end <= bytes.len()
				{
					parse_wav_info(&bytes[i + 12..end], &mut meta);
					i = end;
					continue;
				}
			} else if (&bytes[i..i + 4] == b"id3 " || &bytes[i..i + 4] == b"ID3 ")
				&& id3_meta.is_none()
			{
				let sz = u32::from_le_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]])
					as usize;
				if sz >= 10
					&& let Some(end) = (i + 8).checked_add(sz)
					&& end <= bytes.len()
				{
					let mut parsed = AudioMeta::default();
					if parse_id3v2(&bytes[i + 8..end], &mut parsed, &mut cover_is_front).is_some() {
						id3_meta = Some(parsed);
						i = end;
						continue;
					}
				}
			}
			i += 1;
		}
	}

	if let Some(id3) = id3_meta {
		meta.merge_fallback(id3);
	}
	if byte_rate > 0 {
		meta.bitrate_kbps = Some(((u64::from(byte_rate) * 8 + 500) / 1000) as u32);
		if let Some(ds) = data_size
			&& ds > 0
		{
			meta.duration_secs = Some(ds as f64 / f64::from(byte_rate));
		}
	}
	meta.into_fact_sheet()
}

// ---------------------------------------------------------------------------
// AIFF / AIFC (`FORM....AIFF` / `FORM....AIFC`)
// ---------------------------------------------------------------------------

/// Decodes an 80-bit big-endian IEEE 754 extended-precision float (used for
/// `AIFF` `COMM` sample rates) into a positive finite `f64`.
fn decode_ieee_extended(b: [u8; 10]) -> Option<f64> {
	if (b[0] & 0x80) != 0 {
		return None;
	}
	let exp_raw = (u16::from(b[0] & 0x7f) << 8) | u16::from(b[1]);
	let mantissa = u64::from_be_bytes([b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9]]);
	if exp_raw == 0 || exp_raw == 0x7fff || mantissa == 0 {
		return None;
	}
	let exp = i32::from(exp_raw) - 16_383 - 63;
	let value = (mantissa as f64) * 2.0_f64.powi(exp);
	(value.is_finite() && value > 0.0 && value <= f64::from(u32::MAX)).then_some(value)
}

/// Maps an `AIFC` compression `FourCC` (and optional Pascal compression name)
/// to `(codec_label, is_uncompressed_pcm)`.
fn aifc_codec_name(comp: [u8; 4], pascal_name: &[u8]) -> (Option<String>, bool) {
	match &comp {
		b"NONE" | b"twos" => (Some(String::from("PCM")), true),
		b"sowt" => (Some(String::from("PCM (little-endian)")), true),
		b"raw " => (Some(String::from("PCM (unsigned)")), true),
		b"fl32" | b"FL32" | b"fl64" | b"FL64" => (Some(String::from("IEEE Float")), true),
		b"alaw" | b"ALAW" => (Some(String::from("A-law")), false),
		b"ulaw" | b"ULAW" => (Some(String::from("mu-law")), false),
		b"ima4" => (Some(String::from("IMA ADPCM")), false),
		b"MAC3" => (Some(String::from("MACE 3:1")), false),
		b"MAC6" => (Some(String::from("MACE 6:1")), false),
		b"Qclp" => (Some(String::from("QCELP")), false),
		b"alac" => (Some(String::from("ALAC")), false),
		_ => {
			if let Some(&name_len) = pascal_name.first() {
				let end = 1usize.saturating_add(usize::from(name_len));
				if let Some(raw_name) = pascal_name.get(1..end)
					&& let Some(label) = clean_text(&decode_utf8_or_latin1(raw_name))
				{
					return (Some(label), false);
				}
			}
			let label = if comp.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
				clean_text(&decode_latin1(&comp))
			} else {
				None
			};
			(label, false)
		},
	}
}

/// Parses an `AIFF` or `AIFF-C` (`FORM....AIFF` / `FORM....AIFC`) file
/// (`COMM`, `SSND`, `NAME`, `AUTH`, `ANNO`, `(c) `, and embedded `ID3 `
/// chunks).
fn parse_aiff(bytes: &[u8]) -> Option<FactSheet> {
	if bytes.len() < 12 || &bytes[..4] != b"FORM" || !matches!(&bytes[8..12], b"AIFF" | b"AIFC") {
		return None;
	}
	let is_aifc = &bytes[8..12] == b"AIFC";
	let mut meta = AudioMeta {
		format: Some(if is_aifc {
			"AIFF-C audio"
		} else {
			"AIFF audio"
		}),
		..AudioMeta::default()
	};
	let mut comm_channels = 0u16;
	let mut comm_bits = 0u16;
	let mut comm_sample_rate: Option<f64> = None;
	let mut uncompressed = !is_aifc;
	let mut ssnd_audio_bytes: Option<u64> = None;
	let mut id3_meta: Option<AudioMeta> = None;
	let mut cover_is_front = false;
	let mut truncated_chunk = false;

	let mut pos = 12usize;
	while pos + 8 <= bytes.len() {
		let id = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
		let size =
			u32::from_be_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]])
				as usize;
		let data_start = pos + 8;
		let avail_end = data_start.saturating_add(size).min(bytes.len());
		let chunk = &bytes[data_start..avail_end];

		match &id {
			b"COMM" if chunk.len() >= 18 => {
				let channels = u16::from_be_bytes([chunk[0], chunk[1]]);
				let num_frames = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
				let sample_size = u16::from_be_bytes([chunk[6], chunk[7]]);
				let sr_bytes = [
					chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14],
					chunk[15], chunk[16], chunk[17],
				];
				let sample_rate = decode_ieee_extended(sr_bytes);
				comm_channels = channels;
				comm_bits = sample_size;
				comm_sample_rate = sample_rate;
				if channels > 0 {
					meta.channels = Some(format_channels(channels));
				}
				if sample_size > 0 {
					meta.bits_per_sample = Some(sample_size);
				}
				if let Some(sr) = sample_rate {
					meta.sample_rate_hz = Some(sr.round() as u32);
					if num_frames > 0 {
						meta.duration_secs = Some(f64::from(num_frames) / sr);
					}
				}
				if is_aifc && chunk.len() >= 22 {
					let comp = [chunk[18], chunk[19], chunk[20], chunk[21]];
					let (codec, is_pcm) = aifc_codec_name(comp, &chunk[22..]);
					meta.codec = codec;
					uncompressed = is_pcm;
					if meta.bits_per_sample.is_none() {
						if matches!(&comp, b"fl32" | b"FL32") {
							meta.bits_per_sample = Some(32);
							comm_bits = 32;
						} else if matches!(&comp, b"fl64" | b"FL64") {
							meta.bits_per_sample = Some(64);
							comm_bits = 64;
						}
					}
				} else if !is_aifc {
					meta.codec = Some(String::from("PCM"));
					uncompressed = true;
				}
			},
			b"SSND" => {
				ssnd_audio_bytes = Some((size as u64).saturating_sub(8));
			},
			b"NAME" => {
				if meta.title.is_none() {
					meta.title = clean_text(&decode_utf8_or_latin1(chunk));
				}
			},
			b"AUTH" => {
				if meta.artist.is_none() {
					meta.artist = clean_text(&decode_utf8_or_latin1(chunk));
				}
			},
			b"ANNO" => {
				if meta.comment.is_none() {
					meta.comment = clean_text(&decode_utf8_or_latin1(chunk));
				}
			},
			b"(c) " => {
				if meta.copyright.is_none() {
					meta.copyright = clean_text(&decode_utf8_or_latin1(chunk));
				}
			},
			b"ID3 " | b"id3 " => {
				let mut parsed = AudioMeta::default();
				if parse_id3v2(chunk, &mut parsed, &mut cover_is_front).is_some() {
					id3_meta = Some(parsed);
				}
			},
			_ => {},
		}

		let padded = size.saturating_add(size & 1);
		let Some(next) = data_start.checked_add(padded) else {
			truncated_chunk = true;
			break;
		};
		if next > bytes.len() {
			truncated_chunk = true;
			break;
		}
		pos = next;
	}

	// If a huge `SSND` chunk was truncated by head+tail sampling, check the tail
	// for a trailing embedded `ID3 ` chunk.
	if truncated_chunk && id3_meta.is_none() && bytes.len() >= 18 {
		let scan_start = bytes.len().saturating_sub(256 * 1024);
		let mut i = scan_start;
		while i + 18 <= bytes.len() {
			if &bytes[i..i + 4] == b"ID3 " || &bytes[i..i + 4] == b"id3 " {
				let sz = u32::from_be_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]])
					as usize;
				if sz >= 10
					&& let Some(end) = (i + 8).checked_add(sz)
					&& end <= bytes.len()
					&& is_id3v2_header(&bytes[i + 8..end])
				{
					let mut parsed = AudioMeta::default();
					if parse_id3v2(&bytes[i + 8..end], &mut parsed, &mut cover_is_front).is_some() {
						id3_meta = Some(parsed);
						break;
					}
				}
			}
			i += 1;
		}
	}

	if let Some(id3) = id3_meta {
		meta.merge_fallback(id3);
	}
	if uncompressed
		&& let Some(sr) = comm_sample_rate
		&& comm_channels > 0
		&& comm_bits > 0
	{
		let bps = sr * f64::from(comm_channels) * f64::from(comm_bits);
		if bps.is_finite() && bps > 0.0 {
			meta.bitrate_kbps = Some((bps / 1000.0).round() as u32);
		}
	} else if let Some(audio_bytes) = ssnd_audio_bytes
		&& audio_bytes > 0
		&& let Some(dur) = meta.duration_secs
		&& dur > 0.0
	{
		let kbps = (audio_bytes as f64 * 8.0 / dur) / 1000.0;
		if kbps.is_finite() && kbps > 0.0 {
			meta.bitrate_kbps = Some(kbps.round() as u32);
		}
	}
	meta.into_fact_sheet()
}

// ---------------------------------------------------------------------------
// WMA / ASF audio (GUID Header Object)
// ---------------------------------------------------------------------------

/// Accumulated state while walking an ASF Header Object for audio facts.
#[derive(Default)]
struct AsfAudioState {
	meta:              AudioMeta,
	cover_is_front:    bool,
	has_audio:         bool,
	has_video:         bool,
	file_bitrate_kbps: Option<u32>,
}

/// Maps a `WAVEFORMATEX` `wFormatTag` to a human-readable audio codec label.
fn asf_audio_codec_name(tag: u16) -> Option<String> {
	Some(match tag {
		0x0000 => return None,
		0x0001 => String::from("PCM"),
		0x0003 => String::from("IEEE Float"),
		0x0006 => String::from("A-law"),
		0x0007 => String::from("mu-law"),
		0x000a => String::from("WMA Voice"),
		0x0050 => String::from("MP2"),
		0x0055 => String::from("MP3"),
		0x00ff | 0x1600 | 0x1601 | 0x1602 | 0x1610 | 0x706d => String::from("AAC"),
		0x0160 => String::from("WMA v1"),
		0x0161 => String::from("WMA v2"),
		0x0162 => String::from("WMA Pro"),
		0x0163 => String::from("WMA Lossless"),
		0x2000 => String::from("AC-3"),
		0x2001 => String::from("DTS"),
		0xf1ac => String::from("FLAC"),
		other => format!("0x{other:04X}"),
	})
}

/// Parses an ASF / WMA container for audio metadata, returning `None` for
/// video-bearing ASF/WMV files so `facts_video` handles them.
fn parse_asf_audio(path: &Path, bytes: &[u8]) -> Option<FactSheet> {
	if bytes.len() < 30 || bytes[..16] != ASF_HEADER_GUID {
		return None;
	}
	let mut pos = 16usize;
	let header_size = read_le_u64(bytes, &mut pos)?;
	if header_size < 30 {
		return None;
	}
	let num_objects = read_le_u32(bytes, &mut pos)? as usize;
	let header_end = usize::try_from(header_size)
		.unwrap_or(bytes.len())
		.min(bytes.len());

	let mut state = AsfAudioState::default();
	parse_asf_objects(&bytes[30..header_end], num_objects.min(ASF_MAX_OBJECTS), &mut state, 0);

	let ext = extension(path);
	let is_wma_ext = ext.as_deref() == Some("wma");
	if ext.as_deref() == Some("wmv") || (state.has_video && !is_wma_ext) {
		return None;
	}
	if !state.has_audio && !is_wma_ext {
		return None;
	}
	if state.meta.bitrate_kbps.is_none() {
		state.meta.bitrate_kbps = state.file_bitrate_kbps;
	}
	state.meta.format = Some(if ext.as_deref() == Some("asf") {
		"ASF audio"
	} else {
		"WMA audio"
	});
	state.meta.into_fact_sheet()
}

/// Walks a contiguous sequence of ASF GUID objects bounded by `max_count` and
/// [`ASF_MAX_DEPTH`].
fn parse_asf_objects(data: &[u8], max_count: usize, state: &mut AsfAudioState, depth: usize) {
	if depth >= ASF_MAX_DEPTH {
		return;
	}
	let mut pos = 0usize;
	for _ in 0..max_count.min(ASF_MAX_OBJECTS) {
		let Some(hdr_end) = pos.checked_add(24) else {
			break;
		};
		if hdr_end > data.len() {
			break;
		}
		let guid = &data[pos..pos + 16];
		let mut sz_pos = pos + 16;
		let Some(obj_size) = read_le_u64(data, &mut sz_pos) else {
			break;
		};
		if obj_size < 24 {
			break;
		}
		let obj_end = usize::try_from(obj_size)
			.ok()
			.and_then(|s| pos.checked_add(s))
			.unwrap_or(data.len())
			.min(data.len());
		if obj_end < hdr_end {
			break;
		}
		let payload = &data[hdr_end..obj_end];

		if guid == ASF_FILE_PROPS_GUID {
			parse_asf_file_props(payload, state);
		} else if guid == ASF_STREAM_PROPS_GUID {
			parse_asf_stream_props(payload, state);
		} else if guid == ASF_CONTENT_DESC_GUID {
			parse_asf_content_desc(payload, &mut state.meta);
		} else if guid == ASF_EXT_CONTENT_DESC_GUID {
			parse_asf_ext_content_desc(payload, state);
		} else if guid == ASF_HEADER_EXT_GUID {
			parse_asf_header_ext(payload, state, depth + 1);
		}

		if obj_end <= pos {
			break;
		}
		pos = obj_end;
	}
}

/// Parses an ASF Header Extension Object for nested metadata/stream objects.
fn parse_asf_header_ext(payload: &[u8], state: &mut AsfAudioState, depth: usize) {
	if payload.len() < 22 {
		return;
	}
	let mut pos = 18usize;
	let Some(ext_size) = read_le_u32(payload, &mut pos) else {
		return;
	};
	let ext_end = 22usize
		.checked_add(ext_size as usize)
		.unwrap_or(payload.len())
		.min(payload.len());
	parse_asf_objects(&payload[22..ext_end], ASF_MAX_OBJECTS, state, depth);
}

/// Parses an ASF File Properties Object for net play duration and fallback
/// maximum bitrate.
fn parse_asf_file_props(payload: &[u8], state: &mut AsfAudioState) {
	if payload.len() < 64 {
		return;
	}
	let mut p = 40usize;
	let Some(play_100ns) = read_le_u64(payload, &mut p) else {
		return;
	};
	let mut pr_pos = 56usize;
	let Some(preroll_ms) = read_le_u64(payload, &mut pr_pos) else {
		return;
	};
	let net_100ns = play_100ns.saturating_sub(preroll_ms.saturating_mul(10_000));
	if net_100ns > 0 {
		state.meta.duration_secs = Some(net_100ns as f64 / 10_000_000.0);
	}
	if payload.len() >= 80 {
		let mut br_pos = 76usize;
		if let Some(max_bps) = read_le_u32(payload, &mut br_pos)
			&& max_bps > 0
		{
			state.file_bitrate_kbps = Some((max_bps.saturating_add(500)) / 1000);
		}
	}
}

/// Parses an ASF Stream Properties Object (`ASF_Video_Media` or
/// `ASF_Audio_Media` with `WAVEFORMATEX`).
fn parse_asf_stream_props(payload: &[u8], state: &mut AsfAudioState) {
	if payload.len() < 54 {
		return;
	}
	let stream_type = &payload[..16];
	if stream_type == ASF_VIDEO_MEDIA_GUID {
		state.has_video = true;
		return;
	}
	if stream_type != ASF_AUDIO_MEDIA_GUID {
		return;
	}
	state.has_audio = true;
	let mut len_pos = 40usize;
	let Some(ts_len) = read_le_u32(payload, &mut len_pos) else {
		return;
	};
	let ts_end = 54usize
		.checked_add(ts_len as usize)
		.unwrap_or(payload.len())
		.min(payload.len());
	let fmt = &payload[54..ts_end];
	if fmt.len() < 8 {
		return;
	}
	let raw_tag = u16::from_le_bytes([fmt[0], fmt[1]]);
	let channels = u16::from_le_bytes([fmt[2], fmt[3]]);
	let sample_rate = u32::from_le_bytes([fmt[4], fmt[5], fmt[6], fmt[7]]);
	let avg_bytes_per_sec = if fmt.len() >= 12 {
		u32::from_le_bytes([fmt[8], fmt[9], fmt[10], fmt[11]])
	} else {
		0
	};
	let bits = if fmt.len() >= 16 {
		u16::from_le_bytes([fmt[14], fmt[15]])
	} else {
		0
	};
	let tag = if raw_tag == 0xfffe && fmt.len() >= 26 {
		u16::from_le_bytes([fmt[24], fmt[25]])
	} else {
		raw_tag
	};
	if state.meta.codec.is_none() {
		state.meta.codec = asf_audio_codec_name(tag);
	}
	if channels > 0 && state.meta.channels.is_none() {
		state.meta.channels = Some(format_channels(channels));
	}
	if sample_rate > 0 && state.meta.sample_rate_hz.is_none() {
		state.meta.sample_rate_hz = Some(sample_rate);
	}
	if avg_bytes_per_sec > 0 && state.meta.bitrate_kbps.is_none() {
		state.meta.bitrate_kbps = Some(((u64::from(avg_bytes_per_sec) * 8 + 500) / 1000) as u32);
	}
	if bits > 0 && state.meta.bits_per_sample.is_none() {
		state.meta.bits_per_sample = Some(bits);
	}
}

/// Parses an ASF Content Description Object (`Title`, `Author`, `Copyright`,
/// `Description`, `Rating`, each encoded as `UTF-16LE`).
fn parse_asf_content_desc(payload: &[u8], meta: &mut AudioMeta) {
	let mut pos = 0usize;
	let Some(title_len) = read_le_u16(payload, &mut pos) else {
		return;
	};
	let Some(author_len) = read_le_u16(payload, &mut pos) else {
		return;
	};
	let Some(copyright_len) = read_le_u16(payload, &mut pos) else {
		return;
	};
	let Some(desc_len) = read_le_u16(payload, &mut pos) else {
		return;
	};
	let Some(_rating_len) = read_le_u16(payload, &mut pos) else {
		return;
	};
	let Some(title_raw) = read_slice(payload, &mut pos, usize::from(title_len)) else {
		return;
	};
	if meta.title.is_none() {
		meta.title = clean_text(&decode_utf16(title_raw, false));
	}
	let Some(author_raw) = read_slice(payload, &mut pos, usize::from(author_len)) else {
		return;
	};
	if meta.artist.is_none() {
		meta.artist = clean_text(&decode_utf16(author_raw, false));
	}
	let Some(copyright_raw) = read_slice(payload, &mut pos, usize::from(copyright_len)) else {
		return;
	};
	if meta.copyright.is_none() {
		meta.copyright = clean_text(&decode_utf16(copyright_raw, false));
	}
	let Some(desc_raw) = read_slice(payload, &mut pos, usize::from(desc_len)) else {
		return;
	};
	if meta.comment.is_none() {
		meta.comment = clean_text(&decode_utf16(desc_raw, false));
	}
}

/// Decodes a scalar ASF Extended Content Description value (Unicode string or
/// integer `DWORD`/`QWORD`/`WORD`) into a clean display string.
fn decode_asf_scalar(val_type: u16, val_bytes: &[u8]) -> Option<String> {
	match val_type {
		0 => clean_text(&decode_utf16(val_bytes, false)),
		3 if val_bytes.len() >= 4 => {
			let n = u32::from_le_bytes([val_bytes[0], val_bytes[1], val_bytes[2], val_bytes[3]]);
			Some(n.to_string())
		},
		4 if val_bytes.len() >= 8 => {
			let n = u64::from_le_bytes([
				val_bytes[0],
				val_bytes[1],
				val_bytes[2],
				val_bytes[3],
				val_bytes[4],
				val_bytes[5],
				val_bytes[6],
				val_bytes[7],
			]);
			Some(n.to_string())
		},
		5 if val_bytes.len() >= 2 => {
			let n = u16::from_le_bytes([val_bytes[0], val_bytes[1]]);
			Some(n.to_string())
		},
		_ => None,
	}
}

/// Parses an ASF Extended Content Description Object (`WM/AlbumTitle`,
/// `WM/Year`, `WM/Genre`, `WM/TrackNumber`, `WM/AlbumArtist`, `WM/Picture`, …).
fn parse_asf_ext_content_desc(payload: &[u8], state: &mut AsfAudioState) {
	let mut pos = 0usize;
	let Some(count) = read_le_u16(payload, &mut pos) else {
		return;
	};
	for _ in 0..usize::from(count).min(ASF_MAX_DESCRIPTORS) {
		let Some(name_len) = read_le_u16(payload, &mut pos) else {
			break;
		};
		let Some(name_raw) = read_slice(payload, &mut pos, usize::from(name_len)) else {
			break;
		};
		let Some(val_type) = read_le_u16(payload, &mut pos) else {
			break;
		};
		let Some(val_len) = read_le_u16(payload, &mut pos) else {
			break;
		};
		let Some(val_bytes) = read_slice(payload, &mut pos, usize::from(val_len)) else {
			break;
		};
		let Some(name) = clean_text(&decode_utf16(name_raw, false)) else {
			continue;
		};
		if name.eq_ignore_ascii_case("WM/Picture") && val_type == 1 {
			parse_asf_wm_picture(val_bytes, &mut state.meta, &mut state.cover_is_front);
			continue;
		}
		let Some(val) = decode_asf_scalar(val_type, val_bytes) else {
			continue;
		};
		if name.eq_ignore_ascii_case("WM/AlbumTitle") {
			if state.meta.album.is_none() {
				state.meta.album = Some(val);
			}
		} else if name.eq_ignore_ascii_case("WM/AlbumArtist") {
			if state.meta.album_artist.is_none() {
				state.meta.album_artist = Some(val);
			}
		} else if name.eq_ignore_ascii_case("WM/Year") {
			if state.meta.date.is_none() {
				state.meta.date = Some(val);
			}
		} else if name.eq_ignore_ascii_case("WM/Genre") {
			if state.meta.genre.is_none() {
				state.meta.genre = decode_id3_genre(&val);
			}
		} else if name.eq_ignore_ascii_case("WM/TrackNumber") {
			if state.meta.track.is_none() {
				state.meta.track = Some(val);
			}
		} else if name.eq_ignore_ascii_case("Title") {
			if state.meta.title.is_none() {
				state.meta.title = Some(val);
			}
		} else if name.eq_ignore_ascii_case("Author") {
			if state.meta.artist.is_none() {
				state.meta.artist = Some(val);
			}
		} else if name.eq_ignore_ascii_case("Copyright") {
			if state.meta.copyright.is_none() {
				state.meta.copyright = Some(val);
			}
		} else if name.eq_ignore_ascii_case("Description") && state.meta.comment.is_none() {
			state.meta.comment = Some(val);
		}
	}
}

/// Parses an ASF `WM/Picture` binary descriptor payload.
fn parse_asf_wm_picture(data: &[u8], meta: &mut AudioMeta, cover_is_front: &mut bool) {
	if data.len() < 5 {
		return;
	}
	let pic_type = data[0];
	let pic_len = u32::from_le_bytes([data[1], data[2], data[3], data[4]]) as usize;
	let Some((mime_bytes, after_mime)) = split_id3_nul(1, &data[5..]) else {
		return;
	};
	if decode_utf16(mime_bytes, false).trim() == "-->" {
		return;
	}
	let Some((_, after_desc)) = split_id3_nul(1, after_mime) else {
		return;
	};
	if pic_len == 0 {
		return;
	}
	let Some(img) = after_desc.get(..pic_len) else {
		return;
	};
	store_cover(meta, cover_is_front, pic_type == 3, img);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
	use stencil_encoding::base64::{Engine as _, STANDARD};

	use super::*;

	/// Looks up the value of row `label` in `sheet`.
	fn row<'a>(sheet: &'a FactSheet, label: &str) -> Option<&'a str> {
		sheet
			.rows
			.iter()
			.find(|r| r.label == label)
			.map(|r| r.value.as_str())
	}

	/// Encodes `v` as a 4-byte `ID3v2` synchsafe integer.
	const fn to_synchsafe(v: u32) -> [u8; 4] {
		[
			((v >> 21) & 0x7f) as u8,
			((v >> 14) & 0x7f) as u8,
			((v >> 7) & 0x7f) as u8,
			(v & 0x7f) as u8,
		]
	}

	/// Applies `ID3v2` unsynchronization (`0xff` followed by `0x00` or
	/// `0xe0..=0xff`).
	fn apply_unsync(data: &[u8]) -> Vec<u8> {
		let mut out = Vec::with_capacity(data.len() + 8);
		for (i, &b) in data.iter().enumerate() {
			out.push(b);
			if b == 0xff
				&& data
					.get(i + 1)
					.is_some_and(|&next| next == 0x00 || (next & 0xe0) == 0xe0)
			{
				out.push(0x00);
			}
		}
		out
	}

	/// Builds one `ID3v2.3` or `ID3v2.4` frame.
	fn id3v2_frame(major: u8, id: [u8; 4], flags_lo: u8, payload: &[u8]) -> Vec<u8> {
		let mut out = Vec::with_capacity(10 + payload.len());
		out.extend_from_slice(&id);
		let sz = payload.len() as u32;
		if major == 4 {
			out.extend_from_slice(&to_synchsafe(sz));
		} else {
			out.extend_from_slice(&sz.to_be_bytes());
		}
		out.push(0);
		out.push(flags_lo);
		out.extend_from_slice(payload);
		out
	}

	/// Wraps `body` in a 10-byte `ID3v2` header.
	fn id3v2_tag(major: u8, flags: u8, body: &[u8]) -> Vec<u8> {
		let mut out = Vec::with_capacity(10 + body.len());
		out.extend_from_slice(b"ID3");
		out.push(major);
		out.push(0);
		out.push(flags);
		out.extend_from_slice(&to_synchsafe(body.len() as u32));
		out.extend_from_slice(body);
		out
	}

	/// Builds a 128-byte `ID3v1.1` tail.
	fn id3v1_tail(
		title: &str,
		artist: &str,
		album: &str,
		year: &str,
		comment: &str,
		track: u8,
		genre: u8,
	) -> Vec<u8> {
		let mut tag = vec![0u8; 128];
		tag[0..3].copy_from_slice(b"TAG");
		let copy_pad = |dst: &mut [u8], src: &str| {
			let b = src.as_bytes();
			let n = b.len().min(dst.len());
			dst[..n].copy_from_slice(&b[..n]);
		};
		copy_pad(&mut tag[3..33], title);
		copy_pad(&mut tag[33..63], artist);
		copy_pad(&mut tag[63..93], album);
		copy_pad(&mut tag[93..97], year);
		copy_pad(&mut tag[97..125], comment);
		tag[125] = 0;
		tag[126] = track;
		tag[127] = genre;
		tag
	}

	/// Builds a minimal MPEG-1 Layer III 128 kbps 44.1 kHz Stereo frame with a
	/// `Xing` header reporting `frames` and `total_bytes`.
	fn mpeg1_l3_xing_frame(frames: u32, total_bytes: u32) -> Vec<u8> {
		let mut frame = vec![0u8; 417];
		// Sync + MPEG-1 + Layer III + no CRC, 128 kbps + 44.1 kHz + no pad,
		// Stereo.
		frame[0] = 0xff;
		frame[1] = 0xfb;
		frame[2] = 0x90;
		frame[3] = 0x00;
		// Side info for MPEG-1 Stereo is 32 bytes -> Xing at offset 36.
		frame[36..40].copy_from_slice(b"Xing");
		frame[40..44].copy_from_slice(&0x0000_0003u32.to_be_bytes());
		frame[44..48].copy_from_slice(&frames.to_be_bytes());
		frame[48..52].copy_from_slice(&total_bytes.to_be_bytes());
		frame
	}

	/// Builds a `FLAC` `PICTURE` metadata payload.
	fn flac_picture_payload(pic_type: u32, mime: &[u8], desc: &[u8], img: &[u8]) -> Vec<u8> {
		let mut out = Vec::new();
		out.extend_from_slice(&pic_type.to_be_bytes());
		out.extend_from_slice(&(mime.len() as u32).to_be_bytes());
		out.extend_from_slice(mime);
		out.extend_from_slice(&(desc.len() as u32).to_be_bytes());
		out.extend_from_slice(desc);
		out.extend_from_slice(&[0u8; 16]);
		out.extend_from_slice(&(img.len() as u32).to_be_bytes());
		out.extend_from_slice(img);
		out
	}

	/// Builds a Vorbis comment payload (`vendor` + `entries`).
	fn vorbis_comment_payload(vendor: &str, entries: &[String]) -> Vec<u8> {
		let mut out = Vec::new();
		out.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
		out.extend_from_slice(vendor.as_bytes());
		out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
		for entry in entries {
			out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
			out.extend_from_slice(entry.as_bytes());
		}
		out
	}

	/// Builds one `OggS` page containing a single packet (or slice of a packet).
	fn ogg_page(
		header_type: u8,
		granule: u64,
		serial: u32,
		seq: u32,
		payload: &[u8],
		continued_to_next: bool,
	) -> Vec<u8> {
		let mut segs = Vec::new();
		let mut rem = payload.len();
		while rem >= 255 {
			segs.push(255u8);
			rem -= 255;
		}
		if !continued_to_next || rem > 0 {
			segs.push(rem as u8);
		}
		let mut page = Vec::with_capacity(27 + segs.len() + payload.len());
		page.extend_from_slice(b"OggS");
		page.push(0);
		page.push(header_type);
		page.extend_from_slice(&granule.to_le_bytes());
		page.extend_from_slice(&serial.to_le_bytes());
		page.extend_from_slice(&seq.to_le_bytes());
		page.extend_from_slice(&0u32.to_le_bytes());
		page.push(segs.len() as u8);
		page.extend_from_slice(&segs);
		page.extend_from_slice(payload);
		page
	}

	/// Builds an ISO-BMFF box (`size` + `fourcc` + `payload`).
	fn mp4_box(fourcc: [u8; 4], payload: &[u8]) -> Vec<u8> {
		let mut out = Vec::with_capacity(8 + payload.len());
		out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
		out.extend_from_slice(&fourcc);
		out.extend_from_slice(payload);
		out
	}

	/// Builds a RIFF chunk with word-alignment padding.
	fn riff_chunk(id: [u8; 4], payload: &[u8]) -> Vec<u8> {
		let mut out = Vec::with_capacity(8 + payload.len() + 1);
		out.extend_from_slice(&id);
		out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
		out.extend_from_slice(payload);
		if !payload.len().is_multiple_of(2) {
			out.push(0);
		}
		out
	}

	#[test]
	fn id3v1_only_mp3_tags_and_mpeg_frame() {
		// 100 CBR frames of 417 bytes @ 128 kbps => 41,700 bytes => 2.606 s =>
		// "0:03".
		let mut data = Vec::new();
		for _ in 0..100 {
			let mut frame = vec![0u8; 417];
			frame[0] = 0xff;
			frame[1] = 0xfb;
			frame[2] = 0x90;
			frame[3] = 0x40; // Joint Stereo
			data.extend_from_slice(&frame);
		}
		data.extend_from_slice(&id3v1_tail(
			"Midnight Drive",
			"Neon Pulse",
			"Nightfall",
			"1989",
			"Classic tape",
			4,
			52, // Electronic
		));

		let sheet = extract(Path::new("drive.mp3"), &data).expect("ID3v1 MP3");
		assert_eq!(sheet.kind.as_deref(), Some("MP3 audio"));
		assert_eq!(row(&sheet, "Title"), Some("Midnight Drive"));
		assert_eq!(row(&sheet, "Artist"), Some("Neon Pulse"));
		assert_eq!(row(&sheet, "Album"), Some("Nightfall"));
		assert_eq!(row(&sheet, "Date"), Some("1989"));
		assert_eq!(row(&sheet, "Track"), Some("4"));
		assert_eq!(row(&sheet, "Genre"), Some("Electronic"));
		assert_eq!(row(&sheet, "Duration"), Some("0:03"));
		assert_eq!(row(&sheet, "Codec"), Some("MPEG-1 Layer III"));
		assert_eq!(row(&sheet, "Bitrate"), Some("128 kbps"));
		assert_eq!(row(&sheet, "Sample rate"), Some("44.1 kHz"));
		assert_eq!(row(&sheet, "Channels"), Some("Joint Stereo"));
		assert_eq!(row(&sheet, "Comment"), Some("Classic tape"));
		assert!(sheet.cover.is_none());
	}

	#[test]
	fn id3v23_encodings_apic_cover_and_id3v1_fallback() {
		let cover_bytes = b"\xff\xd8\xff\xe0FAKEJPEGDATA\xff\xd9";
		let mut body = Vec::new();

		// TIT2: UTF-16 with LE BOM.
		let mut tit2 = vec![1u8, 0xff, 0xfe];
		for u in "Café Lights".encode_utf16() {
			tit2.extend_from_slice(&u.to_le_bytes());
		}
		body.extend_from_slice(&id3v2_frame(3, *b"TIT2", 0, &tit2));

		// TPE1: ISO-8859-1 (Latin-1).
		let mut tpe1 = vec![0u8];
		tpe1.extend_from_slice(b"Bj\xf6rk");
		body.extend_from_slice(&id3v2_frame(3, *b"TPE1", 0, &tpe1));

		// TALB: UTF-16BE without BOM (encoding 2).
		let mut talb = vec![2u8];
		for u in "Homogenic".encode_utf16() {
			talb.extend_from_slice(&u.to_be_bytes());
		}
		body.extend_from_slice(&id3v2_frame(3, *b"TALB", 0, &talb));

		// TYER: Latin-1.
		body.extend_from_slice(&id3v2_frame(3, *b"TYER", 0, b"\x001997"));

		// TRCK: Latin-1.
		body.extend_from_slice(&id3v2_frame(3, *b"TRCK", 0, b"\x002/10"));

		// TCON: numeric ID3v1 genre in parens (17 = Rock).
		body.extend_from_slice(&id3v2_frame(3, *b"TCON", 0, b"\x00(17)"));

		// APIC: UTF-16 BOM description + front cover (type 3).
		let mut apic = vec![1u8];
		apic.extend_from_slice(b"image/jpeg\0");
		apic.push(3); // Cover (front)
		apic.extend_from_slice(&[0xff, 0xfe, b'C', 0x00, 0x00, 0x00]); // "C\0" UTF-16LE
		apic.extend_from_slice(cover_bytes);
		body.extend_from_slice(&id3v2_frame(3, *b"APIC", 0, &apic));

		// Tag-level unsynchronization on ID3v2.3!
		let unsynced_body = apply_unsync(&body);
		let mut file = id3v2_tag(3, 0x80, &unsynced_body);
		// Xing header: 5000 frames @ 44.1 kHz => 5000 * 1152 / 44100 = 130.61s =>
		// "2:11".
		file.extend_from_slice(&mpeg1_l3_xing_frame(5000, 2_085_000));
		// ID3v1 fallback supplies Comment which ID3v2 omitted.
		file.extend_from_slice(&id3v1_tail(
			"Ignored",
			"Ignored",
			"Ignored",
			"1990",
			"Vinyl rip",
			9,
			13,
		));

		let sheet = extract(Path::new("song.mp3"), &file).expect("ID3v2.3 MP3");
		assert_eq!(sheet.kind.as_deref(), Some("MP3 audio"));
		assert_eq!(row(&sheet, "Title"), Some("Café Lights"));
		assert_eq!(row(&sheet, "Artist"), Some("Björk"));
		assert_eq!(row(&sheet, "Album"), Some("Homogenic"));
		assert_eq!(row(&sheet, "Date"), Some("1997"));
		assert_eq!(row(&sheet, "Track"), Some("2/10"));
		assert_eq!(row(&sheet, "Genre"), Some("Rock"));
		assert_eq!(row(&sheet, "Duration"), Some("2:11"));
		assert_eq!(row(&sheet, "Bitrate"), Some("128 kbps"));
		assert_eq!(row(&sheet, "Sample rate"), Some("44.1 kHz"));
		assert_eq!(row(&sheet, "Channels"), Some("Stereo"));
		assert_eq!(row(&sheet, "Comment"), Some("Vinyl rip"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));
	}

	#[test]
	fn id3v24_utf8_per_frame_unsync_and_apic() {
		let cover_bytes = b"\x89PNG\r\n\x1a\n\xff\xe1PNGDATA\xff\x00END";
		let mut body = Vec::new();
		body.extend_from_slice(&id3v2_frame(4, *b"TIT2", 0, b"\x03Tokyo Rain"));
		body.extend_from_slice(&id3v2_frame(4, *b"TPE1", 0, b"\x03Haruka"));
		body.extend_from_slice(&id3v2_frame(4, *b"TALB", 0, b"\x03Neon"));
		body.extend_from_slice(&id3v2_frame(4, *b"TDRC", 0, b"\x032024-05-10"));
		body.extend_from_slice(&id3v2_frame(4, *b"TRCK", 0, b"\x031/8"));
		body.extend_from_slice(&id3v2_frame(4, *b"TCON", 0, b"\x038")); // Jazz

		// Per-frame unsync (bit 1 = 0x02) + data length indicator (bit 0 = 0x01).
		let mut raw_apic = vec![3u8];
		raw_apic.extend_from_slice(b"image/png\0");
		raw_apic.push(3);
		raw_apic.extend_from_slice(b"front\0");
		raw_apic.extend_from_slice(cover_bytes);
		let mut apic_payload = Vec::new();
		apic_payload.extend_from_slice(&to_synchsafe(raw_apic.len() as u32));
		apic_payload.extend_from_slice(&apply_unsync(&raw_apic));
		body.extend_from_slice(&id3v2_frame(4, *b"APIC", 0x03, &apic_payload));

		let file = id3v2_tag(4, 0x00, &body);
		let sheet = extract(Path::new("tokyo.mp3"), &file).expect("ID3v2.4 MP3");
		assert_eq!(row(&sheet, "Title"), Some("Tokyo Rain"));
		assert_eq!(row(&sheet, "Artist"), Some("Haruka"));
		assert_eq!(row(&sheet, "Album"), Some("Neon"));
		assert_eq!(row(&sheet, "Date"), Some("2024-05-10"));
		assert_eq!(row(&sheet, "Track"), Some("1/8"));
		assert_eq!(row(&sheet, "Genre"), Some("Jazz"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));
	}

	#[test]
	fn flac_streaminfo_vorbis_comment_and_picture() {
		let cover_bytes = b"\x89PNG\r\n\x1a\nFLACCOVER";
		let mut file = b"fLaC".to_vec();

		// STREAMINFO (block 0, 34 bytes): 48 kHz, 2 ch, 24-bit, 5_760_000 samples
		// (2:00).
		let mut si = vec![0u8; 34];
		let sample_rate: u64 = 48_000;
		let channels_m1: u64 = 1; // 2 channels
		let bps_m1: u64 = 23; // 24-bit
		let total_samples: u64 = 48_000 * 120; // 120 s => 2:00
		let packed = (sample_rate << 44) | (channels_m1 << 41) | (bps_m1 << 36) | total_samples;
		si[10..18].copy_from_slice(&packed.to_be_bytes());
		file.push(0); // not last, type 0
		file.extend_from_slice(&(si.len() as u32).to_be_bytes()[1..]);
		file.extend_from_slice(&si);

		// VORBIS_COMMENT (block 4).
		let vc = vorbis_comment_payload("reference libFLAC", &[
			String::from("TITLE=Crystal Lake"),
			String::from("ARTIST=Aurora"),
			String::from("ALBUM=Glacier"),
			String::from("DATE=2023"),
			String::from("TRACKNUMBER=5"),
			String::from("TRACKTOTAL=12"),
			String::from("GENRE=Ambient"),
		]);
		file.push(4); // not last, type 4
		file.extend_from_slice(&(vc.len() as u32).to_be_bytes()[1..]);
		file.extend_from_slice(&vc);

		// PICTURE (block 6, last).
		let pic = flac_picture_payload(3, b"image/png", b"Cover", cover_bytes);
		file.push(0x80 | 6); // last, type 6
		file.extend_from_slice(&(pic.len() as u32).to_be_bytes()[1..]);
		file.extend_from_slice(&pic);

		let sheet = extract(Path::new("lake.flac"), &file).expect("FLAC");
		assert_eq!(sheet.kind.as_deref(), Some("FLAC audio"));
		assert_eq!(row(&sheet, "Title"), Some("Crystal Lake"));
		assert_eq!(row(&sheet, "Artist"), Some("Aurora"));
		assert_eq!(row(&sheet, "Album"), Some("Glacier"));
		assert_eq!(row(&sheet, "Date"), Some("2023"));
		assert_eq!(row(&sheet, "Track"), Some("5/12"));
		assert_eq!(row(&sheet, "Genre"), Some("Ambient"));
		assert_eq!(row(&sheet, "Duration"), Some("2:00"));
		assert_eq!(row(&sheet, "Codec"), Some("FLAC"));
		assert_eq!(row(&sheet, "Sample rate"), Some("48 kHz"));
		assert_eq!(row(&sheet, "Bit depth"), Some("24-bit"));
		assert_eq!(row(&sheet, "Channels"), Some("Stereo"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));
	}

	#[test]
	fn id3v22_three_char_frames_and_pic_cover() {
		let cover_bytes = b"\xff\xd8\xff\xe0V22COVER\xff\xd9";
		let frame22 = |id: &[u8; 3], payload: &[u8]| -> Vec<u8> {
			let mut out = Vec::with_capacity(6 + payload.len());
			out.extend_from_slice(id);
			let sz = (payload.len() as u32).to_be_bytes();
			out.extend_from_slice(&sz[1..]);
			out.extend_from_slice(payload);
			out
		};
		let mut body = Vec::new();
		body.extend_from_slice(&frame22(b"TT2", b"\x00Legacy Track"));
		body.extend_from_slice(&frame22(b"TP1", b"\x00Retro Band"));
		body.extend_from_slice(&frame22(b"TAL", b"\x00Archive"));
		body.extend_from_slice(&frame22(b"TYE", b"\x001995"));
		body.extend_from_slice(&frame22(b"TRK", b"\x001/12"));
		body.extend_from_slice(&frame22(b"TCO", b"\x00(8)"));
		let mut pic = vec![0u8];
		pic.extend_from_slice(b"JPG");
		pic.push(3);
		pic.push(0);
		pic.extend_from_slice(cover_bytes);
		body.extend_from_slice(&frame22(b"PIC", &pic));

		let file = id3v2_tag(2, 0, &body);
		let sheet = extract(Path::new("legacy.mp3"), &file).expect("ID3v2.2 MP3");
		assert_eq!(row(&sheet, "Title"), Some("Legacy Track"));
		assert_eq!(row(&sheet, "Artist"), Some("Retro Band"));
		assert_eq!(row(&sheet, "Album"), Some("Archive"));
		assert_eq!(row(&sheet, "Date"), Some("1995"));
		assert_eq!(row(&sheet, "Track"), Some("1/12"));
		assert_eq!(row(&sheet, "Genre"), Some("Jazz"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));
	}

	#[test]
	fn ogg_vorbis_multipage_comments_cover_and_duration() {
		let cover_bytes = b"\xff\xd8\xff\xe0VORBISCOVERPAYLOAD0123456789ABCDEF0123456789\xff\xd9";
		let pic_b64 = STANDARD.encode(flac_picture_payload(3, b"image/jpeg", b"", cover_bytes));

		// Identification packet (\x01vorbis, 30 bytes): 2 ch, 44100 Hz, 192000
		// bps.
		let mut ident = vec![0u8; 30];
		ident[0..7].copy_from_slice(b"\x01vorbis");
		ident[11] = 2;
		ident[12..16].copy_from_slice(&44_100u32.to_le_bytes());
		ident[20..24].copy_from_slice(&192_000i32.to_le_bytes());

		// Comment packet (\x03vorbis + Vorbis comments + METADATA_BLOCK_PICTURE).
		let mut comments = b"\x03vorbis".to_vec();
		comments.extend_from_slice(&vorbis_comment_payload("libvorbis", &[
			String::from("TITLE=Forest Walk"),
			String::from("ARTIST=Pinecone"),
			String::from("ALBUM=Woods"),
			String::from("DATE=2021"),
			String::from("TRACKNUMBER=3"),
			String::from("GENRE=Folk"),
			format!("METADATA_BLOCK_PICTURE={pic_b64}"),
		]));
		assert!(comments.len() > 255, "comment packet must span multiple Ogg pages");

		let serial = 0x1234_5678;
		let mut file = Vec::new();
		file.extend_from_slice(&ogg_page(0x02, 0, serial, 0, &ident, false));
		file.extend_from_slice(&ogg_page(0x00, 0, serial, 1, &comments[..255], true));
		file.extend_from_slice(&ogg_page(0x01, 0, serial, 2, &comments[255..], false));
		// Final EOS page with granule = 44100 * 95 => 1:35.
		file.extend_from_slice(&ogg_page(0x04, 44_100 * 95, serial, 3, b"audio", false));

		let sheet = extract(Path::new("walk.ogg"), &file).expect("Ogg Vorbis");
		assert_eq!(sheet.kind.as_deref(), Some("Ogg Vorbis audio"));
		assert_eq!(row(&sheet, "Title"), Some("Forest Walk"));
		assert_eq!(row(&sheet, "Artist"), Some("Pinecone"));
		assert_eq!(row(&sheet, "Album"), Some("Woods"));
		assert_eq!(row(&sheet, "Date"), Some("2021"));
		assert_eq!(row(&sheet, "Track"), Some("3"));
		assert_eq!(row(&sheet, "Genre"), Some("Folk"));
		assert_eq!(row(&sheet, "Duration"), Some("1:35"));
		assert_eq!(row(&sheet, "Codec"), Some("Vorbis"));
		assert_eq!(row(&sheet, "Bitrate"), Some("192 kbps"));
		assert_eq!(row(&sheet, "Sample rate"), Some("44.1 kHz"));
		assert_eq!(row(&sheet, "Channels"), Some("Stereo"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));
	}

	#[test]
	fn ogg_opus_head_tags_cover_and_preskip_duration() {
		let cover_bytes = b"\x89PNG\r\n\x1a\nOPUSCOVER";
		let pic_b64 = STANDARD.encode(flac_picture_payload(3, b"image/png", b"Front", cover_bytes));

		// OpusHead (19 bytes): version 1, 2 channels, pre-skip 312, input SR
		// 48000.
		let mut head = vec![0u8; 19];
		head[0..8].copy_from_slice(b"OpusHead");
		head[8] = 1;
		head[9] = 2;
		head[10..12].copy_from_slice(&312u16.to_le_bytes());
		head[12..16].copy_from_slice(&48_000u32.to_le_bytes());

		let mut tags = b"OpusTags".to_vec();
		tags.extend_from_slice(&vorbis_comment_payload("libopus", &[
			String::from("TITLE=Cloudburst"),
			String::from("ARTIST=Nimbus"),
			String::from("ALBUM=Skyline"),
			String::from("DATE=2025"),
			String::from("TRACKNUMBER=7"),
			String::from("GENRE=Electronic"),
			format!("METADATA_BLOCK_PICTURE={pic_b64}"),
		]));

		let serial = 0xabcd_0001;
		let mut file = Vec::new();
		file.extend_from_slice(&ogg_page(0x02, 0, serial, 0, &head, false));
		file.extend_from_slice(&ogg_page(0x00, 0, serial, 1, &tags, false));
		// Granule at 48 kHz: pre_skip (312) + 48000 * 65 => 1:05.
		file.extend_from_slice(&ogg_page(0x04, 312 + 48_000 * 65, serial, 2, b"opus", false));

		let sheet = extract(Path::new("cloud.opus"), &file).expect("Ogg Opus");
		assert_eq!(sheet.kind.as_deref(), Some("Ogg Opus audio"));
		assert_eq!(row(&sheet, "Title"), Some("Cloudburst"));
		assert_eq!(row(&sheet, "Artist"), Some("Nimbus"));
		assert_eq!(row(&sheet, "Album"), Some("Skyline"));
		assert_eq!(row(&sheet, "Date"), Some("2025"));
		assert_eq!(row(&sheet, "Track"), Some("7"));
		assert_eq!(row(&sheet, "Genre"), Some("Electronic"));
		assert_eq!(row(&sheet, "Duration"), Some("1:05"));
		assert_eq!(row(&sheet, "Codec"), Some("Opus"));
		assert_eq!(row(&sheet, "Sample rate"), Some("48 kHz"));
		assert_eq!(row(&sheet, "Channels"), Some("Stereo"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));
	}

	#[test]
	fn mp4_m4a_ilst_tags_cover_mvhd_and_mp4a_info() {
		let cover_bytes = b"\xff\xd8\xff\xe0M4ACOVER\xff\xd9";

		let ftyp = mp4_box(*b"ftyp", b"M4A \x00\x00\x00\x00M4A mp42isom");

		// mvhd v0: timescale 1000, duration 222_000 => 3:42.
		let mut mvhd_payload = vec![0u8; 20];
		mvhd_payload[12..16].copy_from_slice(&1000u32.to_be_bytes());
		mvhd_payload[16..20].copy_from_slice(&222_000u32.to_be_bytes());
		let mvhd = mp4_box(*b"mvhd", &mvhd_payload);

		// trak -> mdia -> (hdlr=soun, minf -> stbl -> stsd -> mp4a + esds).
		let mut hdlr_payload = vec![0u8; 16];
		hdlr_payload[8..12].copy_from_slice(b"soun");
		let hdlr = mp4_box(*b"hdlr", &hdlr_payload);

		// esds with ES_Descriptor (0x03) -> DecoderConfigDescriptor (0x04)
		// avgBitrate 256000.
		let mut dcd = vec![0u8; 13];
		dcd[0] = 0x40;
		dcd[1] = 0x15;
		dcd[5..9].copy_from_slice(&256_000u32.to_be_bytes());
		dcd[9..13].copy_from_slice(&256_000u32.to_be_bytes());
		let mut esd_body = vec![0x00, 0x01, 0x00, 0x04, dcd.len() as u8];
		esd_body.extend_from_slice(&dcd);
		let mut esds_payload = vec![0u8; 4]; // FullBox ver+flags
		esds_payload.push(0x03);
		esds_payload.push(esd_body.len() as u8);
		esds_payload.extend_from_slice(&esd_body);
		let esds = mp4_box(*b"esds", &esds_payload);

		let mut mp4a_payload = vec![0u8; 28];
		mp4a_payload[16..18].copy_from_slice(&2u16.to_be_bytes());
		mp4a_payload[18..20].copy_from_slice(&16u16.to_be_bytes());
		mp4a_payload[24..28].copy_from_slice(&(44_100u32 << 16).to_be_bytes());
		mp4a_payload.extend_from_slice(&esds);
		let mp4a = mp4_box(*b"mp4a", &mp4a_payload);

		let mut stsd_payload = vec![0u8; 8];
		stsd_payload[4..8].copy_from_slice(&1u32.to_be_bytes());
		stsd_payload.extend_from_slice(&mp4a);
		let stsd = mp4_box(*b"stsd", &stsd_payload);
		let stbl = mp4_box(*b"stbl", &stsd);
		let minf = mp4_box(*b"minf", &stbl);
		let mut mdia_body = Vec::new();
		mdia_body.extend_from_slice(&hdlr);
		mdia_body.extend_from_slice(&minf);
		let mdia = mp4_box(*b"mdia", &mdia_body);
		let trak = mp4_box(*b"trak", &mdia);

		// udta -> meta (FullBox) -> ilst.
		let data_box = |dtype: u32, val: &[u8]| -> Vec<u8> {
			let mut p = Vec::with_capacity(8 + val.len());
			p.extend_from_slice(&dtype.to_be_bytes());
			p.extend_from_slice(&0u32.to_be_bytes());
			p.extend_from_slice(val);
			mp4_box(*b"data", &p)
		};
		let mut ilst_body = Vec::new();
		ilst_body.extend_from_slice(&mp4_box(*b"\xa9nam", &data_box(1, b"Golden Hour")));
		ilst_body.extend_from_slice(&mp4_box(*b"\xa9ART", &data_box(1, b"Solstice")));
		ilst_body.extend_from_slice(&mp4_box(*b"\xa9alb", &data_box(1, b"Equinox")));
		ilst_body.extend_from_slice(&mp4_box(*b"\xa9day", &data_box(1, b"2024")));
		ilst_body.extend_from_slice(&mp4_box(*b"trkn", &data_box(0, &[0, 0, 0, 3, 0, 10, 0, 0])));
		// gnre is 1-based ID3v1 genre: 14 -> index 13 -> "Pop".
		ilst_body.extend_from_slice(&mp4_box(*b"gnre", &data_box(0, &[0, 14])));
		ilst_body.extend_from_slice(&mp4_box(*b"covr", &data_box(13, cover_bytes)));
		let ilst = mp4_box(*b"ilst", &ilst_body);

		let mut meta_body = vec![0u8; 4]; // FullBox ver+flags
		meta_body.extend_from_slice(&ilst);
		let meta = mp4_box(*b"meta", &meta_body);
		let udta = mp4_box(*b"udta", &meta);

		let mut moov_body = Vec::new();
		moov_body.extend_from_slice(&mvhd);
		moov_body.extend_from_slice(&trak);
		moov_body.extend_from_slice(&udta);
		let moov = mp4_box(*b"moov", &moov_body);

		let mut file = Vec::new();
		file.extend_from_slice(&ftyp);
		file.extend_from_slice(&moov);

		let sheet = extract(Path::new("golden.m4a"), &file).expect("M4A");
		assert_eq!(sheet.kind.as_deref(), Some("M4A audio"));
		assert_eq!(row(&sheet, "Title"), Some("Golden Hour"));
		assert_eq!(row(&sheet, "Artist"), Some("Solstice"));
		assert_eq!(row(&sheet, "Album"), Some("Equinox"));
		assert_eq!(row(&sheet, "Date"), Some("2024"));
		assert_eq!(row(&sheet, "Track"), Some("3/10"));
		assert_eq!(row(&sheet, "Genre"), Some("Pop"));
		assert_eq!(row(&sheet, "Duration"), Some("3:42"));
		assert_eq!(row(&sheet, "Codec"), Some("AAC"));
		assert_eq!(row(&sheet, "Bitrate"), Some("256 kbps"));
		assert_eq!(row(&sheet, "Sample rate"), Some("44.1 kHz"));
		assert_eq!(row(&sheet, "Channels"), Some("Stereo"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));
	}

	#[test]
	fn mp4_with_video_track_is_ignored_for_video_provider() {
		let ftyp = mp4_box(*b"ftyp", b"mp42\x00\x00\x00\x00mp42isom");
		let mut hdlr_payload = vec![0u8; 16];
		hdlr_payload[8..12].copy_from_slice(b"vide");
		let mdia = mp4_box(*b"mdia", &mp4_box(*b"hdlr", &hdlr_payload));
		let trak = mp4_box(*b"trak", &mdia);
		let moov = mp4_box(*b"moov", &trak);
		let mut file = Vec::new();
		file.extend_from_slice(&ftyp);
		file.extend_from_slice(&moov);

		assert!(extract(Path::new("movie.mp4"), &file).is_none());
	}

	#[test]
	fn wav_fmt_data_list_info_and_embedded_id3_cover() {
		let cover_bytes = b"\x89PNG\r\n\x1a\nWAVCOVER";

		// fmt chunk: PCM (1), 2 ch, 44100 Hz, 16-bit => byte_rate = 176_400.
		let mut fmt_body = vec![0u8; 16];
		fmt_body[0..2].copy_from_slice(&1u16.to_le_bytes());
		fmt_body[2..4].copy_from_slice(&2u16.to_le_bytes());
		fmt_body[4..8].copy_from_slice(&44_100u32.to_le_bytes());
		fmt_body[8..12].copy_from_slice(&176_400u32.to_le_bytes());
		fmt_body[12..14].copy_from_slice(&4u16.to_le_bytes());
		fmt_body[14..16].copy_from_slice(&16u16.to_le_bytes());
		let fmt_chunk = riff_chunk(*b"fmt ", &fmt_body);

		// LIST/INFO chunk.
		let mut info = b"INFO".to_vec();
		info.extend_from_slice(&riff_chunk(*b"INAM", b"Studio Master\0"));
		info.extend_from_slice(&riff_chunk(*b"IART", b"Analog Trio\0"));
		info.extend_from_slice(&riff_chunk(*b"IPRD", b"Sessions\0"));
		info.extend_from_slice(&riff_chunk(*b"ICRD", b"2022\0"));
		info.extend_from_slice(&riff_chunk(*b"IGNR", b"Jazz\0"));
		info.extend_from_slice(&riff_chunk(*b"ITRK", b"6\0"));
		let list_chunk = riff_chunk(*b"LIST", &info);

		// Embedded `id3 ` chunk with APIC cover art.
		let mut apic = vec![3u8];
		apic.extend_from_slice(b"image/png\0");
		apic.push(3);
		apic.extend_from_slice(b"\0");
		apic.extend_from_slice(cover_bytes);
		let id3 = id3v2_tag(4, 0, &id3v2_frame(4, *b"APIC", 0, &apic));
		let id3_chunk = riff_chunk(*b"id3 ", &id3);

		// data chunk: declare 10 seconds (1_764_000 bytes) in header after
		// metadata.
		let mut data_header = b"data".to_vec();
		data_header.extend_from_slice(&1_764_000u32.to_le_bytes());

		let mut wave = Vec::new();
		wave.extend_from_slice(&fmt_chunk);
		wave.extend_from_slice(&list_chunk);
		wave.extend_from_slice(&id3_chunk);
		wave.extend_from_slice(&data_header);

		let mut file = Vec::new();
		file.extend_from_slice(b"RIFF");
		file.extend_from_slice(&((4 + wave.len()) as u32).to_le_bytes());
		file.extend_from_slice(b"WAVE");
		file.extend_from_slice(&wave);

		let sheet = extract(Path::new("master.wav"), &file).expect("WAV");
		assert_eq!(sheet.kind.as_deref(), Some("WAV audio"));
		assert_eq!(row(&sheet, "Title"), Some("Studio Master"));
		assert_eq!(row(&sheet, "Artist"), Some("Analog Trio"));
		assert_eq!(row(&sheet, "Album"), Some("Sessions"));
		assert_eq!(row(&sheet, "Date"), Some("2022"));
		assert_eq!(row(&sheet, "Track"), Some("6"));
		assert_eq!(row(&sheet, "Genre"), Some("Jazz"));
		assert_eq!(row(&sheet, "Duration"), Some("0:10"));
		assert_eq!(row(&sheet, "Codec"), Some("PCM"));
		assert_eq!(row(&sheet, "Bitrate"), Some("1411 kbps"));
		assert_eq!(row(&sheet, "Sample rate"), Some("44.1 kHz"));
		assert_eq!(row(&sheet, "Bit depth"), Some("16-bit"));
		assert_eq!(row(&sheet, "Channels"), Some("Stereo"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));
	}

	/// Encodes a UTF-8 string as NUL-terminated `UTF-16LE` bytes.
	fn utf16le_nul(s: &str) -> Vec<u8> {
		let mut out = Vec::with_capacity((s.len() + 1) * 2);
		for u in s.encode_utf16() {
			out.extend_from_slice(&u.to_le_bytes());
		}
		out.extend_from_slice(&0u16.to_le_bytes());
		out
	}

	/// Wraps `payload` in an ASF GUID object (`guid` + `u64` total size).
	fn asf_object(guid: [u8; 16], payload: &[u8]) -> Vec<u8> {
		let total = (24 + payload.len()) as u64;
		let mut out = Vec::with_capacity(total as usize);
		out.extend_from_slice(&guid);
		out.extend_from_slice(&total.to_le_bytes());
		out.extend_from_slice(payload);
		out
	}

	/// Wraps `children` inside an ASF Header Object.
	fn asf_header(children: &[Vec<u8>]) -> Vec<u8> {
		let body_len: usize = children.iter().map(Vec::len).sum();
		let total = (30 + body_len) as u64;
		let mut out = Vec::with_capacity(total as usize);
		out.extend_from_slice(&ASF_HEADER_GUID);
		out.extend_from_slice(&total.to_le_bytes());
		out.extend_from_slice(&(children.len() as u32).to_le_bytes());
		out.push(0x01);
		out.push(0x02);
		for child in children {
			out.extend_from_slice(child);
		}
		out
	}

	/// Builds an ASF File Properties Object (`play_secs` + `preroll_ms` +
	/// `max_bps`).
	fn asf_file_props(play_100ns: u64, preroll_ms: u64, max_bps: u32) -> Vec<u8> {
		let mut p = vec![0u8; 80];
		p[40..48].copy_from_slice(&play_100ns.to_le_bytes());
		p[56..64].copy_from_slice(&preroll_ms.to_le_bytes());
		p[76..80].copy_from_slice(&max_bps.to_le_bytes());
		asf_object(ASF_FILE_PROPS_GUID, &p)
	}

	/// Builds an ASF Audio Stream Properties Object with `WAVEFORMATEX`.
	fn asf_audio_stream(
		format_tag: u16,
		channels: u16,
		sample_rate: u32,
		avg_bytes_per_sec: u32,
		bits: u16,
	) -> Vec<u8> {
		let mut wfx = vec![0u8; 18];
		wfx[0..2].copy_from_slice(&format_tag.to_le_bytes());
		wfx[2..4].copy_from_slice(&channels.to_le_bytes());
		wfx[4..8].copy_from_slice(&sample_rate.to_le_bytes());
		wfx[8..12].copy_from_slice(&avg_bytes_per_sec.to_le_bytes());
		wfx[14..16].copy_from_slice(&bits.to_le_bytes());

		let mut p = vec![0u8; 54 + wfx.len()];
		p[0..16].copy_from_slice(&ASF_AUDIO_MEDIA_GUID);
		p[40..44].copy_from_slice(&(wfx.len() as u32).to_le_bytes());
		p[54..].copy_from_slice(&wfx);
		asf_object(ASF_STREAM_PROPS_GUID, &p)
	}

	/// Builds an IFF big-endian chunk with word-alignment padding (for `AIFF`).
	fn aiff_chunk(id: [u8; 4], payload: &[u8]) -> Vec<u8> {
		let mut out = Vec::with_capacity(8 + payload.len() + 1);
		out.extend_from_slice(&id);
		out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
		out.extend_from_slice(payload);
		if !payload.len().is_multiple_of(2) {
			out.push(0);
		}
		out
	}

	#[test]
	fn wma_asf_extracts_tags_cover_duration_and_stream_props() {
		let cover_bytes = b"\xff\xd8\xff\xe0WMACOVERDATA\xff\xd9";

		// Play duration = 205 s (in 100 ns) with 5000 ms preroll => 200 s =
		// "3:20".
		let file_props = asf_file_props(205 * 10_000_000, 5_000, 320_000);
		// WMA v2 (0x0161), stereo, 44.1 kHz, 24_000 B/s (192 kbps), 16-bit.
		let audio_stream = asf_audio_stream(0x0161, 2, 44_100, 24_000, 16);

		// Content Description: Title, Author, Copyright, Description.
		let title = utf16le_nul("Sunset Boulevard");
		let author = utf16le_nul("Velvet Echo");
		let copyright = utf16le_nul("2024 Velvet Records");
		let desc = utf16le_nul("Remastered edition");
		let mut cd = Vec::new();
		cd.extend_from_slice(&(title.len() as u16).to_le_bytes());
		cd.extend_from_slice(&(author.len() as u16).to_le_bytes());
		cd.extend_from_slice(&(copyright.len() as u16).to_le_bytes());
		cd.extend_from_slice(&(desc.len() as u16).to_le_bytes());
		cd.extend_from_slice(&0u16.to_le_bytes());
		cd.extend_from_slice(&title);
		cd.extend_from_slice(&author);
		cd.extend_from_slice(&copyright);
		cd.extend_from_slice(&desc);
		let content_desc = asf_object(ASF_CONTENT_DESC_GUID, &cd);

		// Extended Content Description: Album, AlbumArtist, Year, Genre,
		// TrackNumber (DWORD), and WM/Picture (front cover).
		let mut wm_pic = vec![3u8]; // Cover (front)
		wm_pic.extend_from_slice(&(cover_bytes.len() as u32).to_le_bytes());
		wm_pic.extend_from_slice(&utf16le_nul("image/jpeg"));
		wm_pic.extend_from_slice(&utf16le_nul("Front"));
		wm_pic.extend_from_slice(cover_bytes);

		let descriptors = [
			("WM/AlbumTitle", 0u16, utf16le_nul("Dusk Sessions")),
			("WM/AlbumArtist", 0, utf16le_nul("Velvet Collective")),
			("WM/Year", 0, utf16le_nul("2024")),
			("WM/Genre", 0, utf16le_nul("Synthwave")),
			("WM/TrackNumber", 3, 4u32.to_le_bytes().to_vec()),
			("WM/Picture", 1, wm_pic),
		];
		let mut ecd = Vec::new();
		ecd.extend_from_slice(&(descriptors.len() as u16).to_le_bytes());
		for (name, vtype, val) in descriptors {
			let nb = utf16le_nul(name);
			ecd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
			ecd.extend_from_slice(&nb);
			ecd.extend_from_slice(&vtype.to_le_bytes());
			ecd.extend_from_slice(&(val.len() as u16).to_le_bytes());
			ecd.extend_from_slice(&val);
		}
		let ext_content = asf_object(ASF_EXT_CONTENT_DESC_GUID, &ecd);

		let file = asf_header(&[file_props, audio_stream, content_desc, ext_content]);

		let sheet = extract(Path::new("sunset.wma"), &file).expect("WMA audio");
		assert_eq!(sheet.kind.as_deref(), Some("WMA audio"));
		assert_eq!(row(&sheet, "Title"), Some("Sunset Boulevard"));
		assert_eq!(row(&sheet, "Artist"), Some("Velvet Echo"));
		assert_eq!(row(&sheet, "Album artist"), Some("Velvet Collective"));
		assert_eq!(row(&sheet, "Album"), Some("Dusk Sessions"));
		assert_eq!(row(&sheet, "Date"), Some("2024"));
		assert_eq!(row(&sheet, "Track"), Some("4"));
		assert_eq!(row(&sheet, "Genre"), Some("Synthwave"));
		assert_eq!(row(&sheet, "Duration"), Some("3:20"));
		assert_eq!(row(&sheet, "Codec"), Some("WMA v2"));
		assert_eq!(row(&sheet, "Bitrate"), Some("192 kbps"));
		assert_eq!(row(&sheet, "Sample rate"), Some("44.1 kHz"));
		assert_eq!(row(&sheet, "Bit depth"), Some("16-bit"));
		assert_eq!(row(&sheet, "Channels"), Some("Stereo"));
		assert_eq!(row(&sheet, "Comment"), Some("Remastered edition"));
		assert_eq!(row(&sheet, "Copyright"), Some("2024 Velvet Records"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));

		// Audio-only `.asf` also parses cleanly as ASF audio.
		let asf_sheet = extract(Path::new("stream.asf"), &file).expect("audio-only ASF");
		assert_eq!(asf_sheet.kind.as_deref(), Some("ASF audio"));
		assert_eq!(row(&asf_sheet, "Codec"), Some("WMA v2"));

		// `.wmv` or ASF carrying a video stream is left for `facts_video`.
		assert!(extract(Path::new("clip.wmv"), &file).is_none());
		let mut video_stream_payload = vec![0u8; 64];
		video_stream_payload[0..16].copy_from_slice(&ASF_VIDEO_MEDIA_GUID);
		let video_stream = asf_object(ASF_STREAM_PROPS_GUID, &video_stream_payload);
		let video_asf = asf_header(&[
			asf_file_props(10 * 10_000_000, 0, 1_000_000),
			asf_audio_stream(0x0162, 2, 48_000, 32_000, 24),
			video_stream,
		]);
		assert!(extract(Path::new("movie.asf"), &video_asf).is_none());
	}

	#[test]
	fn aiff_and_aifc_extract_comm_text_chunks_and_embedded_id3v2() {
		let cover_bytes = b"\x89PNG\r\n\x1a\nAIFFCOVER";

		// COMM chunk: 2 ch, 441_000 frames (10 s), 16-bit, 44100 Hz in 80-bit
		// IEEE extended (`0x400e 0xac44 0000 0000 0000`).
		let mut comm = Vec::new();
		comm.extend_from_slice(&2u16.to_be_bytes());
		comm.extend_from_slice(&441_000u32.to_be_bytes());
		comm.extend_from_slice(&16u16.to_be_bytes());
		comm.extend_from_slice(&[0x40, 0x0e, 0xac, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

		// Embedded ID3v2.4 chunk supplies Album, Date, Track, Genre and Cover.
		let mut id3_body = Vec::new();
		id3_body.extend_from_slice(&id3v2_frame(4, *b"TIT2", 0, b"\x03Fallback Title"));
		id3_body.extend_from_slice(&id3v2_frame(4, *b"TALB", 0, b"\x03Tape Vault"));
		id3_body.extend_from_slice(&id3v2_frame(4, *b"TDRC", 0, b"\x032023"));
		id3_body.extend_from_slice(&id3v2_frame(4, *b"TRCK", 0, b"\x032/8"));
		id3_body.extend_from_slice(&id3v2_frame(4, *b"TCON", 0, b"\x03Ambient"));
		let mut apic = vec![3u8];
		apic.extend_from_slice(b"image/png\0");
		apic.push(3);
		apic.push(0);
		apic.extend_from_slice(cover_bytes);
		id3_body.extend_from_slice(&id3v2_frame(4, *b"APIC", 0, &apic));
		let id3 = id3v2_tag(4, 0, &id3_body);

		let mut body = Vec::new();
		body.extend_from_slice(&aiff_chunk(*b"COMM", &comm));
		body.extend_from_slice(&aiff_chunk(*b"NAME", b"Northern Lights"));
		body.extend_from_slice(&aiff_chunk(*b"AUTH", b"Fjord Ensemble"));
		body.extend_from_slice(&aiff_chunk(*b"ANNO", b"Recorded live in Oslo"));
		body.extend_from_slice(&aiff_chunk(*b"(c) ", b"2023 Fjord Music"));
		body.extend_from_slice(&aiff_chunk(*b"ID3 ", &id3));

		let mut file = Vec::new();
		file.extend_from_slice(b"FORM");
		file.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
		file.extend_from_slice(b"AIFF");
		file.extend_from_slice(&body);

		assert_eq!(sniff_magic(Path::new("track.aif"), &file), Some(Kind::Audio));
		let sheet = extract(Path::new("track.aiff"), &file).expect("AIFF");
		assert_eq!(sheet.kind.as_deref(), Some("AIFF audio"));
		assert_eq!(row(&sheet, "Title"), Some("Northern Lights"));
		assert_eq!(row(&sheet, "Artist"), Some("Fjord Ensemble"));
		assert_eq!(row(&sheet, "Album"), Some("Tape Vault"));
		assert_eq!(row(&sheet, "Date"), Some("2023"));
		assert_eq!(row(&sheet, "Track"), Some("2/8"));
		assert_eq!(row(&sheet, "Genre"), Some("Ambient"));
		assert_eq!(row(&sheet, "Duration"), Some("0:10"));
		assert_eq!(row(&sheet, "Codec"), Some("PCM"));
		assert_eq!(row(&sheet, "Bitrate"), Some("1411 kbps"));
		assert_eq!(row(&sheet, "Sample rate"), Some("44.1 kHz"));
		assert_eq!(row(&sheet, "Bit depth"), Some("16-bit"));
		assert_eq!(row(&sheet, "Channels"), Some("Stereo"));
		assert_eq!(row(&sheet, "Comment"), Some("Recorded live in Oslo"));
		assert_eq!(row(&sheet, "Copyright"), Some("2023 Fjord Music"));
		assert_eq!(sheet.cover.as_deref(), Some(&cover_bytes[..]));

		// AIFC with `sowt` (little-endian PCM), 48 kHz (`0x400e 0xbb80 ...`),
		// 24-bit mono, 120 s (2:00).
		let mut aifc_comm = Vec::new();
		aifc_comm.extend_from_slice(&1u16.to_be_bytes());
		aifc_comm.extend_from_slice(&(48_000u32 * 120).to_be_bytes());
		aifc_comm.extend_from_slice(&24u16.to_be_bytes());
		aifc_comm.extend_from_slice(&[0x40, 0x0e, 0xbb, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
		aifc_comm.extend_from_slice(b"sowt");
		aifc_comm.push(0);
		let aifc_body = aiff_chunk(*b"COMM", &aifc_comm);
		let mut aifc_file = Vec::new();
		aifc_file.extend_from_slice(b"FORM");
		aifc_file.extend_from_slice(&((4 + aifc_body.len()) as u32).to_be_bytes());
		aifc_file.extend_from_slice(b"AIFC");
		aifc_file.extend_from_slice(&aifc_body);

		assert_eq!(sniff_magic(Path::new("voice.aifc"), &aifc_file), Some(Kind::Audio));
		let aifc_sheet = extract(Path::new("voice.aifc"), &aifc_file).expect("AIFC");
		assert_eq!(aifc_sheet.kind.as_deref(), Some("AIFF-C audio"));
		assert_eq!(row(&aifc_sheet, "Codec"), Some("PCM (little-endian)"));
		assert_eq!(row(&aifc_sheet, "Duration"), Some("2:00"));
		assert_eq!(row(&aifc_sheet, "Sample rate"), Some("48 kHz"));
		assert_eq!(row(&aifc_sheet, "Bit depth"), Some("24-bit"));
		assert_eq!(row(&aifc_sheet, "Channels"), Some("Mono"));
		assert_eq!(row(&aifc_sheet, "Bitrate"), Some("1152 kbps"));
	}

	#[test]
	fn m4b_audiobook_is_recognized_cleanly() {
		let ftyp = mp4_box(*b"ftyp", b"M4B \x00\x00\x00\x00M4B mp42isom");
		let mut mvhd_payload = vec![0u8; 20];
		mvhd_payload[12..16].copy_from_slice(&1000u32.to_be_bytes());
		mvhd_payload[16..20].copy_from_slice(&3_661_000u32.to_be_bytes()); // 1:01:01
		let mvhd = mp4_box(*b"mvhd", &mvhd_payload);

		let data_box = |val: &[u8]| -> Vec<u8> {
			let mut p = Vec::with_capacity(8 + val.len());
			p.extend_from_slice(&1u32.to_be_bytes());
			p.extend_from_slice(&0u32.to_be_bytes());
			p.extend_from_slice(val);
			mp4_box(*b"data", &p)
		};
		let mut ilst_body = Vec::new();
		ilst_body.extend_from_slice(&mp4_box(*b"\xa9nam", &data_box(b"Dune")));
		ilst_body.extend_from_slice(&mp4_box(*b"\xa9ART", &data_box(b"Frank Herbert")));
		let ilst = mp4_box(*b"ilst", &ilst_body);
		let mut meta_body = vec![0u8; 4];
		meta_body.extend_from_slice(&ilst);
		let udta = mp4_box(*b"udta", &mp4_box(*b"meta", &meta_body));
		let mut moov_body = Vec::new();
		moov_body.extend_from_slice(&mvhd);
		moov_body.extend_from_slice(&udta);
		let moov = mp4_box(*b"moov", &moov_body);

		let mut file = Vec::new();
		file.extend_from_slice(&ftyp);
		file.extend_from_slice(&moov);

		let sheet = extract(Path::new("dune.m4b"), &file).expect("M4B audiobook");
		assert_eq!(sheet.kind.as_deref(), Some("M4B audiobook"));
		assert_eq!(row(&sheet, "Title"), Some("Dune"));
		assert_eq!(row(&sheet, "Artist"), Some("Frank Herbert"));
		assert_eq!(row(&sheet, "Duration"), Some("1:01:01"));
	}

	#[test]
	fn truncated_and_corrupt_inputs_never_panic() {
		let cases: &[(&str, &[u8])] = &[
			("empty.mp3", b""),
			("short.mp3", b"ID3"),
			(
				"bad_id3_sz.mp3",
				b"ID3\x03\x00\x00\x7f\x7f\x7f\x7fTIT2\xff\xff\xff\xff\x00\x00",
			),
			(
				"bad_id3v24.mp3",
				b"ID3\x04\x00\xc0\x00\x00\x00\x20\x7f\x7f\x7f\x7fAPIC\x00\x00\x00\x05\x00\x03",
			),
			("bad_id3v22.mp3", b"ID3\x02\x00\x00\x00\x00\x00\x10PIC\xff\xff\xff\x00"),
			("short.flac", b"fLaC"),
			("corrupt.flac", b"fLaC\x00\xff\xff\xff\x00\x00\x00"),
			("bad_vc.flac", b"fLaC\x84\x00\x00\x08\xff\xff\xff\xff\xff\xff\xff\xff"),
			("bad_pic.flac", b"fLaC\x86\x00\x00\x08\x00\x00\x00\x03\xff\xff\xff\xff"),
			("short.ogg", b"OggS\x00\x02"),
			(
				"corrupt.ogg",
				b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff",
			),
			("short.m4a", b"\x00\x00\x00\x14ftypM4A \x00\x00\x00\x00"),
			(
				"bad_size.m4a",
				b"\x00\x00\x00\x0cftypM4A \x00\x00\x00\x02moov\x00\x00\x00\x01moov\xff\xff\xff\xff\xff\xff\xff\xff",
			),
			("short.wav", b"RIFF\xff\xff\xff\xffWAVE"),
			("corrupt.wav", b"RIFF\x24\x00\x00\x00WAVEfmt \xff\xff\xff\xff\x01\x00\x00\x00"),
			(
				"zero_rate.wav",
				b"RIFF\x30\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00data\x10\x00\x00\x00",
			),
			("short.aiff", b"FORM\x00\x00\x00\x10AIFF"),
			("corrupt.aiff", b"FORM\xff\xff\xff\xffAIFFCOMM\xff\xff\xff\xff\x00\x02"),
			(
				"nan_rate.aifc",
				b"FORM\x00\x00\x00\x26AIFCCOMM\x00\x00\x00\x16\x00\x02\x00\x00\x00\x10\x00\x10\x7f\xff\xff\xff\xff\xff\xff\xff\xff\xffNONE",
			),
			(
				"short.wma",
				&[
					0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62,
					0xce, 0x6c, 0x1e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
					0x01, 0x02,
				],
			),
			(
				"corrupt.wma",
				&[
					0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62,
					0xce, 0x6c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
					0x01, 0x02, 0x40, 0xa4, 0xd0, 0xd2, 0x07, 0xe3, 0xd2, 0x11, 0x97, 0xf0, 0x00, 0xa0,
					0xc9, 0x5e, 0xa8, 0x50, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
				],
			),
			("plain.txt", b"just plain text without audio signatures\n"),
		];
		for &(name, data) in cases {
			let _ = extract(Path::new(name), data);
		}
	}

	#[test]
	fn audio_magic_sniffs_as_audio() {
		assert_eq!(crate::sniff(Path::new("blob.bin"), b"fLaC\x00\x00\x00\x22"), Kind::Audio);
		assert_eq!(crate::sniff(Path::new("blob.bin"), b"OggS\x00\x02\x00\x00"), Kind::Audio);
		assert_eq!(
			crate::sniff(Path::new("blob.bin"), b"ID3\x03\x00\x00\x00\x00\x00\x10"),
			Kind::Audio
		);
		assert_eq!(crate::sniff(Path::new("blob.bin"), b"FORM\x00\x00\x00\x10AIFF"), Kind::Audio);
		assert_eq!(crate::sniff(Path::new("blob.bin"), b"FORM\x00\x00\x00\x10AIFC"), Kind::Audio);
		assert_eq!(crate::sniff(Path::new("track.opus"), b"OggS\x00\x02\x00\x00"), Kind::Audio);
		assert_eq!(
			crate::sniff(Path::new("notes.txt"), b"ID3 is a metadata container.\n"),
			Kind::Code
		);
	}
}
