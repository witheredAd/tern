//! Typst compilation, rasterization, and source↔rendered mapping engine.
//!
//! [`TypstEngine`] abstracts the compiler backend so [`super::TypstView`] does
//! not depend on process-level details. [`SidecarEngine`] implements it by
//! driving a persistent `tylina-tinymist --serve` process over line-delimited
//! JSON-RPC on a dedicated background thread, decoding rendered PNG pages into
//! premultiplied RGBA bitmaps off the UI thread and waking the UI via [`Wake`].

use std::{
	io::{BufRead, BufReader, Write},
	path::{Path, PathBuf},
	process::{Child, ChildStdin, ChildStdout, Command, Stdio},
	thread,
};

use flume::{Receiver, Sender, TryRecvError};
use serde_json::{Value, json};
use stencil_thread::Wake;

/// Typst points per CSS inch (1 Typst pt = 1/72 in; 96 CSS px = 1 in).
pub const PT_PER_INCH: f32 = 72.0;

/// Snapshot of the document buffer sent to the Typst compiler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSnapshot {
	/// Workspace root directory used to resolve local imports and images.
	pub root_path:            String,
	/// Canonical path of the main `.typ` document inside the workspace.
	pub main_file_path:       String,
	/// Whether the compiler may read sibling assets/imports from disk.
	pub allow_workspace_disk: bool,
	/// Monotonic source revision counter.
	pub source_revision:      usize,
	/// Live UTF-8 Typst source contents (may include transient IME preedit).
	pub contents:             String,
}

impl WorkspaceSnapshot {
	/// Builds a compiler snapshot from a file path and UTF-8 Typst source.
	pub fn from_path(path: &str, source_revision: usize, contents: String) -> Self {
		let p = Path::new(path);
		if !path.is_empty() && p.is_absolute() {
			let root = p
				.parent()
				.filter(|d| !d.as_os_str().is_empty())
				.map_or_else(|| "/".to_owned(), |d| d.to_string_lossy().into_owned());
			Self {
				root_path: root,
				main_file_path: path.to_owned(),
				allow_workspace_disk: true,
				source_revision,
				contents,
			}
		} else {
			let name = p
				.file_name()
				.and_then(|n| n.to_str())
				.filter(|n| !n.is_empty())
				.unwrap_or("document.typ");
			Self {
				root_path: "/workspace".to_owned(),
				main_file_path: format!("/workspace/{name}"),
				allow_workspace_disk: false,
				source_revision,
				contents,
			}
		}
	}

	fn to_json(&self) -> Value {
		json!({
			"rootPath": self.root_path,
			"mainFilePath": self.main_file_path,
			"allowWorkspaceDisk": self.allow_workspace_disk,
			"sourceRevision": self.source_revision,
			"files": [{
				"path": self.main_file_path,
				"contents": self.contents,
			}],
			"resources": [],
		})
	}
}

/// Dimensions of a compiled Typst page in Typst points (72 pt = 1 in).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageMetrics {
	/// 0-based page index.
	pub page_index: usize,
	/// Page width in Typst points.
	pub width_pt:   f32,
	/// Page height in Typst points.
	pub height_pt:  f32,
}

/// A rendered caret anchor on a compiled Typst page (Typst points).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CaretPosition {
	/// 0-based page index.
	pub page_index: usize,
	/// Caret X coordinate from page left edge (Typst points).
	pub x_pt:       f32,
	/// Caret top Y coordinate from page top edge (Typst points).
	pub y_pt:       f32,
	/// Caret line height (Typst points).
	pub height_pt:  f32,
}

/// A selection or preedit highlight rectangle on a compiled Typst page (Typst points).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SelectionBox {
	/// 0-based page index.
	pub page_index: usize,
	/// Box left edge (Typst points).
	pub x_pt:       f32,
	/// Box top edge (Typst points).
	pub y_pt:       f32,
	/// Box width (Typst points).
	pub width_pt:   f32,
	/// Box height (Typst points).
	pub height_pt:  f32,
}

/// Direction for visual caret navigation across rendered lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavDirection {
	/// Move left.
	Left,
	/// Move right.
	Right,
	/// Move up one visual line.
	Up,
	/// Move down one visual line.
	Down,
}

impl NavDirection {
	const fn as_str(self) -> &'static str {
		match self {
			Self::Left => "left",
			Self::Right => "right",
			Self::Up => "up",
			Self::Down => "down",
		}
	}
}

/// Granularity for visual caret navigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavGranularity {
	/// Single character step.
	Character,
	/// Rendered visual line step.
	VisualLine,
	/// Document boundary.
	Document,
}

impl NavGranularity {
	const fn as_str(self) -> &'static str {
		match self {
			Self::Character => "character",
			Self::VisualLine => "visualLine",
			Self::Document => "document",
		}
	}
}

/// Semantic Typst formatting command executed via `prepareSourceCommand`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypstCommand {
	/// Toggle `*strong*` formatting.
	ToggleStrong,
	/// Toggle `_emphasis_` formatting.
	ToggleEmphasis,
	/// Toggle `#strike[...]` formatting.
	ToggleStrikethrough,
	/// Toggle `` `raw` `` formatting.
	ToggleRaw,
	/// Indent a list item.
	IndentList,
	/// Outdent a list item.
	OutdentList,
	/// Continue list item on Enter.
	ContinueList,
}

impl TypstCommand {
	const fn as_str(self) -> &'static str {
		match self {
			Self::ToggleStrong => "toggleStrong",
			Self::ToggleEmphasis => "toggleEmphasis",
			Self::ToggleStrikethrough => "toggleStrikethrough",
			Self::ToggleRaw => "toggleRaw",
			Self::IndentList => "indentList",
			Self::OutdentList => "outdentList",
			Self::ContinueList => "continueList",
		}
	}
}

/// One source replacement emitted by a [`TypstCommand`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceEdit {
	/// Start UTF-8 byte offset in the source document.
	pub start:       usize,
	/// End UTF-8 byte offset in the source document.
	pub end:         usize,
	/// Replacement text.
	pub replacement: String,
}

/// Decoded premultiplied RGBA8 bitmap for a rendered Typst page.
#[derive(Clone, Debug)]
pub struct DecodedPageBitmap {
	/// Compile generation this bitmap belongs to.
	pub generation: u64,
	/// 0-based page index.
	pub page_index: usize,
	/// PPI at which this bitmap was rasterized.
	pub ppi:        f64,
	/// Pixel width.
	pub width:      u32,
	/// Pixel height.
	pub height:     u32,
	/// Premultiplied RGBA8 pixels (`width * height * 4` bytes).
	pub bytes:      Vec<u8>,
}

/// Requests sent from [`super::TypstView`] to the background compiler engine.
#[derive(Clone, Debug)]
pub enum EngineCmd {
	/// Compile the document, query caret/selection geometry, and render requested pages.
	Compile {
		/// Monotonic request generation.
		generation:    u64,
		/// Workspace snapshot to compile.
		workspace:     WorkspaceSnapshot,
		/// Page indices to rasterize immediately (visible pages first).
		render_pages:  Vec<usize>,
		/// Target rasterization PPI (72 * DPR * zoom).
		ppi:           f64,
		/// UTF-8 byte offset of the primary caret in `workspace.contents`.
		caret_offset:  usize,
		/// Optional non-empty selection byte range in `workspace.contents`.
		selection:     Option<(usize, usize)>,
		/// Optional transient IME preedit byte range in `workspace.contents`.
		preedit_range: Option<(usize, usize)>,
	},
	/// Rasterize additional pages for the already-compiled generation (e.g. on scroll or zoom).
	RenderPages {
		/// Generation to tag results with.
		generation: u64,
		/// Workspace snapshot.
		workspace:  WorkspaceSnapshot,
		/// Page indices to rasterize.
		pages:      Vec<usize>,
		/// Target rasterization PPI.
		ppi:        f64,
	},
	/// Query caret and selection geometry without re-rasterizing pages.
	QueryCaret {
		/// Generation counter.
		generation:    u64,
		/// Workspace snapshot.
		workspace:     WorkspaceSnapshot,
		/// UTF-8 byte offset of the caret.
		offset:        usize,
		/// Optional non-empty selection range.
		selection:     Option<(usize, usize)>,
		/// Optional preedit range.
		preedit_range: Option<(usize, usize)>,
	},
	/// Resolve a pointer hit on a rendered page back to a UTF-8 source byte offset.
	HitTest {
		/// Sequence number to correlate replies.
		seq:        u64,
		/// Workspace snapshot.
		workspace:  WorkspaceSnapshot,
		/// 0-based page index hit.
		page_index: usize,
		/// X coordinate in Typst points.
		x_pt:       f64,
		/// Y coordinate in Typst points.
		y_pt:       f64,
		/// Whether this hit is part of a drag selection.
		drag:       bool,
		/// Number of pointer clicks (1 = caret, 2 = word).
		clicks:     u32,
		/// Whether Shift was held to extend the selection.
		extend:     bool,
	},
	/// Navigate visually across rendered lines.
	VisualNav {
		/// Sequence number.
		seq:         u64,
		/// Workspace snapshot.
		workspace:   WorkspaceSnapshot,
		/// Current UTF-8 byte offset.
		offset:      usize,
		/// Direction to move.
		direction:   NavDirection,
		/// Step granularity.
		granularity: NavGranularity,
		/// Current rendered caret geometry, if known.
		origin:      Option<CaretPosition>,
		/// Sticky X coordinate (Typst points) across vertical line moves.
		preferred_x: Option<f64>,
		/// Whether to extend the selection.
		extend:      bool,
	},
	/// Plan a semantic source command (`*bold*`, `_italic_`, etc.).
	RunCommand {
		/// Sequence number.
		seq:          u64,
		/// Workspace snapshot (also carries source).
		workspace:    WorkspaceSnapshot,
		/// Selection start byte offset.
		start_offset: usize,
		/// Selection end byte offset.
		end_offset:   usize,
		/// Semantic command to plan.
		command:      TypstCommand,
	},
	/// Shut down the background worker and child process.
	Shutdown,
}

/// Asynchronous results delivered from the compiler engine back to [`super::TypstView`].
#[derive(Debug)]
pub enum EngineEvent {
	/// Page metrics and caret/selection geometry for a compiled generation.
	LayoutReady {
		/// Compile generation.
		generation:      u64,
		/// Compiled page dimensions.
		pages:           Vec<PageMetrics>,
		/// Primary caret position on a rendered page.
		caret:           Option<CaretPosition>,
		/// Selection highlight boxes.
		selection_boxes: Vec<SelectionBox>,
		/// IME preedit underline boxes.
		preedit_boxes:   Vec<SelectionBox>,
	},
	/// Updated caret/selection geometry without recompiling pages.
	CaretReady {
		/// Query generation.
		generation:      u64,
		/// Caret position.
		caret:           Option<CaretPosition>,
		/// Selection highlight boxes.
		selection_boxes: Vec<SelectionBox>,
		/// IME preedit underline boxes.
		preedit_boxes:   Vec<SelectionBox>,
	},
	/// Decoded premultiplied RGBA bitmap for one page.
	PageBitmap(DecodedPageBitmap),
	/// Pointer hit-test resolved to a source offset.
	HitResolved {
		/// Sequence number.
		seq:    u64,
		/// Resolved UTF-8 byte offset in the main file.
		offset: Option<usize>,
		/// Whether this hit is part of a drag selection.
		drag:   bool,
		/// Click count.
		clicks: u32,
		/// Whether Shift was held.
		extend: bool,
	},
	/// Visual line navigation resolved to a target offset and rendered position.
	VisualNavResolved {
		/// Sequence number.
		seq:         u64,
		/// Resolved target UTF-8 byte offset.
		offset:      Option<usize>,
		/// Resolved caret position.
		caret:       Option<CaretPosition>,
		/// Updated preferred X for consecutive vertical moves.
		preferred_x: Option<f64>,
		/// Whether to extend the selection.
		extend:      bool,
	},
	/// Semantic source command produced concrete edits.
	CommandPlanned {
		/// Sequence number.
		seq:             u64,
		/// Edits to apply to the source document.
		edits:           Vec<SourceEdit>,
		/// Resulting selection start offset.
		selection_start: usize,
		/// Resulting selection end offset.
		selection_end:   usize,
	},
	/// Non-fatal compilation diagnostic (previous rendered pages stay visible).
	CompileError {
		/// Generation that failed.
		generation: u64,
		/// Human-readable error message.
		message:    String,
	},
	/// Sidecar process unavailable or failed to launch.
	EngineUnavailable(String),
}

/// Abstract Typst compiler and layout query engine.
pub trait TypstEngine: Send {
	/// Enqueues an engine command without blocking the UI thread.
	fn send(&self, cmd: EngineCmd);
	/// Non-blocking poll for the next completed engine event.
	fn try_recv(&self) -> Option<EngineEvent>;
}

/// Persistent `tylina-tinymist --serve` sidecar engine.
pub struct SidecarEngine {
	tx: Sender<EngineCmd>,
	rx: Receiver<EngineEvent>,
}

impl SidecarEngine {
	/// Spawns the background sidecar worker thread, waking the UI via `waker`.
	pub fn spawn(waker: Wake) -> Self {
		let (cmd_tx, cmd_rx) = flume::unbounded();
		let (ev_tx, ev_rx) = flume::unbounded();
		let bin = find_sidecar_binary();
		let _ = thread::Builder::new()
			.name("tern-typst-sidecar".into())
			.spawn(move || worker_loop(bin, cmd_rx, ev_tx, waker));
		Self { tx: cmd_tx, rx: ev_rx }
	}
}

impl TypstEngine for SidecarEngine {
	fn send(&self, cmd: EngineCmd) {
		let _ = self.tx.send(cmd);
	}

	fn try_recv(&self) -> Option<EngineEvent> {
		self.rx.try_recv().ok()
	}
}

impl Drop for SidecarEngine {
	fn drop(&mut self) {
		let _ = self.tx.send(EngineCmd::Shutdown);
	}
}

/// Resolves the `tylina-tinymist` sidecar binary path.
pub fn find_sidecar_binary() -> Option<PathBuf> {
	if let Ok(path) = std::env::var("TERN_TYLINA_SIDECAR") {
		let p = PathBuf::from(path);
		if p.is_file() {
			return Some(p);
		}
	}
	if let Ok(exe) = std::env::current_exe()
		&& let Some(dir) = exe.parent()
	{
		for candidate in [
			dir.join("tylina-tinymist"),
			dir.join("../Resources/tylina-tinymist"),
			dir.join("../Resources/runtime/tylina-tinymist"),
		] {
			if candidate.is_file() {
				return Some(candidate);
			}
		}
	}
	// Development workspace location (`../sidecar/package/runtime/tylina-tinymist`).
	let dev_candidate = Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("../../../sidecar/package/runtime/tylina-tinymist");
	if dev_candidate.is_file() {
		return Some(dev_candidate);
	}
	if let Ok(home) = std::env::var("HOME") {
		let home_p = PathBuf::from(home);
		for rel in [
			".local/share/tern/tylina-tinymist",
			".local/bin/tylina-tinymist",
		] {
			let candidate = home_p.join(rel);
			if candidate.is_file() {
				return Some(candidate);
			}
		}
	}
	// Fall back to PATH lookup.
	if let Ok(path_env) = std::env::var("PATH") {
		for dir in std::env::split_paths(&path_env) {
			let candidate = dir.join("tylina-tinymist");
			if candidate.is_file() {
				return Some(candidate);
			}
		}
	}
	None
}

/// Live RPC session with a `tylina-tinymist --serve` child process.
struct SidecarProcess {
	child:   Child,
	stdin:   ChildStdin,
	stdout:  BufReader<ChildStdout>,
	next_id: u64,
}

impl SidecarProcess {
	fn launch(bin: &Path) -> Result<Self, String> {
		let mut child = Command::new(bin)
			.arg("--serve")
			.stdin(Stdio::piped())
			.stdout(Stdio::piped())
			.stderr(Stdio::null())
			.spawn()
			.map_err(|e| format!("failed to launch {}: {e}", bin.display()))?;
		let stdin = child
			.stdin
			.take()
			.ok_or_else(|| "sidecar stdin unavailable".to_owned())?;
		let stdout = child
			.stdout
			.take()
			.ok_or_else(|| "sidecar stdout unavailable".to_owned())?;
		Ok(Self { child, stdin, stdout: BufReader::new(stdout), next_id: 1 })
	}

	fn request(&mut self, workspace: &WorkspaceSnapshot, query: Value) -> Result<Value, RpcError> {
		let id = self.next_id;
		self.next_id = self.next_id.wrapping_add(1);
		let payload = json!({
			"id": id,
			"workspace": workspace.to_json(),
			"query": query,
		});
		let mut line = serde_json::to_string(&payload)
			.map_err(|e| RpcError::Io(format!("json encode: {e}")))?;
		line.push('\n');
		self.stdin
			.write_all(line.as_bytes())
			.and_then(|()| self.stdin.flush())
			.map_err(|e| RpcError::Io(format!("sidecar write: {e}")))?;

		let mut resp_line = String::new();
		loop {
			resp_line.clear();
			let n = self
				.stdout
				.read_line(&mut resp_line)
				.map_err(|e| RpcError::Io(format!("sidecar read: {e}")))?;
			if n == 0 {
				return Err(RpcError::Io("sidecar exited unexpectedly".into()));
			}
			let trimmed = resp_line.trim();
			if trimmed.is_empty() {
				continue;
			}
			let val: Value = serde_json::from_str(trimmed)
				.map_err(|e| RpcError::Io(format!("sidecar invalid json: {e}")))?;
			if val.get("id").and_then(Value::as_u64) != Some(id) {
				continue;
			}
			if let Some(err) = val.get("error").and_then(Value::as_str) {
				return Err(RpcError::Remote(err.to_owned()));
			}
			return val
				.get("result")
				.cloned()
				.ok_or_else(|| RpcError::Io("sidecar response missing result".into()));
		}
	}
}

impl Drop for SidecarProcess {
	fn drop(&mut self) {
		let _ = self.child.kill();
		let _ = self.child.wait();
	}
}

enum RpcError {
	Io(String),
	Remote(String),
}

fn worker_loop(
	bin: Option<PathBuf>,
	cmd_rx: Receiver<EngineCmd>,
	ev_tx: Sender<EngineEvent>,
	waker: Wake,
) {
	let emit = |ev: EngineEvent| {
		let _ = ev_tx.send(ev);
		waker.wake();
	};
	let Some(bin) = bin else {
		// Wait until a command arrives before reporting unavailability, or report immediately.
		emit(EngineEvent::EngineUnavailable(
			"tylina-tinymist binary not found (set TERN_TYLINA_SIDECAR)".into(),
		));
		while let Ok(cmd) = cmd_rx.recv() {
			if matches!(cmd, EngineCmd::Shutdown) {
				break;
			}
		}
		return;
	};

	let mut proc: Option<SidecarProcess> = None;

	while let Ok(first) = cmd_rx.recv() {
		if matches!(first, EngineCmd::Shutdown) {
			break;
		}
		// Drain and coalesce bursts so rapid typing/IME preedit only compiles the latest state.
		let mut batch = vec![first];
		loop {
			match cmd_rx.try_recv() {
				Ok(EngineCmd::Shutdown) => return,
				Ok(cmd) => batch.push(cmd),
				Err(TryRecvError::Empty) => break,
				Err(TryRecvError::Disconnected) => return,
			}
		}
		let coalesced = coalesce_batch(batch);
		for cmd in coalesced {
			let res = match ensure_proc(&mut proc, &bin) {
				Ok(p) => handle_cmd(p, cmd, &emit, &cmd_rx),
				Err(msg) => {
					emit(EngineEvent::EngineUnavailable(msg));
					Ok(false)
				},
			};
			match res {
				Ok(true) => return, // Shutdown observed mid-batch
				Ok(false) => {},
				Err(io_err) => {
					tracing::warn!(error = %io_err, "typst sidecar I/O error; resetting process");
					proc = None;
				},
			}
		}
	}
}

fn ensure_proc<'a>(
	slot: &'a mut Option<SidecarProcess>,
	bin: &Path,
) -> Result<&'a mut SidecarProcess, String> {
	if slot.is_none() {
		*slot = Some(SidecarProcess::launch(bin)?);
	}
	slot.as_mut()
		.ok_or_else(|| "sidecar failed to start".to_owned())
}

/// Collapses redundant `Compile` / `QueryCaret` / `RenderPages` commands to the newest one,
/// while preserving interactive commands (`HitTest`, `VisualNav`, `RunCommand`) in order.
fn coalesce_batch(batch: Vec<EngineCmd>) -> Vec<EngineCmd> {
	let mut last_compile: Option<usize> = None;
	let mut last_caret: Option<usize> = None;
	let mut last_render: Option<usize> = None;
	for (i, cmd) in batch.iter().enumerate() {
		match cmd {
			EngineCmd::Compile { .. } => last_compile = Some(i),
			EngineCmd::QueryCaret { .. } => last_caret = Some(i),
			EngineCmd::RenderPages { .. } => last_render = Some(i),
			_ => {},
		}
	}
	batch
		.into_iter()
		.enumerate()
		.filter_map(|(i, cmd)| match cmd {
			EngineCmd::Compile { .. } => (last_compile == Some(i)).then_some(cmd),
			EngineCmd::QueryCaret { .. } => {
				// A newer Compile already queries caret/selection geometry.
				let superseded = last_compile.is_some_and(|ci| ci > i);
				(!superseded && last_caret == Some(i)).then_some(cmd)
			},
			EngineCmd::RenderPages { .. } => {
				let superseded = last_compile.is_some_and(|ci| ci > i);
				(!superseded && last_render == Some(i)).then_some(cmd)
			},
			other => Some(other),
		})
		.collect()
}

/// Executes one command against the sidecar; returns `Ok(true)` if Shutdown arrived.
fn handle_cmd(
	proc: &mut SidecarProcess,
	cmd: EngineCmd,
	emit: &impl Fn(EngineEvent),
	cmd_rx: &Receiver<EngineCmd>,
) -> Result<bool, String> {
	match cmd {
		EngineCmd::Shutdown => Ok(true),
		EngineCmd::Compile {
			generation,
			workspace,
			render_pages,
			ppi,
			caret_offset,
			selection,
			preedit_range,
		} => {
			let summary = match proc.request(&workspace, json!({ "kind": "renderPageSummary" })) {
				Ok(v) => v,
				Err(RpcError::Remote(msg)) => {
					emit(EngineEvent::CompileError { generation, message: msg });
					return Ok(false);
				},
				Err(RpcError::Io(e)) => return Err(e),
			};
			let pages = parse_page_summary(&summary);
			let caret = query_caret_pos(proc, &workspace, caret_offset)?;
			let selection_boxes = match selection {
				Some((s, e)) if s < e => query_selection_boxes(proc, &workspace, s, e)?,
				_ => Vec::new(),
			};
			let preedit_boxes = match preedit_range {
				Some((s, e)) if s < e => query_selection_boxes(proc, &workspace, s, e)?,
				_ => Vec::new(),
			};
			emit(EngineEvent::LayoutReady {
				generation,
				pages: pages.clone(),
				caret,
				selection_boxes,
				preedit_boxes,
			});

			let page_count = pages.len();
			let mut to_render = render_pages;
			if to_render.is_empty() && page_count > 0 {
				to_render.push(0);
			}
			for page_index in to_render {
				if page_index >= page_count {
					continue;
				}
				// Abort rendering remaining pages if a newer command is already waiting!
				if !cmd_rx.is_empty() {
					break;
				}
				if let Some(bmp) = render_png_page(proc, &workspace, generation, page_index, ppi)? {
					emit(EngineEvent::PageBitmap(bmp));
				}
			}
			Ok(false)
		},
		EngineCmd::RenderPages { generation, workspace, pages, ppi } => {
			for page_index in pages {
				if !cmd_rx.is_empty() {
					break;
				}
				if let Some(bmp) = render_png_page(proc, &workspace, generation, page_index, ppi)? {
					emit(EngineEvent::PageBitmap(bmp));
				}
			}
			Ok(false)
		},
		EngineCmd::QueryCaret { generation, workspace, offset, selection, preedit_range } => {
			let caret = query_caret_pos(proc, &workspace, offset)?;
			let selection_boxes = match selection {
				Some((s, e)) if s < e => query_selection_boxes(proc, &workspace, s, e)?,
				_ => Vec::new(),
			};
			let preedit_boxes = match preedit_range {
				Some((s, e)) if s < e => query_selection_boxes(proc, &workspace, s, e)?,
				_ => Vec::new(),
			};
			emit(EngineEvent::CaretReady { generation, caret, selection_boxes, preedit_boxes });
			Ok(false)
		},
		EngineCmd::HitTest { seq, workspace, page_index, x_pt, y_pt, drag, clicks, extend } => {
			let q = json!({
				"kind": "documentTargetForHit",
				"hit": {
					"pageIndex": page_index,
					"pagePoint": { "x": x_pt, "y": y_pt },
				},
				"mode": "nearest",
			});
			let offset = match proc.request(&workspace, q) {
				Ok(v) => parse_hit_offset(&v),
				Err(RpcError::Remote(_)) => None,
				Err(RpcError::Io(e)) => return Err(e),
			};
			emit(EngineEvent::HitResolved { seq, offset, drag, clicks, extend });
			Ok(false)
		},
		EngineCmd::VisualNav {
			seq,
			workspace,
			offset,
			direction,
			granularity,
			origin,
			preferred_x,
			extend,
		} => {
			let mut q = json!({
				"kind": "documentTargetForVisualNavigation",
				"filePath": workspace.main_file_path,
				"offset": offset,
				"direction": direction.as_str(),
				"granularity": granularity.as_str(),
			});
			if let Some(o) = origin {
				q["origin"] = json!({
					"pageIndex": o.page_index,
					"x": f64::from(o.x_pt),
					"y": f64::from(o.y_pt),
					"height": f64::from(o.height_pt),
				});
			}
			if let Some(px) = preferred_x {
				q["preferredX"] = json!(px);
			}
			match proc.request(&workspace, q) {
				Ok(v) => {
					let (target_offset, caret, next_px) = parse_visual_nav(&v);
					emit(EngineEvent::VisualNavResolved {
						seq,
						offset: target_offset,
						caret,
						preferred_x: next_px,
						extend,
					});
				},
				Err(RpcError::Remote(_)) => {
					emit(EngineEvent::VisualNavResolved {
						seq,
						offset: None,
						caret: None,
						preferred_x,
						extend,
					});
				},
				Err(RpcError::Io(e)) => return Err(e),
			}
			Ok(false)
		},
		EngineCmd::RunCommand { seq, workspace, start_offset, end_offset, command } => {
			let q = json!({
				"kind": "prepareSourceCommand",
				"source": workspace.contents,
				"startOffset": start_offset,
				"endOffset": end_offset,
				"command": command.as_str(),
			});
			match proc.request(&workspace, q) {
				Ok(v) => {
					if let Some((edits, selection_start, selection_end)) = parse_command_plan(&v) {
						emit(EngineEvent::CommandPlanned {
							seq,
							edits,
							selection_start,
							selection_end,
						});
					}
				},
				Err(RpcError::Remote(msg)) => {
					tracing::debug!(error = %msg, "typst prepareSourceCommand ignored");
				},
				Err(RpcError::Io(e)) => return Err(e),
			}
			Ok(false)
		},
	}
}

fn query_caret_pos(
	proc: &mut SidecarProcess,
	workspace: &WorkspaceSnapshot,
	offset: usize,
) -> Result<Option<CaretPosition>, String> {
	let q = json!({
		"kind": "sourceOffsetToRenderedPositions",
		"filePath": workspace.main_file_path,
		"offset": offset,
	});
	match proc.request(workspace, q) {
		Ok(v) => Ok(parse_caret_position(&v)),
		Err(RpcError::Remote(_)) => Ok(None),
		Err(RpcError::Io(e)) => Err(e),
	}
}

fn query_selection_boxes(
	proc: &mut SidecarProcess,
	workspace: &WorkspaceSnapshot,
	start_offset: usize,
	end_offset: usize,
) -> Result<Vec<SelectionBox>, String> {
	let q = json!({
		"kind": "sourceRangeToRenderedSelectionBoxes",
		"filePath": workspace.main_file_path,
		"startOffset": start_offset,
		"endOffset": end_offset,
	});
	match proc.request(workspace, q) {
		Ok(v) => Ok(parse_selection_boxes(&v)),
		Err(RpcError::Remote(_)) => Ok(Vec::new()),
		Err(RpcError::Io(e)) => Err(e),
	}
}

fn render_png_page(
	proc: &mut SidecarProcess,
	workspace: &WorkspaceSnapshot,
	generation: u64,
	page_index: usize,
	ppi: f64,
) -> Result<Option<DecodedPageBitmap>, String> {
	let q = json!({
		"kind": "renderPngPage",
		"pageIndex": page_index,
		"ppi": ppi.clamp(72.0, 288.0),
	});
	let val = match proc.request(workspace, q) {
		Ok(v) => v,
		Err(RpcError::Remote(_)) => return Ok(None),
		Err(RpcError::Io(e)) => return Err(e),
	};
	let Some(png_page) = val.get("pngPage") else {
		return Ok(None);
	};
	let Some(b64) = png_page.get("pngBase64").and_then(Value::as_str) else {
		return Ok(None);
	};
	let Ok(png_bytes) = stencil_encoding::base64::decode_forgiving(b64.as_bytes()) else {
		return Ok(None);
	};
	let Ok(bitmap) = stencil_image::decode(
		stencil_image::Format::Png,
		&png_bytes,
		stencil_image::Limits::NONE,
	) else {
		return Ok(None);
	};
	let premul = bitmap.premultiply();
	let (width, height) = (premul.width, premul.height);
	Ok(Some(DecodedPageBitmap {
		generation,
		page_index,
		ppi,
		width,
		height,
		bytes: premul.into_bytes(),
	}))
}

fn parse_page_summary(val: &Value) -> Vec<PageMetrics> {
	let Some(pages) = val
		.get("pageSummary")
		.and_then(|s| s.get("pages"))
		.and_then(Value::as_array)
	else {
		return Vec::new();
	};
	pages
		.iter()
		.filter_map(|p| {
			let page_index = p.get("pageIndex")?.as_u64()? as usize;
			let sz = p.get("pageSize")?;
			let width_pt = sz.get("width")?.as_f64()? as f32;
			let height_pt = sz.get("height")?.as_f64()? as f32;
			Some(PageMetrics { page_index, width_pt, height_pt })
		})
		.collect()
}

fn parse_caret_position(val: &Value) -> Option<CaretPosition> {
	let positions = val.get("positions")?.as_array()?;
	let first = positions.first()?;
	parse_page_point(first)
}

fn parse_page_point(v: &Value) -> Option<CaretPosition> {
	Some(CaretPosition {
		page_index: v.get("pageIndex")?.as_u64()? as usize,
		x_pt:       v.get("x")?.as_f64()? as f32,
		y_pt:       v.get("y")?.as_f64()? as f32,
		height_pt:  v.get("height")?.as_f64()? as f32,
	})
}

fn parse_selection_boxes(val: &Value) -> Vec<SelectionBox> {
	let Some(boxes) = val.get("boxes").and_then(Value::as_array) else {
		return Vec::new();
	};
	boxes
		.iter()
		.filter_map(|b| {
			Some(SelectionBox {
				page_index: b.get("pageIndex")?.as_u64()? as usize,
				x_pt:       b.get("x")?.as_f64()? as f32,
				y_pt:       b.get("y")?.as_f64()? as f32,
				width_pt:   b.get("width")?.as_f64()? as f32,
				height_pt:  b.get("height")?.as_f64()? as f32,
			})
		})
		.collect()
}

fn parse_hit_offset(val: &Value) -> Option<usize> {
	let dht = val.get("documentHitTarget")?;
	if let Some(off) = dht
		.get("hitRange")
		.and_then(|r| r.get("start"))
		.and_then(|s| s.get("offset"))
		.and_then(Value::as_u64)
	{
		return Some(off as usize);
	}
	dht.get("target")
		.and_then(|t| t.get("range"))
		.and_then(|r| r.get("start"))
		.and_then(|s| s.get("offset"))
		.and_then(Value::as_u64)
		.map(|n| n as usize)
}

fn parse_visual_nav(val: &Value) -> (Option<usize>, Option<CaretPosition>, Option<f64>) {
	let Some(dvt) = val.get("documentVisualTarget") else {
		return (None, None, None);
	};
	let offset = dvt
		.get("target")
		.and_then(|t| t.get("range"))
		.and_then(|r| r.get("start"))
		.and_then(|s| s.get("offset"))
		.and_then(Value::as_u64)
		.map(|n| n as usize);
	let caret = dvt.get("position").and_then(parse_page_point);
	let preferred_x = dvt.get("preferredX").and_then(Value::as_f64);
	(offset, caret, preferred_x)
}

fn parse_command_plan(val: &Value) -> Option<(Vec<SourceEdit>, usize, usize)> {
	let plan = val.get("sourceCommandPlan")?;
	if plan.is_null() {
		return None;
	}
	let edits = plan
		.get("edits")?
		.as_array()?
		.iter()
		.filter_map(|e| {
			Some(SourceEdit {
				start:       e.get("startOffset")?.as_u64()? as usize,
				end:         e.get("endOffset")?.as_u64()? as usize,
				replacement: e.get("replacement")?.as_str()?.to_owned(),
			})
		})
		.collect();
	let selection_start = plan.get("selectionStartOffset")?.as_u64()? as usize;
	let selection_end = plan.get("selectionEndOffset")?.as_u64()? as usize;
	Some((edits, selection_start, selection_end))
}
