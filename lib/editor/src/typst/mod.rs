//! Native WYSIWYG Typst editor (`Kind::Typst` in `Mode::Rendered`).
//!
//! Renders compiled Typst pages natively on Tern's GPU pipeline via
//! [`paint::TypstStagePainted`], backed by [`engine::SidecarEngine`]
//! (`tylina-tinymist --serve`) and Tern's shared [`stencil_code::Document`]
//! (single undo history, dirty state, save, and instant `⌘E` rendered ↔ source
//! toggling). All keyboard and CJK IME input flows through `stencil-ui`'s
//! native `EditContext` (`EventKind::BeforeInput`), keeping the OS candidate
//! window anchored directly to the rendered Typst caret.

pub mod engine;
pub mod input;
mod paint;

use std::{cell::RefCell, path::Path, rc::Rc};

use stencil_code::Document;
use stencil_kit::caret::CursorStyle;
use stencil_math::{Rect, Size};
use stencil_textbuf::Selection;
use stencil_thread::Wake;
use stencil_ui::{
	Cursor, EditContext, NodeId, Tag,
	css::{Length, Property as P},
	gfx, ui,
};

use self::{
	engine::{
		CaretPosition, EngineCmd, EngineEvent, NavDirection, NavGranularity, PageMetrics,
		PixelFormat, SelectionBox, TypstCommand, TypstEngine, WorkspaceSnapshot, splice_preedit,
	},
	input::{Did, clamp_char_boundary, word_range_at},
	paint::{SharedScene, TypstPageSlot, TypstScene, TypstStagePainted},
};
use crate::{
	host::{EditorSource, with_state},
	markdown::Anchor,
};

/// Vertical gap between consecutive rendered Typst pages (CSS px).
const PAGE_GAP: f32 = 18.0;
/// Horizontal padding around the page stack (CSS px).
const STAGE_PAD_X: f32 = 24.0;
/// Vertical padding above the first and below the last page (CSS px).
const STAGE_PAD_Y: f32 = 20.0;
/// Minimum zoom factor (`1.0` = 96 CSS px/in = 4/3 CSS px per Typst pt).
const MIN_ZOOM: f32 = 0.5;
/// Maximum zoom factor.
const MAX_ZOOM: f32 = 3.0;
/// Default CSS px per Typst point at 100% zoom (`96 / 72`).
const BASE_PX_PER_PT: f32 = 96.0 / engine::PT_PER_INCH;
/// Maximum page width when fitting to viewport (CSS px) before auto-shrinking.
const FIT_MAX_ZOOM: f32 = 1.25;
/// Caret blink half-period (ms).
const BLINK_HALF_MS: f64 = 530.0;

/// Active transient IME composition state (never committed to `Document`/Undo).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PreeditState {
	/// Uncommitted marked text from the OS IME.
	pub(super) text:   String,
	/// Optional selected byte range inside `text`.
	pub(super) cursor: Option<(usize, usize)>,
}

/// State stored on the `.ed-typst` root DOM node.
struct TypstNode {
	view:   TypstView,
	source: EditorSource,
}

/// Handle to a mounted [`TypstView`] stored on its `.ed-typst` root node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TypstHandle {
	root: NodeId,
}

impl TypstHandle {
	/// Mounts a [`TypstView`] into `parent` and returns its handle.
	pub fn mount(
		ui: &mut stencil_ui::Document,
		parent: NodeId,
		source: EditorSource,
		waker: Wake,
	) -> Self {
		TypstView::mount(ui, parent, source, waker)
	}

	/// Wraps an existing `.ed-typst` root node.
	pub const fn from_root(root: NodeId) -> Self {
		Self { root }
	}

	/// The `.ed-typst` root node.
	pub const fn root(self) -> NodeId {
		self.root
	}

	/// Replaces the [`EditorSource`] paired with this mounted view.
	pub fn set_source(self, doc: &mut stencil_ui::Document, source: EditorSource) {
		let _ = with_state::<TypstNode, _>(doc, self.root, |_, node| {
			node.source = source;
		});
	}

	/// Borrows the mounted [`TypstView`].
	pub fn view<'a>(self, doc: &'a stencil_ui::Document) -> Option<&'a TypstView> {
		doc.state::<TypstNode>(self.root).map(|n| &n.view)
	}

	/// Mutably accesses the mounted [`TypstView`].
	pub fn with_view<R>(
		self,
		doc: &mut stencil_ui::Document,
		f: impl FnOnce(&mut stencil_ui::Document, &mut TypstView) -> R,
	) -> Option<R> {
		with_state::<TypstNode, _>(doc, self.root, |doc, node| f(doc, &mut node.view))
	}

	/// Mutably accesses the mounted [`TypstView`] together with its [`Document`].
	pub fn with<R>(
		self,
		doc: &mut stencil_ui::Document,
		f: impl FnOnce(&mut stencil_ui::Document, &mut TypstView, Option<&mut Document>) -> R,
	) -> Option<R> {
		let mut f = Some(f);
		let mut out = None;
		let _ = with_state::<TypstNode, _>(doc, self.root, |doc, node| {
			let _ = node.source.with_doc(&mut |data| {
				if let Some(f) = f.take() {
					out = Some(f(doc, &mut node.view, data));
				}
			});
		});
		out
	}

	/// Focuses the Typst editor stage.
	pub fn focus(self, doc: &mut stencil_ui::Document) {
		let _ = self.with_view(doc, |doc, view| view.focus(doc));
	}

	/// Releases uploaded GPU page textures and stops the sidecar engine.
	pub fn release(self, doc: &mut stencil_ui::Document) {
		let _ = self.with_view(doc, |doc, view| view.release(doc));
	}
}

/// Native GPU WYSIWYG Typst editor view.
pub struct TypstView {
	/// `.ed-typst` root container.
	root:             NodeId,
	/// `.ed-typst-scroll` native scroll container.
	pub(super) scroll: NodeId,
	/// `.ed-typst-canvas` painted page stack & focusable `EditContext`.
	stage:            NodeId,
	/// `.ed-typst-preedit` immediate floating IME preedit pill.
	preedit_el:       NodeId,
	/// `.ed-typst-diag` unobtrusive bottom diagnostic pill.
	diag_el:          NodeId,
	/// Shared scene read by [`TypstStagePainted`].
	scene:            SharedScene,
	/// Background Typst compiler engine.
	engine:           Box<dyn TypstEngine>,
	/// Document version last synced into the compiler.
	pub(super) version: Option<u64>,
	/// Monotonic compile generation counter (incremented only on text/document changes).
	generation:       u64,
	/// Monotonic caret/selection query generation counter.
	caret_gen:        u64,
	/// Monotonic interactive query sequence counter.
	seq:              u64,
	/// Pending compile generation in flight (for `settled()`).
	pending_gen:      Option<u64>,
	/// Source selection (UTF-8 byte offsets in the canonical `Document`).
	pub(super) selection: Selection,
	/// Active transient IME composition (never stored in `Document`).
	pub(super) preedit: Option<PreeditState>,
	/// Rendered caret geometry from the compiler.
	caret:            Option<CaretPosition>,
	/// Selection highlight boxes from the compiler.
	selection_boxes:  Vec<SelectionBox>,
	/// Preedit highlight/underline boxes from the compiler.
	preedit_boxes:    Vec<SelectionBox>,
	/// Sticky X coordinate (Typst points) for Up/Down line navigation.
	pub(super) preferred_x: Option<f64>,
	/// Pending visual navigation direction for cross-block source-line fallback.
	pending_nav:      Option<NavDirection>,
	/// Whether edits are permitted.
	pub(super) editable: bool,
	/// Whether OS IME is enabled.
	ime:              bool,
	/// Host caret style preference.
	cursor:           CursorStyle,
	/// Timestamp (ms) when caret blink phase last reset.
	pub(super) epoch: f64,
	/// User zoom multiplier (`None` = fit viewport width comfortably).
	user_zoom:        Option<f32>,
	/// Last observed viewport size of `.ed-typst-scroll` (CSS px).
	pub(super) viewport: Size,
	/// Laid-out CSS size of `.ed-typst-canvas` (CSS px).
	pub(super) canvas_size: Size,
	/// Active pointer drag selection flag.
	pub(super) dragging: bool,
	/// Whether a scroll-into-view for the caret is pending after the next layout.
	scroll_to_caret:  bool,
	/// Cached last compiled page metrics.
	page_metrics:     Vec<PageMetrics>,
	/// Current diagnostic error message, if any.
	diagnostic:       Option<String>,
	/// Cached status summary for the toolbar.
	summary:          String,
	/// Latest snapshot path & contents cached for scroll-triggered page rasterization.
	last_snapshot:    Option<WorkspaceSnapshot>,
	/// Source revision counter passed to the sidecar.
	source_revision:  usize,
	/// Device pixel ratio last used for rasterization.
	last_dpr:         f32,
}

impl TypstView {
	/// Mounts a [`TypstView`] into `parent`.
	pub fn mount(
		ui: &mut stencil_ui::Document,
		parent: NodeId,
		source: EditorSource,
		waker: Wake,
	) -> TypstHandle {
		let engine = Box::new(engine::spawn_sidecar(waker));
		Self::mount_with_engine(ui, parent, source, engine)
	}

	/// Mounts a [`TypstView`] with a custom [`TypstEngine`] (used in tests).
	pub fn mount_with_engine(
		ui: &mut stencil_ui::Document,
		parent: NodeId,
		source: EditorSource,
		engine: Box<dyn TypstEngine>,
	) -> TypstHandle {
		let root = ui.create(Tag::Div);
		ui.append(parent, root);
		let mut scroll = NodeId::default();
		let mut stage = NodeId::default();
		let mut preedit_el = NodeId::default();
		let mut diag_el = NodeId::default();
		ui!(patch ui, root =>
			<div class="ed-typst" spellcheck="false">
				<div ref={&mut scroll} class="ed-typst-scroll">
					<div ref={&mut stage} class="ed-typst-canvas" tabindex="0">
						<div ref={&mut preedit_el} class="ed-typst-preedit ed-off"/>
					</div>
				</div>
				<div ref={&mut diag_el} class="ed-typst-diag ed-off"/>
			</div>
		);

		ui.set_edit_context(stage, Some(EditContext { multiline: true, read_only: false }));
		ui.set_ime(stage, true);
		ui.set_cursor(stage, Some(Cursor::Text));

		let scene = Rc::new(RefCell::new(TypstScene {
			scroll_node: Some(scroll),
			scale: BASE_PX_PER_PT,
			editable: true,
			..TypstScene::default()
		}));
		ui.set_painted(stage, TypstStagePainted::new(&scene));
		input::wire(ui, root, scroll, stage);

		let view = Self {
			root,
			scroll,
			stage,
			preedit_el,
			diag_el,
			scene,
			engine,
			version: None,
			generation: 0,
			caret_gen: 0,
			seq: 0,
			pending_gen: None,
			selection: Selection::caret(0),
			preedit: None,
			caret: None,
			selection_boxes: Vec::new(),
			preedit_boxes: Vec::new(),
			preferred_x: None,
			pending_nav: None,
			editable: true,
			ime: true,
			cursor: CursorStyle::PLAIN,
			epoch: 0.0,
			user_zoom: None,
			viewport: Size::new(0.0, 0.0),
			canvas_size: Size::new(0.0, 0.0),
			dragging: false,
			scroll_to_caret: false,
			page_metrics: Vec::new(),
			diagnostic: None,
			summary: String::new(),
			last_snapshot: None,
			source_revision: 0,
			last_dpr: 2.0,
		};
		ui.set_state(root, TypstNode { view, source });
		TypstHandle::from_root(root)
	}

	/// The `.ed-typst` root node.
	pub const fn root(&self) -> NodeId {
		self.root
	}

	/// Current primary selection (UTF-8 byte offsets in the canonical document).
	pub const fn selection(&self) -> Selection {
		self.selection
	}

	/// Whether edits are permitted.
	pub const fn editable(&self) -> bool {
		self.editable
	}

	/// Enables or disables editing (read-only documents still allow selection & copy).
	pub fn set_editable(&mut self, ui: &mut stencil_ui::Document, editable: bool) {
		if self.editable == editable {
			return;
		}
		self.editable = editable;
		ui.set_edit_context(
			self.stage,
			Some(EditContext { multiline: true, read_only: !editable }),
		);
		self.sync_scene_visuals(ui);
	}

	/// Sets the host caret style preference.
	pub fn set_cursor(&mut self, ui: &mut stencil_ui::Document, style: CursorStyle) {
		if self.cursor == style {
			return;
		}
		self.cursor = style;
		self.scene.borrow_mut().shape = style.shape;
		ui.mark_paint(self.stage);
	}

	/// Enables or disables OS input method (IME) delivery on the stage.
	pub fn set_ime(&mut self, ui: &mut stencil_ui::Document, on: bool) {
		self.ime = on;
		ui.set_ime(self.stage, on);
	}

	/// Gives keyboard focus to the Typst editor stage.
	pub fn focus(&mut self, ui: &mut stencil_ui::Document) {
		ui.focus(self.stage);
		self.epoch = ui.now;
		self.sync_scene_visuals(ui);
		self.publish_ime_caret(ui);
	}

	/// Syncs `doc` into the Typst view; cheap no-op if `doc.version` is unchanged.
	pub fn show(&mut self, ui: &mut stencil_ui::Document, doc: &Document) {
		if self.version == Some(doc.version) {
			return;
		}
		self.version = Some(doc.version);
		let len = doc.text.len();
		self.selection = Selection::new(
			clamp_char_boundary(&doc.text, self.selection.anchor.min(len)),
			clamp_char_boundary(&doc.text, self.selection.head.min(len)),
		);
		self.preedit = None;
		self.sync_preedit_pill(ui);
		self.note_summary(doc);
		self.request_compile(ui, doc);
	}

	/// Places the caret at `offset` and scrolls it into view (`⌃G`, find, etc.).
	pub fn goto(&mut self, ui: &mut stencil_ui::Document, doc: &Document, offset: usize) {
		self.show(ui, doc);
		let at = clamp_char_boundary(&doc.text, offset.min(doc.text.len()));
		self.selection = Selection::caret(at);
		self.epoch = ui.now;
		self.scroll_to_caret = true;
		self.request_caret_query(doc);
		self.note_summary(doc);
	}

	/// Carries over a selection when toggling `⌘E` Source → Rendered.
	pub fn take_selection(&mut self, sel: Selection) {
		self.selection = sel;
	}

	/// Carries over the scroll anchor when toggling `⌘E` Source → Rendered.
	pub fn set_anchor(&mut self, ui: &mut stencil_ui::Document, doc: &Document, anchor: Anchor) {
		self.show(ui, doc);
		let len = doc.text.len();
		if self.selection.anchor > len || self.selection.head > len {
			let at = clamp_char_boundary(&doc.text, anchor.offset.min(len));
			self.selection = Selection::caret(at);
		}
		self.scroll_to_caret = true;
		self.request_caret_query(doc);
		self.note_summary(doc);
	}

	/// Reports the current scroll/caret anchor for `⌘E` Rendered → Source.
	pub fn anchor(&self, ui: &stencil_ui::Document) -> Anchor {
		let y = self
			.caret_viewport_rect(ui)
			.map_or(0.0, |r| {
				let sr = ui.rect_now(self.scroll).raw();
				r.y - sr.y
			});
		Anchor { offset: self.selection.head, y }
	}

	/// One-line toolbar status summary (`Page 1 / 2 · Ln 1, Col 3 · 100%`).
	pub fn summary(&self) -> &str {
		&self.summary
	}

	/// Whether all pending compiles have finished.
	pub const fn settled(&self) -> bool {
		self.pending_gen.is_none()
	}

	/// Per-frame tick: drains sidecar events, uploads decoded page bitmaps,
	/// advances caret blink, and reports any edits/moves.
	pub(crate) fn tick(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &mut Document,
		now: f64,
		window: bool,
		out: &mut Vec<Did>,
	) -> bool {
		let mut changed = false;
		while let Some(ev) = self.engine.try_recv() {
			self.handle_engine_event(ui, doc, ev, out);
			changed = true;
		}
		if changed {
			self.note_summary(doc);
		}

		// Caret blink while focused and editable.
		let focused = window && ui.focused() == Some(self.stage);
		let mut more = self.pending_gen.is_some();
		let blink = if !focused || !self.editable {
			0.0
		} else {
			let elapsed = (now - self.epoch).max(0.0);
			let phase = (elapsed / BLINK_HALF_MS) as u64;
			more = true;
			if phase % 2 == 0 { 0.0 } else { 1.0 }
		};
		let hollow = !focused;
		let mut scene = self.scene.borrow_mut();
		if (scene.blink - blink).abs() > 1e-3 || scene.hollow != hollow || scene.editable != self.editable
		{
			scene.blink = blink;
			scene.hollow = hollow;
			scene.editable = self.editable;
			drop(scene);
			ui.mark_paint(self.stage);
		}
		more
	}

	/// Post-layout pass: tracks viewport resize and keeps IME caret aligned.
	pub fn fit(&mut self, ui: &mut stencil_ui::Document, doc: Option<&Document>) {
		let rect = ui.rect_now(self.scroll).raw();
		let new_vp = Size::new(rect.w, rect.h);
		if (new_vp.w - self.viewport.w).abs() > 1.0 || (new_vp.h - self.viewport.h).abs() > 1.0 {
			self.viewport = new_vp;
			if !self.page_metrics.is_empty() {
				self.relayout_pages(ui);
				if let Some(doc) = doc {
					self.queue_visible_pages(ui, doc);
				}
			}
		}
		self.publish_ime_caret(ui);
		self.sync_preedit_pill(ui);
	}

	/// Releases all uploaded GPU textures and stops the background sidecar.
	pub fn release(&mut self, ui: &mut stencil_ui::Document) {
		let mut scene = self.scene.borrow_mut();
		for page in &mut scene.pages {
			if let Some(key) = page.image.take() {
				ui.release_image_for(self.stage, key);
			}
		}
		scene.pages.clear();
		drop(scene);
		self.engine.send(EngineCmd::Shutdown);
	}

	pub(super) fn clamped_selection(&self, doc: &Document) -> Selection {
		let len = doc.text.len();
		Selection::new(
			clamp_char_boundary(&doc.text, self.selection.anchor.min(len)),
			clamp_char_boundary(&doc.text, self.selection.head.min(len)),
		)
	}

	/// Builds the live snapshot to compile, splicing transient IME preedit if active.
	fn build_snapshot(
		&mut self,
		doc: &Document,
	) -> (WorkspaceSnapshot, usize, Option<(usize, usize)>, Option<(usize, usize)>) {
		self.source_revision = self.source_revision.wrapping_add(1);
		let raw = doc.text.text(0..doc.text.len()).into_owned();
		let sel = self.clamped_selection(doc);
		let path = (!doc.meta.path.is_empty()).then(|| Path::new(doc.meta.path.as_str()));
		if let Some(pre) = &self.preedit {
			let spliced = splice_preedit(&raw, sel.start(), sel.end(), &pre.text, pre.cursor);
			let snap = WorkspaceSnapshot::from_path(path, self.source_revision, spliced.contents);
			(snap, spliced.caret_offset, None, Some(spliced.preedit_range))
		} else {
			let snap = WorkspaceSnapshot::from_path(path, self.source_revision, raw);
			let range = (!sel.is_empty()).then_some((sel.start(), sel.end()));
			(snap, sel.head, range, None)
		}
	}

	pub(super) fn request_compile(&mut self, ui: &stencil_ui::Document, doc: &Document) {
		self.generation = self.generation.wrapping_add(1);
		let generation = self.generation;
		self.pending_gen = Some(generation);
		let (workspace, caret_offset, selection, preedit_range) = self.build_snapshot(doc);
		self.last_snapshot = Some(workspace.clone());
		let render_pages = self.visible_page_indices(ui);
		let ppi = self.target_ppi();
		self.engine.send(EngineCmd::Compile {
			generation,
			workspace,
			render_pages,
			ppi,
			pixel_format: PixelFormat::PremulRgba8,
			caret_offset,
			selection,
			preedit_range,
			lens_range: None,
		});
	}

	pub(super) fn request_caret_query(&mut self, doc: &Document) {
		self.caret_gen = self.caret_gen.wrapping_add(1);
		let generation = self.caret_gen;
		let (workspace, offset, selection, preedit_range) = self.build_snapshot(doc);
		self.last_snapshot = Some(workspace.clone());
		self.engine.send(EngineCmd::QueryCaret {
			generation,
			workspace,
			offset,
			selection,
			preedit_range,
			lens_range: None,
		});
	}

	pub(super) fn request_visual_nav(
		&mut self,
		doc: &Document,
		direction: NavDirection,
		granularity: NavGranularity,
		extend: bool,
	) {
		self.seq = self.seq.wrapping_add(1);
		let seq = self.seq;
		let (workspace, offset, _, _) = self.build_snapshot(doc);
		let preferred_x = self
			.preferred_x
			.or_else(|| self.caret.map(|c| f64::from(c.x_pt)));
		self.preferred_x = preferred_x;
		self.pending_nav = Some(direction);
		self.engine.send(EngineCmd::VisualNav {
			seq,
			workspace,
			offset,
			direction,
			granularity,
			origin: self.caret,
			preferred_x,
			extend,
		});
	}

	pub(super) fn request_command(&mut self, doc: &Document, command: TypstCommand) {
		self.seq = self.seq.wrapping_add(1);
		let seq = self.seq;
		let sel = self.clamped_selection(doc);
		let (workspace, _, _, _) = self.build_snapshot(doc);
		self.engine.send(EngineCmd::RunCommand {
			seq,
			workspace,
			start_offset: sel.start(),
			end_offset: sel.end(),
			command,
		});
	}

	pub(super) fn hit_test_at(
		&mut self,
		ui: &stencil_ui::Document,
		doc: &Document,
		viewport_x: f32,
		viewport_y: f32,
		drag: bool,
		clicks: u32,
		extend: bool,
	) -> bool {
		let canvas_rect = ui.rect_now(self.stage).raw();
		let local_x = viewport_x - canvas_rect.x;
		let local_y = viewport_y - canvas_rect.y;
		let (page_index, x_pt, y_pt) = {
			let scene = self.scene.borrow();
			if scene.pages.is_empty() {
				return false;
			}
			let scale = scene.scale.max(0.01);
			// Find the page containing local_y, or the closest page vertically.
			let mut best_idx = 0;
			let mut best_dist = f32::INFINITY;
			for (i, p) in scene.pages.iter().enumerate() {
				let dist = if local_y < p.rect.y {
					p.rect.y - local_y
				} else if local_y > p.rect.bottom() {
					local_y - p.rect.bottom()
				} else {
					0.0
				};
				if dist < best_dist {
					best_dist = dist;
					best_idx = i;
				}
			}
			let page = &scene.pages[best_idx];
			let px = ((local_x - page.rect.x) / scale).clamp(0.0, page.width_pt);
			let py = ((local_y - page.rect.y) / scale).clamp(0.0, page.height_pt);
			(best_idx, f64::from(px), f64::from(py))
		};
		self.seq = self.seq.wrapping_add(1);
		let seq = self.seq;
		let (workspace, _, _, _) = self.build_snapshot(doc);
		self.engine.send(EngineCmd::HitTest {
			seq,
			workspace,
			page_index,
			x_pt,
			y_pt,
			drag,
			clicks,
			extend,
		});
		true
	}

	pub(super) fn on_scroll(&mut self, ui: &mut stencil_ui::Document, doc: Option<&Document>) {
		self.publish_ime_caret(ui);
		self.sync_preedit_pill(ui);
		if let Some(doc) = doc {
			self.queue_visible_pages(ui, doc);
		}
		ui.mark_paint(self.stage);
	}

	pub(super) fn step_zoom(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &Document,
		factor: f32,
	) {
		let cur = self.effective_zoom();
		let next = (cur * factor).clamp(MIN_ZOOM, MAX_ZOOM);
		self.user_zoom = Some(next);
		self.relayout_pages(ui);
		self.queue_visible_pages(ui, doc);
		self.note_summary(doc);
	}

	pub(super) fn reset_zoom(&mut self, ui: &mut stencil_ui::Document, doc: &Document) {
		self.user_zoom = None;
		self.relayout_pages(ui);
		self.queue_visible_pages(ui, doc);
		self.note_summary(doc);
	}

	fn effective_zoom(&self) -> f32 {
		if let Some(z) = self.user_zoom {
			return z.clamp(MIN_ZOOM, MAX_ZOOM);
		}
		let max_w_pt = self
			.page_metrics
			.iter()
			.map(|p| p.width_pt)
			.fold(0.0_f32, f32::max);
		if max_w_pt > 1.0 && self.viewport.w > STAGE_PAD_X * 2.0 + 40.0 {
			let avail = self.viewport.w - STAGE_PAD_X * 2.0;
			let fit = avail / (max_w_pt * BASE_PX_PER_PT);
			fit.clamp(MIN_ZOOM, FIT_MAX_ZOOM)
		} else {
			1.0
		}
	}

	fn current_scale(&self) -> f32 {
		BASE_PX_PER_PT * self.effective_zoom()
	}

	fn target_ppi(&self) -> f64 {
		let dpr = self.last_dpr.clamp(1.0, 3.0);
		(f64::from(engine::PT_PER_INCH) * f64::from(self.current_scale() / BASE_PX_PER_PT) * f64::from(dpr) * 1.333_333)
			.clamp(96.0, 240.0)
	}

	fn relayout_pages(&mut self, ui: &mut stencil_ui::Document) {
		let scale = self.current_scale();
		let mut max_w: f32 = 0.0;
		for p in &self.page_metrics {
			max_w = max_w.max(p.width_pt * scale);
		}
		let canvas_w = (max_w + STAGE_PAD_X * 2.0).max(self.viewport.w);
		let mut y = STAGE_PAD_Y;

		let mut scene = self.scene.borrow_mut();
		scene.scale = scale;

		// Preserve existing GPU images where page indices match.
		let mut old_images: Vec<Option<(stencil_ui::ImageKey, f64, u64)>> = scene
			.pages
			.iter_mut()
			.map(|slot| slot.image.take().map(|k| (k, slot.image_ppi, slot.image_gen)))
			.collect();
		let mut new_pages = Vec::with_capacity(self.page_metrics.len());
		for (i, m) in self.page_metrics.iter().enumerate() {
			let w = m.width_pt * scale;
			let h = m.height_pt * scale;
			let x = ((canvas_w - w) * 0.5).max(STAGE_PAD_X);
			let (image, image_ppi, image_gen) = old_images
				.get_mut(i)
				.and_then(Option::take)
				.map_or((None, 0.0, 0), |(k, ppi, g)| (Some(k), ppi, g));
			new_pages.push(TypstPageSlot {
				rect: Rect::new(x, y, w, h),
				width_pt: m.width_pt,
				height_pt: m.height_pt,
				image,
				image_ppi,
				image_gen,
			});
			y += h + PAGE_GAP;
		}
		// Release any leftover images from pages that no longer exist.
		for leftover in old_images.into_iter().flatten() {
			ui.release_image_for(self.stage, leftover.0);
		}
		scene.pages = new_pages;
		drop(scene);

		let canvas_h = (y - PAGE_GAP + STAGE_PAD_Y).max(self.viewport.h);
		self.canvas_size = Size::new(canvas_w, canvas_h);
		ui.style(self.stage)
			.set(P::Width, Length::Px(canvas_w))
			.set(P::Height, Length::Px(canvas_h));
		ui.mark_paint(self.stage);
		self.publish_ime_caret(ui);
	}

	fn visible_page_indices(&self, ui: &stencil_ui::Document) -> Vec<usize> {
		let scene = self.scene.borrow();
		if scene.pages.is_empty() {
			return vec![0];
		}
		let sn = ui.node(self.scroll);
		let s = sn.scroll;
		let vp_h = self.viewport.h.max(800.0);
		let top = (s.y - vp_h * 0.5).max(0.0);
		let bot = s.y + vp_h * 1.5;
		let mut out = Vec::new();
		for (i, p) in scene.pages.iter().enumerate() {
			if p.rect.bottom() >= top && p.rect.y <= bot {
				out.push(i);
			}
		}
		if out.is_empty() {
			out.push(0);
		}
		out
	}

	fn queue_visible_pages(&mut self, ui: &stencil_ui::Document, doc: &Document) {
		let ppi = self.target_ppi();
		let visible = self.visible_page_indices(ui);
		let needed: Vec<usize> = {
			let scene = self.scene.borrow();
			visible
				.into_iter()
				.filter(|&i| {
					scene.pages.get(i).is_some_and(|p| {
						p.image.is_none()
							|| p.image_gen < self.generation
							|| (p.image_ppi - ppi).abs() > 24.0
					})
				})
				.collect()
		};
		if needed.is_empty() {
			return;
		}
		let workspace = self
			.last_snapshot
			.clone()
			.unwrap_or_else(|| self.build_snapshot(doc).0);
		self.engine.send(EngineCmd::RenderPages {
			generation: self.generation,
			workspace,
			pages: needed,
			ppi,
			pixel_format: PixelFormat::PremulRgba8,
		});
	}

	fn handle_engine_event(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &mut Document,
		ev: EngineEvent,
		out: &mut Vec<Did>,
	) {
		match ev {
			EngineEvent::LayoutReady {
				generation,
				pages,
				caret,
				selection_boxes,
				preedit_boxes,
				..
			} => {
				if generation < self.generation {
					return;
				}
				self.set_diagnostic(ui, None);
				let geometry_changed = self.page_metrics != pages;
				self.page_metrics = pages;
				if geometry_changed {
					self.relayout_pages(ui);
				}
				self.caret = caret;
				self.selection_boxes = selection_boxes;
				self.preedit_boxes = preedit_boxes;
				self.sync_scene_visuals(ui);
				if self.scroll_to_caret {
					self.scroll_to_caret = false;
					self.ensure_caret_visible(ui);
				}
				self.publish_ime_caret(ui);
				self.sync_preedit_pill(ui);
			},
			EngineEvent::CaretReady {
				generation,
				caret,
				selection_boxes,
				preedit_boxes,
				..
			} => {
				if generation < self.caret_gen {
					return;
				}
				self.caret = caret;
				self.selection_boxes = selection_boxes;
				self.preedit_boxes = preedit_boxes;
				self.sync_scene_visuals(ui);
				if self.scroll_to_caret {
					self.scroll_to_caret = false;
					self.ensure_caret_visible(ui);
				}
				self.publish_ime_caret(ui);
				self.sync_preedit_pill(ui);
			},
			EngineEvent::PageBitmap(bmp) => {
				if self.pending_gen == Some(bmp.generation) {
					self.pending_gen = None;
				}
				let data = gfx::ImageData {
					width:  bmp.width,
					height: bmp.height,
					format: gfx::ImageFormat::Rgba8Premul,
					bytes:  bmp.bytes,
				};
				let mut scene = self.scene.borrow_mut();
				if let Some(slot) = scene.pages.get_mut(bmp.page_index) {
					let key = match slot.image {
						Some(old) => ui.replace_image_for(self.stage, old, data),
						None => ui.add_image_for(self.stage, data),
					};
					slot.image = Some(key);
					slot.image_ppi = bmp.ppi;
					slot.image_gen = bmp.generation;
				}
				drop(scene);
				ui.mark_paint(self.stage);
			},
			EngineEvent::HitResolved { seq, offset, drag, clicks, extend } => {
				if seq != self.seq {
					return;
				}
				let Some(offset) = offset else {
					return;
				};
				let len = doc.text.len();
				let at = clamp_char_boundary(&doc.text, offset.min(len));
				self.preferred_x = None;
				if clicks >= 2 && !drag {
					let word = word_range_at(&doc.text, at);
					self.set_selection(ui, doc, word, out);
				} else if drag || extend {
					let anchor = self.clamped_selection(doc).anchor;
					self.set_selection(ui, doc, Selection::new(anchor, at), out);
				} else {
					self.set_selection(ui, doc, Selection::caret(at), out);
				}
			},
			EngineEvent::VisualNavResolved { seq, offset, caret, preferred_x, extend } => {
				if seq != self.seq {
					return;
				}
				if let Some(px) = preferred_x {
					self.preferred_x = Some(px);
				}
				if let Some(at) = offset {
					self.pending_nav = None;
					let len = doc.text.len();
					let clamped = clamp_char_boundary(&doc.text, at.min(len));
					let anchor = if extend {
						self.clamped_selection(doc).anchor
					} else {
						clamped
					};
					self.selection = Selection::new(anchor, clamped);
					self.epoch = ui.now;
					if let Some(c) = caret {
						self.caret = Some(c);
					}
					self.scroll_to_caret = true;
					self.request_caret_query(doc);
					self.sync_scene_visuals(ui);
					self.ensure_caret_visible(ui);
					self.publish_ime_caret(ui);
					out.push(Did::Moved);
				} else if let Some(dir) = self.pending_nav.take() {
					let total_lines = doc.text.len_lines();
					let cur_head = self.clamped_selection(doc).head;
					let cur_line = doc.text.byte_to_line(cur_head);
					let cur_col = doc
						.text
						.text(doc.text.line_to_byte(cur_line)..cur_head)
						.chars()
						.count();
					let target_line = match dir {
						NavDirection::Up if cur_line > 0 => {
							let mut l = cur_line - 1;
							while l > 0 && doc.text.line(l).trim().is_empty() {
								l -= 1;
							}
							Some(l)
						},
						NavDirection::Down if cur_line + 1 < total_lines => {
							let mut l = cur_line + 1;
							while l + 1 < total_lines && doc.text.line(l).trim().is_empty() {
								l += 1;
							}
							Some(l)
						},
						_ => None,
					};
					if let Some(tl) = target_line {
						let line_start = doc.text.line_to_byte(tl);
						let line_str = doc.text.line(tl);
						let trimmed = line_str.trim_end_matches(['\n', '\r']);
						let col_byte = trimmed
							.char_indices()
							.nth(cur_col)
							.map_or(trimmed.len(), |(b, _)| b);
						let next_head = line_start + col_byte;
						let anchor = if extend {
							self.clamped_selection(doc).anchor
						} else {
							next_head
						};
						self.set_selection(ui, doc, Selection::new(anchor, next_head), out);
					}
				}
			},
			EngineEvent::CommandPlanned { seq, edits, selection_start, selection_end } => {
				if seq != self.seq {
					return;
				}
				self.apply_source_edits(ui, doc, edits, selection_start, selection_end, out);
			},
			EngineEvent::CompileError { generation, message } => {
				if generation < self.generation {
					return;
				}
				if self.pending_gen == Some(generation) {
					self.pending_gen = None;
				}
				self.set_diagnostic(ui, Some(message));
			},
			EngineEvent::EngineUnavailable(message) => {
				self.pending_gen = None;
				self.set_diagnostic(ui, Some(message));
			},
		}
	}

	pub(super) fn sync_scene_visuals(&self, ui: &mut stencil_ui::Document) {
		let mut scene = self.scene.borrow_mut();
		scene.caret = self.caret;
		scene.selection_boxes.clone_from(&self.selection_boxes);
		scene.preedit_boxes.clone_from(&self.preedit_boxes);
		scene.editable = self.editable;
		scene.shape = self.cursor.shape;
		scene.hollow = ui.focused() != Some(self.stage);
		drop(scene);
		ui.mark_paint(self.stage);
	}

	fn caret_canvas_rect(&self) -> Option<Rect> {
		let caret = self.caret?;
		let scene = self.scene.borrow();
		let page = scene.pages.get(caret.page_index)?;
		let scale = scene.scale.max(0.01);
		Some(Rect::new(
			page.rect.x + caret.x_pt * scale,
			page.rect.y + caret.y_pt * scale,
			stencil_code::cursor::THIN,
			(caret.height_pt * scale).max(14.0),
		))
	}

	fn caret_viewport_rect(&self, ui: &stencil_ui::Document) -> Option<Rect> {
		let local = self.caret_canvas_rect()?;
		let origin = ui.rect_now(self.stage).raw().origin();
		Some(local.translate(origin.x, origin.y))
	}

	pub(super) fn publish_ime_caret(&self, ui: &mut stencil_ui::Document) {
		if let Some(rect) = self.caret_viewport_rect(ui) {
			ui.set_edit_caret(self.stage, rect);
		}
	}

	fn ensure_caret_visible(&self, ui: &mut stencil_ui::Document) {
		let Some(local) = self.caret_canvas_rect() else {
			return;
		};
		let sn = ui.node(self.scroll);
		let s = sn.scroll;
		let vp_h = self.viewport.h;
		if vp_h <= 1.0 {
			return;
		}
		let margin = 48.0;
		if local.y < s.y + margin {
			ui.set_scroll(self.scroll, s.x, (local.y - margin).max(0.0));
		} else if local.bottom() > s.y + vp_h - margin {
			ui.set_scroll(self.scroll, s.x, (local.bottom() - vp_h + margin).max(0.0));
		}
	}

	/// Inline IME preedit is rendered directly inside the Typst page with an
	/// underline, so keep the legacy floating pill hidden to avoid duplication.
	pub(super) fn sync_preedit_pill(&self, ui: &mut stencil_ui::Document) {
		ui.add_class(self.preedit_el, "ed-off");
	}

	fn set_diagnostic(&mut self, ui: &mut stencil_ui::Document, msg: Option<String>) {
		if self.diagnostic == msg {
			return;
		}
		self.diagnostic = msg;
		if let Some(text) = &self.diagnostic {
			// Show concise first line in the bottom pill so it never blocks editing.
			let first = text.lines().next().unwrap_or(text.as_str()).to_owned();
			ui.remove_class(self.diag_el, "ed-off");
			ui!(patch ui, self.diag_el => <div class="ed-typst-diag">{first}</div>);
		} else {
			ui.add_class(self.diag_el, "ed-off");
		}
	}

	pub(super) fn note_summary(&mut self, doc: &Document) {
		let sel = self.clamped_selection(doc);
		let line = doc.text.byte_to_line(sel.head);
		let col = doc.text.text(doc.text.line_to_byte(line)..sel.head).chars().count() + 1;
		let total_pages = self.page_metrics.len();
		let zoom_pct = (self.effective_zoom() * 100.0).round() as i32;
		if total_pages > 0 {
			let cur_page = self.caret.map_or(1, |c| c.page_index + 1).min(total_pages);
			self.summary =
				format!("Page {cur_page} / {total_pages} · Ln {}, Col {col} · {zoom_pct}%", line + 1);
		} else {
			self.summary = format!("Ln {}, Col {col} · {zoom_pct}%", line + 1);
		}
	}
}

#[cfg(test)]
mod tests {
	use std::sync::{Arc, Mutex};

	use stencil_code::{Document, FileMeta, Kind};
	use stencil_textbuf::{Rope, encoding};
	use stencil_ui::{BeforeInput, Document as UiDoc, EditCommand};

	use super::*;
	use crate::host::EditorSource;

	struct MockEngine {
		cmds: Arc<Mutex<Vec<EngineCmd>>>,
	}

	impl TypstEngine for MockEngine {
		fn send(&self, cmd: EngineCmd) {
			self.cmds.lock().unwrap().push(cmd);
		}

		fn try_recv(&self) -> Option<EngineEvent> {
			None
		}
	}

	fn make_doc(src: &str) -> Rc<RefCell<Document>> {
		let meta = FileMeta::new(
			"/tmp/test.typ",
			Kind::Typst,
			src.len() as u64,
			encoding::Meta::default(),
			false,
		);
		Rc::new(RefCell::new(Document::new(Rope::from(src), meta, &Wake::Noop)))
	}

	#[test]
	fn chinese_ime_preedit_is_transient_and_insert_commits_cleanly() {
		let mut ui = UiDoc::new();
		let body = ui.body();
		let doc = make_doc("= 标题\n\n");
		let source: EditorSource = doc.clone();
		let cmds = Arc::new(Mutex::new(Vec::new()));
		let engine = Box::new(MockEngine { cmds: Arc::clone(&cmds) });
		let handle = TypstView::mount_with_engine(&mut ui, body, source, engine);

		handle.with(&mut ui, |ui, view, d| {
			let d = d.unwrap();
			view.show(ui, d);
			view.selection = Selection::caret(d.text.len());
			let mut out = Vec::new();
			// 1. IME preedit must NOT mutate the canonical Document or Undo stack!
			assert!(view.handle_before_input(
				ui,
				d,
				&BeforeInput::Preedit { text: "ni'hao".into(), cursor: Some((6, 6)) },
				&mut out,
			));
			assert_eq!(d.text.to_string(), "= 标题\n\n");
			assert!(out.is_empty());
			// The engine should have received the transient preview with "ni'hao" spliced in.
			let last = cmds.lock().unwrap().last().cloned().unwrap();
			match last {
				EngineCmd::Compile { workspace, preedit_range, .. } => {
					assert_eq!(workspace.contents, "= 标题\n\nni'hao");
					assert!(preedit_range.is_some());
				},
				other => panic!("expected Compile, got {other:?}"),
			}

			// 2. IME commits Chinese characters via BeforeInput::Insert.
			assert!(view.handle_before_input(
				ui,
				d,
				&BeforeInput::Insert("你好世界".into()),
				&mut out,
			));
			assert_eq!(d.text.to_string(), "= 标题\n\n你好世界");
			assert_eq!(out.len(), 1);
			assert!(view.preedit.is_none());

			// 3. Undo cleanly reverts the committed Chinese text.
			out.clear();
			assert!(view.handle_before_input(
				ui,
				d,
				&BeforeInput::Command(EditCommand::Undo),
				&mut out,
			));
			assert_eq!(d.text.to_string(), "= 标题\n\n");
		});
	}

	#[test]
	fn sidecar_round_trip_if_binary_present() {
		let Some(_) = engine::find_sidecar_binary() else {
			return;
		};
		let eng = engine::spawn_sidecar(Wake::Noop);
		let ws = WorkspaceSnapshot::from_path(
			Some(Path::new("/tmp/tern-typst-unit.typ")),
			1,
			"= 你好 Typst\n\n测试中文输入 $E = m c^2$\n".into(),
		);
		eng.send(EngineCmd::Compile {
			generation:    1,
			workspace:     ws,
			render_pages:  vec![0],
			ppi:           144.0,
			pixel_format:  PixelFormat::PremulRgba8,
			caret_offset:  5,
			selection:     Some((2, 8)),
			preedit_range: None,
			lens_range:    None,
		});
		let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
		let mut got_layout = false;
		let mut got_bitmap = false;
		while std::time::Instant::now() < deadline && (!got_layout || !got_bitmap) {
			if let Some(ev) = eng.try_recv() {
				match ev {
					EngineEvent::LayoutReady { pages, caret, selection_boxes, .. } => {
						assert!(!pages.is_empty());
						assert!(caret.is_some());
						assert!(!selection_boxes.is_empty());
						got_layout = true;
					},
					EngineEvent::PageBitmap(bmp) => {
						assert!(bmp.width > 100 && bmp.height > 100);
						assert_eq!(bmp.bytes.len(), (bmp.width * bmp.height * 4) as usize);
						got_bitmap = true;
					},
					EngineEvent::CompileError { message, .. } => panic!("compile error: {message}"),
					EngineEvent::EngineUnavailable(m) => panic!("unavailable: {m}"),
					_ => {},
				}
			} else {
				std::thread::sleep(std::time::Duration::from_millis(10));
			}
		}
		assert!(got_layout, "expected LayoutReady from sidecar");
		assert!(got_bitmap, "expected PageBitmap from sidecar");
	}
}
