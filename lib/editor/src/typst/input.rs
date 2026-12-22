//! Native OS input, IME composition, keyboard shortcuts, and pointer hit-testing
//! for [`super::TypstView`].
//!
//! All text input arrives through `stencil-ui`'s native `EditContext`
//! (`EventKind::BeforeInput`), giving macOS/Windows/Linux CJK IMEs exact caret
//! positioning (`Document::set_edit_caret`) and transactional edits straight into
//! `stencil_code::Document`.

use std::sync::Arc;

use stencil_code::{CodeAction, CodePolicy, Document};
use stencil_textbuf::{ChangeSet, EditKind, Selection, Selections, Transaction, segment};
use stencil_ui::{
	BeforeInput, EditCommand, Event, EventKind, Key, NodeId, PointerButton,
};

use super::{
	PreeditState, TypstHandle, TypstView,
	engine::{NavDirection, NavGranularity, TypstCommand},
};
use crate::{
	host::{EditorAction, EditorPolicy},
	markdown::keys::Chord,
};

/// Outcome of an input handler, emitted after releasing borrows on `TypstView`.
pub(crate) enum Did {
	Nothing,
	Moved,
	Edited(Transaction),
	Refused,
}

/// Emits queued actions on `root`.
pub(crate) fn report(ui: &mut stencil_ui::Document, root: NodeId, dids: Vec<Did>) {
	for did in dids {
		match did {
			Did::Nothing => {},
			Did::Moved => {
				ui.emit(root, EditorAction::SelectionChanged);
			},
			Did::Edited(tx) => {
				ui.emit(root, EditorAction::Edited(tx));
				ui.emit(root, EditorAction::SelectionChanged);
			},
			Did::Refused => {
				ui.emit(root, CodeAction::Refused);
			},
		}
	}
}

/// Runs `f` with the mounted [`TypstView`] and its backing [`Document`], synced first.
fn with<R>(
	ui: &mut stencil_ui::Document,
	root: NodeId,
	f: impl FnOnce(&mut TypstView, &mut stencil_ui::Document, &mut Document) -> R,
) -> Option<R> {
	TypstHandle::from_root(root)
		.with(ui, |ui, view, doc| {
			let doc = doc?;
			view.show(ui, doc);
			let res = f(view, ui, doc);
			view.note_summary(doc);
			Some(res)
		})
		.flatten()
}

/// Attaches all input and pointer handlers to the Typst view DOM.
pub(super) fn wire(ui: &mut stencil_ui::Document, root: NodeId, scroll: NodeId, stage: NodeId) {
	ui.on_event(root, EventKind::BeforeInput, move |ui, ev| before_input(ui, root, ev));
	ui.on_event(root, EventKind::KeyDown, move |ui, ev| keydown(ui, root, ev));
	ui.on_event(scroll, EventKind::PointerDown, move |ui, ev| pointerdown(ui, root, ev));
	ui.on_event(scroll, EventKind::PointerMove, move |ui, ev| pointermove(ui, root, ev));
	ui.on_event(scroll, EventKind::PointerUp, move |ui, _ev| pointerup(ui, root));
	ui.on_event(scroll, EventKind::Scroll, move |ui, _ev| {
		let _ = TypstHandle::from_root(root).with(ui, |ui, view, doc| {
			view.on_scroll(ui, doc.as_deref());
		});
	});
	ui.on_event(stage, EventKind::Focus, move |ui, _ev| {
		let _ = TypstHandle::from_root(root).with_view(ui, |ui, view| {
			view.epoch = ui.now;
			view.sync_scene_visuals(ui);
			view.publish_ime_caret(ui);
		});
	});
	ui.on_event(stage, EventKind::Blur, move |ui, _ev| {
		let _ = TypstHandle::from_root(root).with(ui, |ui, view, doc| {
			if view.preedit.take().is_some() {
				view.sync_preedit_pill(ui);
				if let Some(doc) = doc.as_deref() {
					view.request_compile(ui, doc);
				}
			}
			view.sync_scene_visuals(ui);
		});
	});
}

/// Runs undo or redo on `root`'s mounted [`TypstView`].
pub fn history_step(ui: &mut stencil_ui::Document, root: NodeId, redo: bool) {
	if let Some(did) = with(ui, root, |view, ui, doc| view.history(ui, doc, redo)) {
		report(ui, root, vec![did]);
	}
}

/// Runs a context-menu editing command (`Cut`, `Copy`, `SelectAll`) on `root`.
pub fn menu_command(ui: &mut stencil_ui::Document, root: NodeId, cmd: EditCommand) {
	let mut out = Vec::new();
	let _ = with(ui, root, |view, ui, doc| {
		let _ = view.handle_before_input(ui, doc, &BeforeInput::Command(cmd), &mut out);
	});
	report(ui, root, out);
}

/// Runs a formatting chord (`⌘B`, `⌘I`, `⇧⌘X`, `⇧⏎`, `⇧Tab`) on `root`.
pub fn run_chord(ui: &mut stencil_ui::Document, root: NodeId, chord: Chord) -> bool {
	let mut out = Vec::new();
	let ran = with(ui, root, |view, ui, doc| {
		view.handle_chord(ui, doc, chord, &mut out)
	});
	report(ui, root, out);
	ran == Some(true)
}

fn before_input(ui: &mut stencil_ui::Document, root: NodeId, ev: &mut Event) {
	let Some(input) = ev.before_input.take() else {
		return;
	};
	let mut out = Vec::new();
	let handled = with(ui, root, |view, ui, doc| {
		view.handle_before_input(ui, doc, &input, &mut out)
	});
	if handled == Some(true) {
		ev.prevent();
	} else {
		ev.before_input = Some(input);
	}
	report(ui, root, out);
}

fn keydown(ui: &mut stencil_ui::Document, root: NodeId, ev: &mut Event) {
	let Some(press) = ev.key_press() else {
		return;
	};
	let keeps = ui
		.context::<CodePolicy>(root)
		.and_then(|p| p.keeps.clone())
		.is_some_and(|f| f(ui, root, &press));
	if keeps {
		return;
	}
	// Zoom shortcuts: Cmd/Ctrl + '+', '-', '0'.
	if press.mods.primary && !press.mods.alt && !press.mods.secondary {
		let zoomed = match press.key {
			Key::Char('=' | '+') => Some(1.12_f32),
			Key::Char('-') => Some(1.0 / 1.12_f32),
			Key::Char('0') => Some(0.0_f32),
			_ => None,
		};
		if let Some(factor) = zoomed {
			let _ = with(ui, root, |view, ui, doc| {
				if factor == 0.0 {
					view.reset_zoom(ui, doc);
				} else {
					view.step_zoom(ui, doc, factor);
				}
			});
			ev.prevent();
			return;
		}
	}
	// Formatting chords shared with Tern's Markdown keymap (⌘B, ⌘I, ⇧⌘X, ⇧⏎, ⇧Tab).
	if let Some(chord) = ui
		.context::<EditorPolicy>(root)
		.and_then(|p| (p.markdown_chord)(ui, root, &press))
	{
		let mut out = Vec::new();
		let handled = with(ui, root, |view, ui, doc| {
			view.handle_chord(ui, doc, chord, &mut out)
		});
		report(ui, root, out);
		if handled == Some(true) {
			ev.prevent();
		}
		return;
	}
}

fn pointerdown(ui: &mut stencil_ui::Document, root: NodeId, ev: &mut Event) {
	if ev.button != PointerButton::Primary {
		return;
	}
	let (x, y, clicks, extend) = (ev.x, ev.y, ev.clicks, ev.mods.shift);
	let took = with(ui, root, |view, ui, doc| {
		view.focus(ui);
		if view.hit_test_at(ui, doc, x, y, false, clicks, extend) {
			view.dragging = true;
			ui.set_pointer_capture(view.scroll);
			true
		} else {
			false
		}
	});
	if took == Some(true) {
		ev.prevent();
	}
}

fn pointermove(ui: &mut stencil_ui::Document, root: NodeId, ev: &Event) {
	let (x, y) = (ev.x, ev.y);
	let _ = with(ui, root, |view, ui, doc| {
		if view.dragging {
			let _ = view.hit_test_at(ui, doc, x, y, true, 1, true);
		}
	});
}

fn pointerup(ui: &mut stencil_ui::Document, root: NodeId) {
	let _ = TypstHandle::from_root(root).with_view(ui, |ui, view| {
		if view.dragging {
			view.dragging = false;
			ui.release_pointer_capture();
		}
	});
}

const fn is_editing_command(cmd: EditCommand) -> bool {
	!matches!(
		cmd,
		EditCommand::MoveLeft { .. }
			| EditCommand::MoveRight { .. }
			| EditCommand::MoveWordLeft { .. }
			| EditCommand::MoveWordRight { .. }
			| EditCommand::MoveLineStart { .. }
			| EditCommand::MoveLineEnd { .. }
			| EditCommand::MoveParagraphBackward { .. }
			| EditCommand::MoveParagraphForward { .. }
			| EditCommand::MoveUp { .. }
			| EditCommand::MoveDown { .. }
			| EditCommand::MoveDocStart { .. }
			| EditCommand::MoveDocEnd { .. }
			| EditCommand::PageUp { .. }
			| EditCommand::PageDown { .. }
			| EditCommand::ScrollToStart
			| EditCommand::ScrollToEnd
			| EditCommand::SelectAll
			| EditCommand::Copy
			| EditCommand::Cancel
	)
}

impl TypstView {
	pub(super) fn handle_before_input(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &mut Document,
		input: &BeforeInput,
		out: &mut Vec<Did>,
	) -> bool {
		let can_edit = self.editable && !doc.read_only();
		match input {
			BeforeInput::Preedit { text, cursor } => {
				if !can_edit {
					out.push(Did::Refused);
					return true;
				}
				self.epoch = ui.now;
				self.preedit = if text.is_empty() {
					None
				} else {
					Some(PreeditState { text: text.clone(), cursor: *cursor })
				};
				self.sync_preedit_pill(ui);
				self.request_compile(ui, doc);
				true
			},
			BeforeInput::Insert(text) => {
				if !can_edit {
					out.push(Did::Refused);
					return true;
				}
				self.preedit = None;
				self.sync_preedit_pill(ui);
				self.splice_text(ui, doc, text, EditKind::Insert, out);
				true
			},
			BeforeInput::Paste(text) => {
				if !can_edit {
					out.push(Did::Refused);
					return true;
				}
				if text.is_empty() {
					return false;
				}
				self.preedit = None;
				self.sync_preedit_pill(ui);
				self.splice_text(ui, doc, text, EditKind::Paste, out);
				true
			},
			BeforeInput::Select { anchor, focus } => {
				let len = doc.text.len();
				let a = clamp_char_boundary(&doc.text, (*anchor).min(len));
				let f = clamp_char_boundary(&doc.text, (*focus).min(len));
				self.set_selection(ui, doc, Selection::new(a, f), out);
				true
			},
			BeforeInput::Command(cmd) => self.handle_command(ui, doc, *cmd, can_edit, out),
		}
	}

	fn handle_command(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &mut Document,
		cmd: EditCommand,
		can_edit: bool,
		out: &mut Vec<Did>,
	) -> bool {
		if is_editing_command(cmd) && !can_edit {
			out.push(Did::Refused);
			return true;
		}
		match cmd {
			EditCommand::Undo => {
				let did = self.history(ui, doc, false);
				out.push(did);
				true
			},
			EditCommand::Redo => {
				let did = self.history(ui, doc, true);
				out.push(did);
				true
			},
			EditCommand::Copy => {
				let sel = self.clamped_selection(doc);
				if !sel.is_empty() {
					let text = doc.text.text(sel.start()..sel.end()).into_owned();
					ui.copy(text);
				}
				true
			},
			EditCommand::Cut => {
				let sel = self.clamped_selection(doc);
				if !sel.is_empty() {
					let text = doc.text.text(sel.start()..sel.end()).into_owned();
					ui.copy(text);
					self.preedit = None;
					self.sync_preedit_pill(ui);
					self.splice_text(ui, doc, "", EditKind::Delete, out);
				}
				true
			},
			EditCommand::SelectAll => {
				self.set_selection(ui, doc, Selection::new(0, doc.text.len()), out);
				true
			},
			EditCommand::Cancel => {
				if self.preedit.take().is_some() {
					self.sync_preedit_pill(ui);
					self.request_compile(ui, doc);
				} else {
					let head = self.clamped_selection(doc).head;
					self.set_selection(ui, doc, Selection::caret(head), out);
				}
				true
			},
			EditCommand::DeleteBackward => {
				self.delete_relative(ui, doc, DeleteOp::CharBack, out);
				true
			},
			EditCommand::DeleteForward => {
				self.delete_relative(ui, doc, DeleteOp::CharFwd, out);
				true
			},
			EditCommand::DeleteWordBackward => {
				self.delete_relative(ui, doc, DeleteOp::WordBack, out);
				true
			},
			EditCommand::DeleteWordForward => {
				self.delete_relative(ui, doc, DeleteOp::WordFwd, out);
				true
			},
			EditCommand::DeleteToLineStart => {
				self.delete_relative(ui, doc, DeleteOp::LineStart, out);
				true
			},
			EditCommand::DeleteToLineEnd => {
				self.delete_relative(ui, doc, DeleteOp::LineEnd, out);
				true
			},
			EditCommand::InsertNewline => {
				self.preedit = None;
				self.sync_preedit_pill(ui);
				let insertion = smart_newline(doc, self.clamped_selection(doc));
				self.splice_text(ui, doc, &insertion, EditKind::Insert, out);
				true
			},
			EditCommand::InsertTab => {
				self.preedit = None;
				self.sync_preedit_pill(ui);
				self.splice_text(ui, doc, "  ", EditKind::Insert, out);
				true
			},
			EditCommand::MoveLeft { extend } => {
				self.preferred_x = None;
				let sel = self.clamped_selection(doc);
				let next = if !extend && !sel.is_empty() {
					sel.start()
				} else {
					prev_char_offset(&doc.text, sel.head)
				};
				self.move_head(ui, doc, next, extend, out);
				true
			},
			EditCommand::MoveRight { extend } => {
				self.preferred_x = None;
				let sel = self.clamped_selection(doc);
				let next = if !extend && !sel.is_empty() {
					sel.end()
				} else {
					next_char_offset(&doc.text, sel.head)
				};
				self.move_head(ui, doc, next, extend, out);
				true
			},
			EditCommand::MoveWordLeft { extend } => {
				self.preferred_x = None;
				let head = self.clamped_selection(doc).head;
				let next = prev_word_offset(&doc.text, head);
				self.move_head(ui, doc, next, extend, out);
				true
			},
			EditCommand::MoveWordRight { extend } => {
				self.preferred_x = None;
				let head = self.clamped_selection(doc).head;
				let next = next_word_offset(&doc.text, head);
				self.move_head(ui, doc, next, extend, out);
				true
			},
			EditCommand::MoveLineStart { extend } | EditCommand::MoveParagraphBackward { extend } => {
				self.preferred_x = None;
				let head = self.clamped_selection(doc).head;
				let line = doc.text.byte_to_line(head);
				let next = doc.text.line_to_byte(line);
				self.move_head(ui, doc, next, extend, out);
				true
			},
			EditCommand::MoveLineEnd { extend } | EditCommand::MoveParagraphForward { extend } => {
				self.preferred_x = None;
				let head = self.clamped_selection(doc).head;
				let next = line_end_byte(&doc.text, head);
				self.move_head(ui, doc, next, extend, out);
				true
			},
			EditCommand::MoveDocStart { extend } => {
				self.preferred_x = None;
				self.move_head(ui, doc, 0, extend, out);
				true
			},
			EditCommand::MoveDocEnd { extend } => {
				self.preferred_x = None;
				self.move_head(ui, doc, doc.text.len(), extend, out);
				true
			},
			EditCommand::MoveUp { extend } => {
				self.request_visual_nav(doc, NavDirection::Up, NavGranularity::VisualLine, extend);
				true
			},
			EditCommand::MoveDown { extend } => {
				self.request_visual_nav(doc, NavDirection::Down, NavGranularity::VisualLine, extend);
				true
			},
			EditCommand::PageUp { .. } => {
				let cur = ui.node(self.scroll).scroll;
				let h = self.viewport.h.max(200.0);
				ui.set_scroll(self.scroll, cur.x, (cur.y - h * 0.85).max(0.0));
				self.on_scroll(ui, Some(doc));
				true
			},
			EditCommand::PageDown { .. } => {
				let cur = ui.node(self.scroll).scroll;
				let h = self.viewport.h.max(200.0);
				ui.set_scroll(self.scroll, cur.x, cur.y + h * 0.85);
				self.on_scroll(ui, Some(doc));
				true
			},
			EditCommand::ScrollToStart => {
				ui.set_scroll(self.scroll, 0.0, 0.0);
				self.on_scroll(ui, Some(doc));
				true
			},
			EditCommand::ScrollToEnd => {
				ui.set_scroll(self.scroll, 0.0, self.canvas_size.h);
				self.on_scroll(ui, Some(doc));
				true
			},
			EditCommand::Paste | EditCommand::Yank => false,
		}
	}

	pub(super) fn handle_chord(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &mut Document,
		chord: Chord,
		out: &mut Vec<Did>,
	) -> bool {
		if !self.editable || doc.read_only() {
			out.push(Did::Refused);
			return true;
		}
		match chord {
			Chord::Bold => {
				self.request_command(doc, TypstCommand::ToggleStrong);
				true
			},
			Chord::Italic => {
				self.request_command(doc, TypstCommand::ToggleEmphasis);
				true
			},
			Chord::Strike => {
				self.request_command(doc, TypstCommand::ToggleStrikethrough);
				true
			},
			Chord::HardBreak => {
				self.preedit = None;
				self.sync_preedit_pill(ui);
				self.splice_text(ui, doc, " \\\n", EditKind::Insert, out);
				true
			},
			Chord::Outdent => {
				self.request_command(doc, TypstCommand::OutdentList);
				true
			},
			_ => false,
		}
	}

	pub(super) fn history(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &mut Document,
		redo: bool,
	) -> Did {
		if !self.editable || doc.read_only() {
			return Did::Refused;
		}
		self.preedit = None;
		self.sync_preedit_pill(ui);
		let tx = if redo { doc.redo() } else { doc.undo() };
		let Some(tx) = tx else {
			return Did::Nothing;
		};
		let sel = tx.after.primary();
		let len = doc.text.len();
		self.selection = Selection::new(
			clamp_char_boundary(&doc.text, sel.anchor.min(len)),
			clamp_char_boundary(&doc.text, sel.head.min(len)),
		);
		self.version = Some(doc.version);
		self.epoch = ui.now;
		self.preferred_x = None;
		self.request_compile(ui, doc);
		Did::Edited(tx)
	}

	pub(super) fn splice_text(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &mut Document,
		replacement: &str,
		kind: EditKind,
		out: &mut Vec<Did>,
	) {
		let sel = self.clamped_selection(doc);
		let from = sel.start();
		let to = sel.end();
		if from == to && replacement.is_empty() {
			return;
		}
		let Ok(changes) = ChangeSet::from_edits(
			doc.text.len(),
			std::iter::once((from..to, Arc::<str>::from(replacement))),
		) else {
			return;
		};
		if changes.is_empty() {
			return;
		}
		let after_at = from + replacement.len();
		let after = Selection::caret(after_at);
		let tx = Transaction {
			changes,
			before: Selections::single(sel),
			after: Selections::single(after),
			kind,
			at_ms: ui.now,
		};
		doc.apply(&tx);
		self.version = Some(doc.version);
		self.selection = after;
		self.epoch = ui.now;
		self.preferred_x = None;
		self.request_compile(ui, doc);
		out.push(Did::Edited(tx));
	}

	pub(super) fn apply_source_edits(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &mut Document,
		edits: Vec<super::engine::SourceEdit>,
		selection_start: usize,
		selection_end: usize,
		out: &mut Vec<Did>,
	) {
		if edits.is_empty() || !self.editable || doc.read_only() {
			return;
		}
		let len = doc.text.len();
		let before = self.clamped_selection(doc);
		let pairs: Vec<_> = edits
			.into_iter()
			.filter(|e| e.start <= e.end && e.end <= len)
			.map(|e| (e.start..e.end, Arc::<str>::from(e.replacement.as_str())))
			.collect();
		let Ok(changes) = ChangeSet::from_edits(len, pairs) else {
			return;
		};
		if changes.is_empty() {
			return;
		}
		let after = Selection::new(selection_start, selection_end);
		let tx = Transaction {
			changes,
			before: Selections::single(before),
			after: Selections::single(after),
			kind: EditKind::Other,
			at_ms: ui.now,
		};
		doc.history.break_group();
		doc.apply(&tx);
		let actual_len = doc.text.len();
		self.selection = Selection::new(
			clamp_char_boundary(&doc.text, after.anchor.min(actual_len)),
			clamp_char_boundary(&doc.text, after.head.min(actual_len)),
		);
		self.version = Some(doc.version);
		self.epoch = ui.now;
		self.preferred_x = None;
		self.request_compile(ui, doc);
		out.push(Did::Edited(tx));
	}

	fn delete_relative(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &mut Document,
		op: DeleteOp,
		out: &mut Vec<Did>,
	) {
		self.preedit = None;
		self.sync_preedit_pill(ui);
		let sel = self.clamped_selection(doc);
		let (from, to) = if !sel.is_empty() {
			(sel.start(), sel.end())
		} else {
			let at = sel.head;
			match op {
				DeleteOp::CharBack => (prev_char_offset(&doc.text, at), at),
				DeleteOp::CharFwd => (at, next_char_offset(&doc.text, at)),
				DeleteOp::WordBack => (prev_word_offset(&doc.text, at), at),
				DeleteOp::WordFwd => (at, next_word_offset(&doc.text, at)),
				DeleteOp::LineStart => {
					let line = doc.text.byte_to_line(at);
					let start = doc.text.line_to_byte(line);
					if start == at && at > 0 {
						(prev_char_offset(&doc.text, at), at)
					} else {
						(start, at)
					}
				},
				DeleteOp::LineEnd => {
					let end = line_end_byte(&doc.text, at);
					if end == at {
						(at, next_char_offset(&doc.text, at))
					} else {
						(at, end)
					}
				},
			}
		};
		if from >= to {
			return;
		}
		self.selection = Selection::new(from, to);
		self.splice_text(ui, doc, "", EditKind::Delete, out);
	}

	fn move_head(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &Document,
		next_head: usize,
		extend: bool,
		out: &mut Vec<Did>,
	) {
		let cur = self.clamped_selection(doc);
		let anchor = if extend { cur.anchor } else { next_head };
		self.set_selection(ui, doc, Selection::new(anchor, next_head), out);
	}

	pub(super) fn set_selection(
		&mut self,
		ui: &mut stencil_ui::Document,
		doc: &Document,
		sel: Selection,
		out: &mut Vec<Did>,
	) {
		let len = doc.text.len();
		let clamped = Selection::new(
			clamp_char_boundary(&doc.text, sel.anchor.min(len)),
			clamp_char_boundary(&doc.text, sel.head.min(len)),
		);
		if clamped == self.selection {
			return;
		}
		self.selection = clamped;
		self.epoch = ui.now;
		self.request_caret_query(doc);
		self.sync_scene_visuals(ui);
		out.push(Did::Moved);
	}
}

#[derive(Clone, Copy)]
enum DeleteOp {
	CharBack,
	CharFwd,
	WordBack,
	WordFwd,
	LineStart,
	LineEnd,
}

/// Clamps `offset` down to a valid UTF-8 character boundary in `rope`.
pub(super) fn clamp_char_boundary(rope: &stencil_textbuf::Rope, offset: usize) -> usize {
	rope.floor_char(offset.min(rope.len()))
}

fn prev_char_offset(rope: &stencil_textbuf::Rope, at: usize) -> usize {
	segment::prev_grapheme(rope, clamp_char_boundary(rope, at))
}

fn next_char_offset(rope: &stencil_textbuf::Rope, at: usize) -> usize {
	segment::next_grapheme(rope, clamp_char_boundary(rope, at))
}

fn line_end_byte(rope: &stencil_textbuf::Rope, at: usize) -> usize {
	let line = rope.byte_to_line(clamp_char_boundary(rope, at));
	let start = rope.line_to_byte(line);
	let text = rope.line(line);
	let trimmed = text.trim_end_matches(['\n', '\r']);
	start + trimmed.len()
}

fn prev_word_offset(rope: &stencil_textbuf::Rope, at: usize) -> usize {
	segment::word_left(rope, clamp_char_boundary(rope, at))
}

fn next_word_offset(rope: &stencil_textbuf::Rope, at: usize) -> usize {
	segment::word_right(rope, clamp_char_boundary(rope, at))
}

/// Computes word boundaries around `at` for double-click word selection.
pub(super) fn word_range_at(rope: &stencil_textbuf::Rope, at: usize) -> Selection {
	let at = clamp_char_boundary(rope, at);
	let (start, end) = segment::word_at(rope, at);
	if start < end {
		Selection::new(start, end)
	} else {
		Selection::caret(at)
	}
}

/// Context-aware newline insertion for WYSIWYG Typst typing:
/// - On a bullet/numbered list item (`- `, `+ `), continues the list.
/// - Inside math (`$...$`), raw blocks, or code expressions (`#...`), inserts `\n`.
/// - On headings or normal prose paragraphs, inserts `\n\n` so Typst starts a new paragraph.
fn smart_newline(doc: &Document, sel: Selection) -> String {
	let at = clamp_char_boundary(&doc.text, sel.start());
	let line_idx = doc.text.byte_to_line(at);
	let line_start = doc.text.line_to_byte(line_idx);
	let line = doc.text.line(line_idx);
	let before = doc.text.text(line_start..at);
	let trimmed_start = before.trim_start();
	let indent_len = before.len() - trimmed_start.len();
	let indent = &before[..indent_len];

	if trimmed_start.starts_with("- ") {
		return format!("\n{indent}- ");
	}
	if trimmed_start.starts_with("+ ") {
		return format!("\n{indent}+ ");
	}
	// Inside inline math (odd number of `$` before caret on this line) or `#` code line: single `\n`.
	let dollar_count = before.bytes().filter(|&b| b == b'$').count();
	if dollar_count % 2 == 1
		|| trimmed_start.starts_with('#')
		|| trimmed_start.starts_with("```")
		|| trimmed_start.starts_with("//")
	{
		return "\n".to_owned();
	}
	// If the line is already blank, a single newline is plenty.
	if line.trim().is_empty() {
		return "\n".to_owned();
	}
	"\n\n".to_owned()
}
