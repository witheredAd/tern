//! Integration tests for the native WYSIWYG Typst editor and sidecar engine.

use std::{
	cell::RefCell,
	path::Path,
	rc::Rc,
	time::{Duration, Instant},
};

use stencil_code::{Document, FileMeta, Kind, Mode};
use stencil_editor::{
	EditorSource, FileView,
	typst::engine::{
		EngineCmd, EngineEvent, PixelFormat, TypstEngine, WorkspaceSnapshot, find_sidecar_binary,
		spawn_sidecar,
	},
};
use stencil_textbuf::{Rope, encoding};
use stencil_thread::Wake;
use stencil_ui::{Document as UiDoc, EditCommand, InputEvent};

#[test]
fn sidecar_compiles_chinese_and_math_to_premul_bitmap() {
	let Some(bin) = find_sidecar_binary() else {
		eprintln!("skipping sidecar test: tylina-tinymist not found");
		return;
	};
	eprintln!("testing sidecar binary: {}", bin.display());
	let eng = spawn_sidecar(Wake::Noop);
	let ws = WorkspaceSnapshot::from_path(
		Some(Path::new("/tmp/tern-typst-int.typ")),
		1,
		"= 你好 Typst\n\n测试中文输入 $E = m c^2$\n".into(),
	);
	eng.send(EngineCmd::Compile {
		generation:    1,
		workspace:     ws.clone(),
		render_pages:  vec![0],
		ppi:           144.0,
		pixel_format:  PixelFormat::PremulRgba8,
		caret_offset:  5,
		selection:     Some((2, 8)),
		preedit_range: None,
		lens_range:    None,
	});
	let deadline = Instant::now() + Duration::from_secs(15);
	let mut got_layout = false;
	let mut got_bitmap = false;
	while Instant::now() < deadline && (!got_layout || !got_bitmap) {
		if let Some(ev) = eng.try_recv() {
			match ev {
				EngineEvent::LayoutReady { pages, caret, selection_boxes, .. } => {
					assert_eq!(pages.len(), 1);
					assert!(caret.is_some(), "expected caret position");
					assert!(!selection_boxes.is_empty(), "expected selection boxes");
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
			std::thread::sleep(Duration::from_millis(10));
		}
	}
	assert!(got_layout, "timed out waiting for LayoutReady");
	assert!(got_bitmap, "timed out waiting for PageBitmap");

	// Also verify pointer hit-testing round-trip on the compiled page.
	eng.send(EngineCmd::HitTest {
		seq:        1,
		workspace:  ws,
		page_index: 0,
		x_pt:       85.0,
		y_pt:       85.0,
		drag:       false,
		clicks:     1,
		extend:     false,
	});
	let mut got_hit = false;
	while Instant::now() < deadline && !got_hit {
		if let Some(EngineEvent::HitResolved { seq: 1, offset, .. }) = eng.try_recv() {
			assert!(offset.is_some(), "expected hit offset");
			got_hit = true;
		} else {
			std::thread::sleep(Duration::from_millis(10));
		}
	}
	assert!(got_hit, "timed out waiting for HitResolved");
}

#[test]
fn file_view_mounts_typst_and_toggles_source_mode_with_ime_commit() {
	let mut ui = UiDoc::new();
	let body = ui.body();
	let initial = "= 标题\n\n";
	let meta = FileMeta::new(
		"/tmp/file-view-typst.typ",
		Kind::Typst,
		initial.len() as u64,
		encoding::Meta::default(),
		false,
	);
	let doc = Rc::new(RefCell::new(Document::new(Rope::from(initial), meta, &Wake::Noop)));
	let source: EditorSource = doc.clone();

	let fh = FileView::mount(&mut ui, body, Kind::Typst, Mode::Rendered, true, source);
	fh.with_view(&mut ui, |ui, fv| {
		let d = doc.borrow();
		fv.show(ui, Some(&d));
		assert!(fv.typst().is_some(), "TypstHandle should be mounted in Mode::Rendered");
		assert!(fv.markdown().is_none(), "MarkdownHandle must NOT mount for Kind::Typst");
	});

	// Simulate native OS IME preedit + Chinese commit directly on the mounted TypstView.
	let typst = fh.view(&ui).unwrap().typst().unwrap();
	typst.focus(&mut ui);
	let stage = ui.focused().expect("Typst stage should receive focus");
	assert!(ui.edit_context(stage).is_some(), "Typst stage must expose an EditContext for OS IME");

	// Move caret to end, send preedit (must stay transient), then commit Chinese text
	// through the exact same stencil_ui input pipeline that macOS AppKit IME drives.
	typst.with_view(&mut ui, |ui, tv| {
		let d = doc.borrow();
		tv.goto(ui, &d, d.text.len());
	});
	assert!(ui.handle_input(InputEvent::Preedit {
		text:   "zhong'wen".into(),
		cursor: Some((9, 9)),
	}));
	assert_eq!(doc.borrow().text.to_string(), "= 标题\n\n", "Preedit must NOT mutate Document");

	assert!(ui.handle_input(InputEvent::Text("中文测试".into())));
	assert_eq!(doc.borrow().text.to_string(), "= 标题\n\n中文测试", "IME commit must apply to Document");

	// Undo via native EditCommand must cleanly revert.
	assert!(ui.handle_input(InputEvent::Command(EditCommand::Undo)));
	assert_eq!(doc.borrow().text.to_string(), "= 标题\n\n");

	// Toggle Rendered -> Source -> Rendered (⌘E) must preserve Document and mount CodeView cleanly.
	fh.with_view(&mut ui, |ui, fv| {
		let d = doc.borrow();
		fv.set_mode(ui, Some(&d), Mode::Source);
		assert_eq!(fv.mode(), Mode::Source);
		assert!(fv.code().is_some());
		fv.set_mode(ui, Some(&d), Mode::Rendered);
		assert_eq!(fv.mode(), Mode::Rendered);
	});
}
