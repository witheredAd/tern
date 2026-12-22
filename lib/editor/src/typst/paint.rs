//! GPU page-stack painter for [`super::TypstView`].
//!
//! Renders centered Typst paper cards with drop shadows, uploaded premultiplied
//! PNG textures (`cx.image`), text selection rectangles, IME preedit underline
//! markers, and a blinking caret synchronized with Tern's theme CSS variables.

use std::{cell::RefCell, rc::Rc};

use stencil_color::Rgba;
use stencil_kit::caret::CaretShape;
use stencil_math::{Rect, Vec2};
use stencil_ui::{
	ImageKey, NodeId, PaintCx, Painted, VarColor,
	gfx::{self, Radii, Sampling, Shadow},
};

use super::engine::{CaretPosition, SelectionBox};

/// Corner radius of each Typst paper card (CSS px).
const PAGE_RADIUS: f32 = 2.0;
/// Extra viewport culling margin for card shadows (CSS px).
const SHADOW_MARGIN: f32 = 18.0;
/// Selection highlight corner radius (CSS px).
const SEL_RADIUS: f32 = 2.0;

/// One Typst page slot laid out inside `.ed-typst-canvas`.
#[derive(Clone, Debug)]
pub struct TypstPageSlot {
	/// Page rectangle in `.ed-typst-canvas` local CSS px.
	pub rect:       Rect,
	/// Page width in Typst points.
	pub width_pt:   f32,
	/// Page height in Typst points.
	pub height_pt:  f32,
	/// Uploaded GPU texture key for this page, if rendered.
	pub image:      Option<ImageKey>,
	/// PPI at which `image` was rasterized.
	pub image_ppi:  f64,
	/// Compile generation that produced `image`.
	pub image_gen:  u64,
}

/// Shared scene read by [`TypstStagePainted`] during paint.
#[derive(Default)]
pub struct TypstScene {
	/// Owning `.ed-typst-scroll` node for viewport culling.
	pub scroll_node:     Option<NodeId>,
	/// Current scale factor (CSS px per Typst point).
	pub scale:           f32,
	/// Laid-out page slots in document order.
	pub pages:           Vec<TypstPageSlot>,
	/// Active selection highlight boxes (Typst points).
	pub selection_boxes: Vec<SelectionBox>,
	/// Active IME preedit underline boxes (Typst points).
	pub preedit_boxes:   Vec<SelectionBox>,
	/// Primary caret position on a rendered page (Typst points).
	pub caret:           Option<CaretPosition>,
	/// Caret shape from user preferences.
	pub shape:           Option<CaretShape>,
	/// Blink fade factor (`0.0` visible, `1.0` hidden).
	pub blink:           f32,
	/// Whether the editor is unfocused (hollow caret, dimmed selection).
	pub hollow:          bool,
	/// Whether the document is editable (controls caret visibility).
	pub editable:        bool,
}

/// Shared handle to [`TypstScene`].
pub type SharedScene = Rc<RefCell<TypstScene>>;

/// Painted surface of `.ed-typst-canvas`.
pub struct TypstStagePainted {
	scene:  SharedScene,
	tokens: [VarColor; 7],
}

impl TypstStagePainted {
	/// Creates a painter backed by `scene`.
	pub fn new(scene: &SharedScene) -> Self {
		Self { scene: Rc::clone(scene), tokens: Default::default() }
	}
}

fn outline(scene: &mut gfx::Scene, rect: Rect, w: f32, ink: &gfx::Paint) {
	let z = Radii::ZERO;
	scene.fill(Rect::new(rect.x, rect.y, w, rect.h), z, ink);
	scene.fill(Rect::new(rect.x + rect.w - w, rect.y, w, rect.h), z, ink);
	scene.fill(Rect::new(rect.x, rect.y, rect.w, w), z, ink);
	scene.fill(Rect::new(rect.x, rect.y + rect.h - w, rect.w, w), z, ink);
}

impl Painted for TypstStagePainted {
	fn paint(&mut self, cx: &mut PaintCx<'_>) {
		let scene = self.scene.borrow();
		if scene.pages.is_empty() {
			return;
		}

		let [paper_tok, border_tok, shadow_tok, caret_tok, sel_tok, sel_blur_tok, preedit_tok] =
			&mut self.tokens;
		let read = |tok: &mut VarColor, name: &str, fallback: Rgba| {
			tok.sync(cx.style, name);
			tok.get(fallback)
		};

		let paper_bg = read(paper_tok, "--ed-typst-page-bg", Rgba::WHITE);
		let border_color =
			read(border_tok, "--ed-typst-page-border", Rgba::new(0.0, 0.0, 0.0, 0.10));
		let shadow_color =
			read(shadow_tok, "--ed-typst-page-shadow", Rgba::new(0.0, 0.0, 0.0, 0.14));
		let caret_color = read(caret_tok, "--mde-caret", Rgba::new(0.18, 0.45, 0.98, 1.0));
		let sel_color = if scene.hollow {
			read(sel_blur_tok, "--mde-sel-blur", Rgba::new(0.45, 0.50, 0.58, 0.22))
		} else {
			read(sel_tok, "--mde-sel", Rgba::new(0.18, 0.48, 0.96, 0.24))
		};
		let preedit_color = read(preedit_tok, "--mde-caret", Rgba::new(0.18, 0.45, 0.98, 0.9));

		let origin = cx.content.raw().origin();
		let radii = Radii::all(PAGE_RADIUS);
		let shadow = Shadow {
			offset: Vec2::new(0.0, 2.0),
			blur:   10.0,
			spread: 0.0,
			color:  shadow_color,
			inset:  false,
		};

		let scroll_info = scene.scroll_node.map(|node| {
			let sn = cx.doc.node(node);
			let z = sn.style().computed.zoom().max(0.01);
			(sn.scroll, sn.layout().height / z)
		});
		let (first_page, end_page) = match scroll_info {
			Some((s, vp_h)) if vp_h > 1.0 => {
				let top = s.y - SHADOW_MARGIN;
				let bot = s.y + vp_h + SHADOW_MARGIN;
				let lo = scene
					.pages
					.partition_point(|p| p.rect.bottom() + SHADOW_MARGIN < top);
				let hi = scene
					.pages
					.partition_point(|p| p.rect.y - SHADOW_MARGIN <= bot);
				(lo, hi)
			},
			_ => (0, scene.pages.len()),
		};

		let scale = scene.scale.max(0.01);
		let sel_paint = gfx::Paint::Solid(sel_color);
		let preedit_bg = gfx::Paint::Solid(preedit_color.with_alpha(preedit_color.a() * 0.12));
		let preedit_line = gfx::Paint::Solid(preedit_color);

		for page_idx in first_page..end_page {
			let page = &scene.pages[page_idx];
			let rect = page.rect.translate(origin.x, origin.y);
			if !cx.in_view(stencil_ui::PxRect::new(rect.outset(SHADOW_MARGIN))) {
				continue;
			}

			cx.scene.shadow(rect, radii, &shadow);
			cx.scene.fill(rect, radii, &gfx::Paint::Solid(paper_bg));

			if let Some(key) = page.image
				&& let Some(id) = cx.image(key)
			{
				cx.scene.image(rect, radii, id, 1.0, Sampling::Linear);
			}

			cx.scene
				.ring(rect, radii, 1.0, &gfx::Paint::Solid(border_color));

			// Selection highlight boxes on this page.
			for bx in &scene.selection_boxes {
				if bx.page_index != page_idx {
					continue;
				}
				let r = Rect::new(
					rect.x + bx.x_pt * scale,
					rect.y + bx.y_pt * scale,
					(bx.width_pt * scale).max(2.0),
					(bx.height_pt * scale).max(2.0),
				);
				cx.scene.fill(r, Radii::all(SEL_RADIUS), &sel_paint);
			}

			// Transient IME preedit highlight + underline on this page.
			for bx in &scene.preedit_boxes {
				if bx.page_index != page_idx {
					continue;
				}
				let x = rect.x + bx.x_pt * scale;
				let y = rect.y + bx.y_pt * scale;
				let w = (bx.width_pt * scale).max(4.0);
				let h = (bx.height_pt * scale).max(4.0);
				cx.scene
					.fill(Rect::new(x, y, w, h), Radii::all(1.5), &preedit_bg);
				cx.scene
					.fill(Rect::new(x, y + h - 1.5, w, 1.5), Radii::ZERO, &preedit_line);
			}

			// Primary blinking caret on this page.
			if scene.editable
				&& let Some(c) = scene.caret
				&& c.page_index == page_idx
				&& scene.blink < 1.0
			{
				let h = (c.height_pt * scale).max(12.0);
				let cell = Rect::new(
					rect.x + c.x_pt * scale,
					rect.y + c.y_pt * scale,
					h * 0.55,
					h,
				);
				let shaped = stencil_code::cursor::shaped(scene.shape, cell);
				if scene.hollow {
					let one = 1.0 / cx.scale.max(1.0);
					outline(cx.scene, shaped, one, &gfx::Paint::Solid(caret_color));
				} else {
					let a = (1.0 - scene.blink) * stencil_code::cursor::fill_alpha(scene.shape);
					let ink = if a < 1.0 { caret_color.fade(a) } else { caret_color };
					let cr = stencil_code::cursor::radii(scene.shape, shaped);
					cx.scene.fill(shaped, cr, &gfx::Paint::Solid(ink));
				}
			}
		}
	}
}
