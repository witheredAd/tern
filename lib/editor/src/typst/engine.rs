//! Re-export of the shared UI-agnostic [`tylina_bridge`] crate adapted to
//! Tern's [`stencil_thread::Wake`] event-loop waker.

use stencil_thread::Wake;
pub use tylina_bridge::{
	CaretPosition, DecodedPageBitmap, EngineCmd, EngineEvent, NavDirection, NavGranularity,
	PT_PER_INCH, PageMetrics, PixelFormat, PreeditSnapshot, SelectionBox, SidecarEngine,
	SourceEdit, SourceLensKind, SourceLensSpan, TypstCommand, TypstEngine, WorkspaceSnapshot,
	find_sidecar_binary, find_source_lens, smart_newline, spawn_default, splice_preedit,
};

/// Spawns the default [`TypstEngine`] (in-process `tylina-tinymist` when built
/// with `inproc`, or `SidecarEngine` otherwise) wired to Tern's [`Wake`].
pub fn spawn_engine(waker: Wake) -> Box<dyn TypstEngine> {
	spawn_default(move || waker.wake())
}

/// Spawns [`SidecarEngine`] wired to Tern's [`Wake`] callback.
pub fn spawn_sidecar(waker: Wake) -> SidecarEngine {
	SidecarEngine::spawn(move || waker.wake())
}
