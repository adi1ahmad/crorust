use crate::content::{LinkDest, TemplateSlug};
use crate::site::views::crate_data::{ALL_CRATES, CrateId};

use super::dsl::DiagramBuilder;
use super::mermaid::{enrich_mermaid_spec, parse_mermaid_to_spec};
use super::spec::{
    DiagramKind, DiagramPopup, DiagramSpec, EdgeStyle, FlowDirection, MatrixCell, MatrixColumn,
    SemanticTone, SequenceFragmentKind, SequenceMessageKind,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum CatalogDiagramId {
    // --- Home Page: 9-Crate Architecture ---
    CrorustCrateDag,

    // --- Ruxt Manual: All 13 Chapter & Sub-Chapter Diagrams ---
    Ch01EventLoop,
    Ch01SubThreadWakeup,
    Ch02WinitBridge,
    Ch02SubDpiCoords,
    Ch03ImguiLifecycle,
    Ch03SubIdHashing,
    Ch04ContextInternals,
    Ch05LayoutGeometry,
    Ch05SubCursorProgression,
    Ch06GpuPipeline,
    Ch06SubTessellationAa,
    Ch07RuxtJourney,
    Ch07PlatformMatrix,

    // --- Engineering Articles & Platform Guides: 7 Interactive Diagrams ---
    Article1DryRunBuildPlanFlow,
    Article1AndroidStandaloneVsGradle,
    Article2PureRustWireFormatsMap,
    Article2VerifyTrustPolicyPipeline,
    Article3SharedTemplateEntrypoints,
    Article4GuiFrameworkDecisionMatrix,
}

impl CatalogDiagramId {
    pub const ALL: [Self; 20] = [
        Self::CrorustCrateDag,
        Self::Ch01EventLoop,
        Self::Ch01SubThreadWakeup,
        Self::Ch02WinitBridge,
        Self::Ch02SubDpiCoords,
        Self::Ch03ImguiLifecycle,
        Self::Ch03SubIdHashing,
        Self::Ch04ContextInternals,
        Self::Ch05LayoutGeometry,
        Self::Ch05SubCursorProgression,
        Self::Ch06GpuPipeline,
        Self::Ch06SubTessellationAa,
        Self::Ch07RuxtJourney,
        Self::Ch07PlatformMatrix,
        Self::Article1DryRunBuildPlanFlow,
        Self::Article1AndroidStandaloneVsGradle,
        Self::Article2PureRustWireFormatsMap,
        Self::Article2VerifyTrustPolicyPipeline,
        Self::Article3SharedTemplateEntrypoints,
        Self::Article4GuiFrameworkDecisionMatrix,
    ];

    /// Resolves a manual/page `id_source` string to its enriched `CatalogDiagramId`
    /// (including legacy page aliases such as `"platforms_invariants_svg"` in `existing_platforms_view.rs`).
    pub fn from_id_source(id_source: &str) -> Option<Self> {
        match id_source {
            "crorust_crate_dag" => Some(Self::CrorustCrateDag),
            "ch01_event_loop" => Some(Self::Ch01EventLoop),
            "ch01_sub_thread_wakeup" => Some(Self::Ch01SubThreadWakeup),
            "ch02_winit_bridge" => Some(Self::Ch02WinitBridge),
            "ch02_sub_dpi_coords" => Some(Self::Ch02SubDpiCoords),
            "ch03_imgui_lifecycle" => Some(Self::Ch03ImguiLifecycle),
            "ch03_sub_id_hashing" => Some(Self::Ch03SubIdHashing),
            "ch04_context_internals" => Some(Self::Ch04ContextInternals),
            "ch05_layout_geometry" => Some(Self::Ch05LayoutGeometry),
            "ch05_sub_cursor_progression" => Some(Self::Ch05SubCursorProgression),
            "ch06_gpu_pipeline" => Some(Self::Ch06GpuPipeline),
            "ch06_sub_tessellation_aa" => Some(Self::Ch06SubTessellationAa),
            "ch07_ruxt_journey" => Some(Self::Ch07RuxtJourney),
            "ch07_platform_matrix" | "platforms_invariants_svg" => Some(Self::Ch07PlatformMatrix),
            "article1_dry_run_build_plan_flow" => Some(Self::Article1DryRunBuildPlanFlow),
            "article1_android_standalone_vs_gradle" => {
                Some(Self::Article1AndroidStandaloneVsGradle)
            }
            "article2_pure_rust_wire_formats_map" => Some(Self::Article2PureRustWireFormatsMap),
            "article2_verify_trust_policy_pipeline" => {
                Some(Self::Article2VerifyTrustPolicyPipeline)
            }
            "article3_shared_template_entrypoints" => Some(Self::Article3SharedTemplateEntrypoints),
            "article4_gui_framework_decision_matrix" => {
                Some(Self::Article4GuiFrameworkDecisionMatrix)
            }
            _ => None,
        }
    }
}

/// Builds and returns the enriched `DiagramSpec` for any `CatalogDiagramId`.
/// Popup prose stays factual and avoids banned hype phrases from `scripts/verify-seo.py`
/// because article diagrams project popup summaries into static SEO HTML `<details>` blocks.
pub fn get_catalog_diagram(id: CatalogDiagramId) -> DiagramSpec {
    match id {
        CatalogDiagramId::CrorustCrateDag => build_crorust_crate_dag(),
        CatalogDiagramId::Ch01EventLoop => build_ch01_event_loop(),
        CatalogDiagramId::Ch01SubThreadWakeup => build_ch01_sub_thread_wakeup(),
        CatalogDiagramId::Ch02WinitBridge => build_ch02_winit_bridge(),
        CatalogDiagramId::Ch02SubDpiCoords => build_ch02_sub_dpi_coords(),
        CatalogDiagramId::Ch03ImguiLifecycle => build_ch03_imgui_lifecycle(),
        CatalogDiagramId::Ch03SubIdHashing => build_ch03_sub_id_hashing(),
        CatalogDiagramId::Ch04ContextInternals => build_ch04_context_internals(),
        CatalogDiagramId::Ch05LayoutGeometry => build_ch05_layout_geometry(),
        CatalogDiagramId::Ch05SubCursorProgression => build_ch05_sub_cursor_progression(),
        CatalogDiagramId::Ch06GpuPipeline => build_ch06_gpu_pipeline(),
        CatalogDiagramId::Ch06SubTessellationAa => build_ch06_sub_tessellation_aa(),
        CatalogDiagramId::Ch07RuxtJourney => build_ch07_ruxt_journey(),
        CatalogDiagramId::Ch07PlatformMatrix => build_ch07_platform_matrix(),
        CatalogDiagramId::Article1DryRunBuildPlanFlow => build_article1_dry_run_sequence(),
        CatalogDiagramId::Article1AndroidStandaloneVsGradle => {
            build_article1_android_standalone_pipeline()
        }
        CatalogDiagramId::Article2PureRustWireFormatsMap => {
            build_article2_pure_rust_wire_formats_matrix()
        }
        CatalogDiagramId::Article2VerifyTrustPolicyPipeline => {
            build_article2_verify_trust_policy_dag()
        }
        CatalogDiagramId::Article3SharedTemplateEntrypoints => {
            build_article3_shared_template_entrypoints()
        }
        CatalogDiagramId::Article4GuiFrameworkDecisionMatrix => {
            build_article4_gui_framework_matrix()
        }
    }
}

fn enrich_node_code(
    spec: &mut DiagramSpec,
    keyword: &str,
    badge: &str,
    summary: &str,
    code_lang: &str,
    code: &str,
) {
    let needle = keyword.to_ascii_lowercase();
    let idx = spec
        .nodes
        .iter()
        .position(|n| n.id.to_ascii_lowercase() == needle)
        .or_else(|| {
            spec.nodes.iter().position(|n| {
                n.id.to_ascii_lowercase().contains(&needle)
                    || n.title.to_ascii_lowercase().contains(&needle)
            })
        });
    if let Some(node) = idx.and_then(|i| spec.nodes.get_mut(i)) {
        node.badge = Some(badge.to_owned());
        let pop = node.popup.get_or_insert_with(|| DiagramPopup {
            title: node.title.clone(),
            badge: Some(badge.to_owned()),
            summary: summary.to_owned(),
            bullets: node.lines.clone(),
            ..Default::default()
        });
        pop.badge = Some(badge.to_owned());
        pop.summary = summary.to_owned();
        pop.code_lang = Some(code_lang.to_owned());
        pop.code_snippet = Some(code.to_owned());
    }
}

fn build_crorust_crate_dag() -> DiagramSpec {
    let mut builder = DiagramBuilder::dag(
        "crorust_crate_dag",
        "Strict Bottom-Up Crate Dependency DAG",
    )
    .subtitle("9 workspace crates ordered from zero-dependency path policy up to the top-level CLI")
    .direction(FlowDirection::BottomUp);

    let crate_meta = |id: CrateId| -> (
        usize,
        SemanticTone,
        &'static str,
        &'static str,
        &'static str,
    ) {
        match id {
            CrateId::CrorustCli => (
                3,
                SemanticTone::OrangeRust,
                "Layer 3",
                "ADR-0001, ADR-0006, ADR-0007",
                "#![forbid(unsafe_code)] • Child-only Cargo [env]",
            ),
            CrateId::Android => (
                2,
                SemanticTone::EmeraldSuccess,
                "Layer 2",
                "ADR-0004, ADR-0005, ADR-0010",
                "No std::env • No stdout • 16 KiB .so alignment",
            ),
            CrateId::Apple => (
                2,
                SemanticTone::PrimaryBlue,
                "Layer 2",
                "ADR-0004, ADR-0009, ADR-0010",
                "No std::env • Offline CloudKit stapler • CS_SuperBlob",
            ),
            CrateId::Windows => (
                2,
                SemanticTone::IndigoBridge,
                "Layer 2",
                "ADR-0004, ADR-0005, ADR-0010",
                "No std::env • 64 KiB Z_FULL_FLUSH • PKCS#7",
            ),
            CrateId::Linux => (
                2,
                SemanticTone::OrangeRust,
                "Layer 2",
                "ADR-0004, ADR-0009, ADR-0010",
                "No std::env • Gzip SquashFS v4 • OpenPGP v4",
            ),
            CrateId::Maven => (
                2,
                SemanticTone::PurpleEngine,
                "Layer 2",
                "ADR-0004, ADR-0010",
                "PubGrub solver • Locked .mvn-part SHA-256 cache",
            ),
            CrateId::Common => (
                1,
                SemanticTone::PrimaryBlue,
                "Layer 1",
                "ADR-0003, ADR-0005, ADR-0009",
                "TrustPolicy + VerificationReport • Bounded extraction",
            ),
            CrateId::RuntimeStub => (
                1,
                SemanticTone::AmberWorker,
                "Layer 1",
                "ADR-0009, ADR-0010",
                "Static-PIE musl • Zero AGPL • FUSE-free user-space",
            ),
            CrateId::PathPolicy => (
                0,
                SemanticTone::TealFoundation,
                "Layer 0",
                "ADR-0005, ADR-0009",
                "Zero external deps • #![forbid(unsafe_code)]",
            ),
        }
    };

    for info in ALL_CRATES {
        let (rank, tone, layer_label, adrs, purity) = crate_meta(info.id);
        builder = builder.node(info.name, info.name, tone, |n| {
            n.rank(rank)
                .badge(info.license)
                .subtitle(info.title)
                .lines(info.formats.iter().take(3).copied())
                .popup(info.summary, |p| {
                    p.badge(layer_label)
                        .kv("Layer", layer_label)
                        .kv("License", info.license)
                        .kv(
                            "Published",
                            if info.published {
                                "crates.io"
                            } else {
                                "internal (publish = false)"
                            },
                        )
                        .kv("Key ADRs", adrs)
                        .kv("Invariants", purity)
                        .bullets([info.details])
                        .sh_code(info.sample_code)
                        .select_crate(format!("Focus {}", info.name), info.id);
                });
        });
    }

    let edge_contract = |from: &str, to: &str| -> &'static str {
        match (from, to) {
            ("crorust-path-policy", "crorust-common") => {
                "Shared Zip Slip, traversal, and ContainedRoot symlink-chain containment policy."
            }
            ("crorust-path-policy", "crorust-runtime-stub") => {
                "Permissive MIT/Apache-2.0 path & ELF64/SquashFS bounds linked into static-PIE musl stubs with zero AGPL taint."
            }
            ("crorust-path-policy", "crorust-linux") => {
                "ContainedRoot and relative path normalization used when assembling AppDir and verifying AppImage payloads."
            }
            ("crorust-common", "crorust-android") => {
                "AlignedArchiveSink (16 KiB .so alignment), streaming SHA-256, and CMS/X.509/TSA verification primitives."
            }
            ("crorust-common", "crorust-apple") => {
                "Minimal-DER ASN.1 / CMS SignedData, TrustPolicy, bounded archive extraction, and Rayon RasterResizer for ICNS."
            }
            ("crorust-common", "crorust-windows") => {
                "PKCS#7 Authenticode CMS/TSA builders & verifiers, Windows DN matching, and OPC archive sinks."
            }
            ("crorust-common", "crorust-linux") => {
                "ELF64 section helpers, safe_symlink_or_copy, and RasterResizer for AppDir icons."
            }
            ("crorust-common", "crorust-mvn") => {
                "Atomic .mvn-part temp staging, streaming SHA-256 verification, and bounded AAR/JAR extraction."
            }
            ("crorust-common", "crorust") => {
                "Shared TrustPolicy, VerificationReport, create_platform_command, and DEFAULT_DEBUG_PEM."
            }
            ("crorust-android", "crorust") => {
                "Drives assemble_android_package for APK/AAB bundling, AXML/ARSC compilation, and APK v2/v3/v3.1 signing."
            }
            ("crorust-apple", "crorust") => {
                "Drives assemble_apple_package for .app/.dmg/.ipa bundling, CS_SuperBlob signing, and offline ticket stapling."
            }
            ("crorust-windows", "crorust") => {
                "Drives assemble_windows_package for OPC MSIX bundling, 64 KiB Z_FULL_FLUSH block maps, and Authenticode."
            }
            ("crorust-linux", "crorust") => {
                "Drives assemble_linux_package for AppDir closure, Gzip SquashFS v4, and OpenPGP v4 ELF signing."
            }
            ("crorust-mvn", "crorust") => {
                "Provides pure-Rust PubGrub Maven dependency resolution for standalone Android builds (use_gradle = false)."
            }
            _ => "Strict bottom-up workspace dependency edge.",
        }
    };

    // Bottom-up edges: dependency -> dependent (aligned with ALL_CRATES)
    let mut edges: Vec<(&'static str, &'static str)> = Vec::new();
    for info in ALL_CRATES {
        for dep in info.dependencies {
            if let Some(dep_info) = ALL_CRATES.iter().find(|c| c.name == *dep) {
                edges.push((dep_info.name, info.name));
            }
        }
    }
    for (dep_name, target_name) in edges {
        let contract = edge_contract(dep_name, target_name);
        builder = builder.edge_styled(
            dep_name,
            target_name,
            None,
            super::spec::EdgeStyle::Solid,
            |e| {
                e.popup(format!("{dep_name} -> {target_name}"), contract, |p| {
                    p.badge("DAG Contract")
                        .kv("Dependency", dep_name)
                        .kv("Dependent", target_name);
                });
            },
        );
    }

    builder.build()
}

fn build_ch01_event_loop() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch01_event_loop",
        "OS Event Loops & Thread Wakeup Architecture",
        include_str!("../../assets/manual/diagrams/ch01_event_loop.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.subtitle = Some(
            "How winit pumps native OS queues and wakes sleeping threads via EventLoopProxy"
                .to_owned(),
        );
        enrich_node_code(
            s,
            "win32",
            "Win32",
            "Windows message queue polled on Thread 0 via GetMessageW / DispatchMessageW.",
            "rs",
            "// Win32 pump inside winit\nGetMessageW(&mut msg, hwnd, 0, 0);\nTranslateMessage(&msg);\nDispatchMessageW(&msg);",
        );
        enrich_node_code(
            s,
            "macos",
            "Cocoa",
            "macOS main run loop driven by CFRunLoopRunInMode and NSApplication event dispatch.",
            "rs",
            "// Cocoa wakeup from background thread\nCFRunLoopSourceSignal(source);\nCFRunLoopWakeUp(main_runloop);",
        );
        enrich_node_code(
            s,
            "linux",
            "Wayland/X11",
            "Linux event pump multiplexed via epoll_wait(2) over wl_display and eventfd descriptors.",
            "rs",
            "// Linux non-busy wait\nepoll_wait(epfd, events.as_mut_ptr(), max_events, timeout_ms);",
        );
        enrich_node_code(
            s,
            "mobile",
            "Android/iOS",
            "Mobile OS queues block in ALooper_pollOnce (Android) or UIApplicationMain (iOS).",
            "rs",
            "// Android NativeActivity / GameActivity looper\nALooper_pollOnce(timeout_ms, &fd, &events, &mut data);",
        );
        enrich_node_code(
            s,
            "proxy",
            "Send + Sync",
            "Thread-safe handle that injects custom UserEvent messages and interrupts the sleeping OS wait.",
            "rs",
            "let proxy = event_loop.create_proxy();\nstd::thread::spawn(move || {\n    let _ = proxy.send_event(UserEvent::DataReady(bytes));\n});",
        );
        enrich_node_code(
            s,
            "pipe",
            "Kernel IRQ",
            "OS interrupt primitive (eventfd, PostMessageW, CFRunLoopWakeUp) that unblocks Thread 0.",
            "rs",
            "// POSIX pipe / eventfd wakeup counter\nlet one: u64 = 1;\nwrite(event_fd, &one.to_ne_bytes());",
        );
    });
    spec
}

fn build_ch01_sub_thread_wakeup() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch01_sub_thread_wakeup",
        "Background Worker to UI Thread Wakeup",
        include_str!("../../assets/manual/diagrams/ch01_sub_thread_wakeup.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.kind = DiagramKind::Pipeline;
        s.subtitle = Some(
            "Zero-CPU idle wakeup path from Tokio worker threads into user_event()".to_owned(),
        );
        for edge in &mut s.edges {
            edge.style = EdgeStyle::AnimatedPulse;
        }
        enrich_node_code(
            s,
            "proxy",
            "EventLoopProxy",
            "Pushes a typed event across threads and rings the kernel wakeup doorbell.",
            "rs",
            "proxy.send_event(UserEvent::DownloadComplete(payload))?;",
        );
        enrich_node_code(
            s,
            "epoll",
            "Wakeup",
            "Unblocks epoll_wait / GetMessageW so Thread 0 handles the event on the next frame.",
            "rs",
            "fn user_event(&mut self, _el: &ActiveEventLoop, ev: UserEvent) {\n    self.apply(ev);\n}",
        );
    });
    spec
}

fn build_ch02_winit_bridge() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch02_winit_bridge",
        "The egui-winit Translation Bridge",
        include_str!("../../assets/manual/diagrams/ch02_winit_bridge.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.subtitle = Some(
            "Translating WindowEvent inputs to RawInput and PlatformOutput back to the OS"
                .to_owned(),
        );
        enrich_node_code(
            s,
            "cursor",
            "PlatformOutput",
            "Maps egui::CursorIcon back to winit::window::CursorIcon on the host window.",
            "rs",
            "state.handle_platform_output(&window, output.platform_output);",
        );
        enrich_node_code(
            s,
            "ime",
            "IME",
            "Synchronizes IME preedit/commit cursor rectangles with the OS input method.",
            "rs",
            "WindowEvent::Ime(Ime::Commit(text)) => {\n    raw_input.events.push(egui::Event::Text(text.clone()));\n}",
        );
        enrich_node_code(
            s,
            "raw",
            "RawInput",
            "Per-frame DPI-normalized event batch handed to egui::Context::run_ui.",
            "rs",
            "let raw_input = state.take_egui_input(&window);\nlet full_output = ctx.run_ui(raw_input, |ui| app.ui(ui));",
        );
    });
    spec
}

fn build_ch02_sub_dpi_coords() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch02_sub_dpi_coords",
        "Physical Pixels to Logical Points (DPI Scaling)",
        include_str!("../../assets/manual/diagrams/ch02_sub_dpi_coords.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.kind = DiagramKind::Pipeline;
        s.subtitle = Some(
            "logical_pt = physical_px / scale_factor across 1080p (1.0x) and 4K Retina (2.0x)"
                .to_owned(),
        );
        for edge in &mut s.edges {
            edge.style = EdgeStyle::AnimatedPulse;
        }
        enrich_node_code(
            s,
            "div",
            "Formula",
            "Divides physical hardware coordinates by the monitor scale_factor so UI stays consistent.",
            "rs",
            "let logical = egui::pos2(\n    (phys.x / scale_factor) as f32,\n    (phys.y / scale_factor) as f32,\n);",
        );
    });
    spec
}

fn build_ch03_imgui_lifecycle() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch03_imgui_lifecycle",
        "Immediate-Mode Frame Pulse & GC Loop",
        include_str!("../../assets/manual/diagrams/ch03_imgui_lifecycle.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.kind = DiagramKind::StateMachine;
        s.subtitle = Some(
            "Three-phase frame cycle with retained egui::Memory and 0% CPU sleep between events"
                .to_owned(),
        );
        enrich_node_code(
            s,
            "memory",
            "Retained",
            "Stores scroll offsets, window rects, text cursors, and custom temp data keyed by egui::Id.",
            "rs",
            "ctx.data_mut(|d| d.insert_temp(id, widget_state));",
        );
        enrich_node_code(
            s,
            "sleep",
            "0% CPU",
            "When no animation or repaint is scheduled, ControlFlow::Wait parks the thread.",
            "rs",
            "event_loop.set_control_flow(ControlFlow::Wait);",
        );
    });
    spec
}

fn build_ch03_sub_id_hashing() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch03_sub_id_hashing",
        "Hierarchical egui::Id Hashing",
        include_str!("../../assets/manual/diagrams/ch03_sub_id_hashing.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.subtitle = Some(
            "Combining parent scope IDs and salts so repeated widgets never collide".to_owned(),
        );
        enrich_node_code(
            s,
            "hash",
            "ahash",
            "Mixes parent container Id with local salt into a deterministic 64-bit widget key.",
            "rs",
            "ui.push_id(row_index, |ui| {\n    ui.text_edit_singleline(&mut row.name);\n});",
        );
    });
    spec
}

fn build_ch04_context_internals() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch04_context_internals",
        "egui::Context Internal RwLock Stores",
        include_str!("../../assets/manual/diagrams/ch04_context_internals.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.subtitle = Some(
            "Arc<RwLock<ContextImpl>> stores isolating input, memory, style, fonts, and textures"
                .to_owned(),
        );
        enrich_node_code(
            s,
            "ctx",
            "Arc<RwLock>",
            "Cloneable handle backed by interior mutability; avoid holding nested locks across callbacks.",
            "rs",
            "let zoom = ctx.memory(|m| m.data.get_temp::<f32>(id)).unwrap_or(1.0);",
        );
        enrich_node_code(
            s,
            "repaint",
            "RepaintQueue",
            "Tracks requested repaint delays so continuous animations stay responsive without busy loops.",
            "rs",
            "ctx.request_repaint_after(std::time::Duration::from_millis(16));",
        );
    });
    spec
}

fn build_ch05_layout_geometry() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch05_layout_geometry",
        "Layout Geometry & Allocation Pipeline",
        include_str!("../../assets/manual/diagrams/ch05_layout_geometry.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.kind = DiagramKind::Pipeline;
        s.subtitle = Some(
            "From max_rect and layout_cursor through allocate_exact_size, Sense, and ClipRect"
                .to_owned(),
        );
        enrich_node_code(
            s,
            "alloc",
            "Alloc",
            "Reserves a Rect at ui.cursor().min, advances the cursor, and returns an interaction Response.",
            "rs",
            "let (rect, resp) = ui.allocate_exact_size(vec2(120.0, 32.0), Sense::click());",
        );
    });
    spec
}

fn build_ch05_sub_cursor_progression() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch05_sub_cursor_progression",
        "Layout Cursor Progression (TopDown)",
        include_str!("../../assets/manual/diagrams/ch05_sub_cursor_progression.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.kind = DiagramKind::Pipeline;
        s.subtitle = Some(
            "How ui.cursor() and ui.min_rect() advance step-by-step across widget allocations"
                .to_owned(),
        );
        for edge in &mut s.edges {
            edge.style = EdgeStyle::AnimatedPulse;
        }
        enrich_node_code(
            s,
            "step1",
            "Init",
            "Container starts with zero-area min_rect anchored at cursor.min (10.0, 10.0).",
            "rs",
            "let start_y = ui.cursor().min.y; // 10.0",
        );
        enrich_node_code(
            s,
            "step2",
            "Spacing",
            "Placing a widget advances cursor.min.y by widget height plus item_spacing.y.",
            "rs",
            "ui.label(\"Hello\"); // advances by label_h + ui.spacing().item_spacing.y",
        );
    });
    spec
}

fn build_ch06_gpu_pipeline() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch06_gpu_pipeline",
        "Shape Tessellation to wgpu RenderPass",
        include_str!("../../assets/manual/diagrams/ch06_gpu_pipeline.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.subtitle = Some(
            "Deferred Shape collection -> epaint::Tessellator -> VBO/IBO -> wgpu draw_indexed"
                .to_owned(),
        );
        enrich_node_code(
            s,
            "tess",
            "epaint",
            "Converts high-level shapes into indexed triangles with 20-byte vertices (pos, uv, color).",
            "rs",
            "#[repr(C)]\npub struct Vertex { pub pos: Pos2, pub uv: Pos2, pub color: Color32 }\nassert_eq!(std::mem::size_of::<Vertex>(), 20);",
        );
        enrich_node_code(
            s,
            "wgpu",
            "RenderPass",
            "Uploads dynamic vertex/index buffers and executes one draw_indexed per ClippedPrimitive.",
            "rs",
            "render_pass.set_scissor_rect(x, y, w, h);\nrender_pass.draw_indexed(start..end, 0, 0..1);",
        );
    });
    spec
}

fn build_ch06_sub_tessellation_aa() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch06_sub_tessellation_aa",
        "Analytic 1.0px Edge-Feathering Anti-Aliasing",
        include_str!("../../assets/manual/diagrams/ch06_sub_tessellation_aa.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.kind = DiagramKind::Pipeline;
        s.subtitle = Some(
            "Solid interior mesh (alpha = 255) plus extruded 1px perimeter ribbon (alpha = 0)"
                .to_owned(),
        );
        for edge in &mut s.edges {
            edge.style = EdgeStyle::AnimatedPulse;
        }
        enrich_node_code(
            s,
            "fringe",
            "1px Fringe",
            "Extrudes perimeter vertices outward with alpha 0 so hardware interpolation anti-aliases without MSAA.",
            "rs",
            "let mut opts = epaint::TessellationOptions::default();\nopts.feathering = true;\nopts.feathering_size_in_pixels = 1.0;",
        );
    });
    spec
}

fn build_ch07_ruxt_journey() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch07_ruxt_journey",
        "Hardware-to-Photon Frame Journey",
        include_str!("../../assets/manual/diagrams/ch07_ruxt_journey.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.kind = DiagramKind::Sequence;
        s.subtitle = Some(
            "End-to-end event sequence from physical input interrupt to display swapchain flip"
                .to_owned(),
        );
    });
    spec
}

fn build_ch07_platform_matrix() -> DiagramSpec {
    let mut spec = parse_mermaid_to_spec(
        "ch07_platform_matrix",
        "Multi-Platform Runtime & Invariants Matrix",
        include_str!("../../assets/manual/diagrams/ch07_platform_matrix.mmd"),
    );
    enrich_mermaid_spec(&mut spec, |s| {
        s.kind = DiagramKind::MatrixTree;
        s.subtitle = Some("Comparing Desktop, Mobile, and WebAssembly across lifecycle, input, ergonomics, and I/O".to_owned());
        s.matrix_columns = vec![
            MatrixColumn {
                id: "desktop".to_owned(),
                title: "Desktop Tier".to_owned(),
                subtitle: Some("Linux, macOS, Windows".to_owned()),
                badge: Some("Native".to_owned()),
                tone: SemanticTone::PrimaryBlue,
                cells: vec![
                    MatrixCell {
                        id: "d_life".to_owned(),
                        dimension: "Lifecycle".to_owned(),
                        title: "Persistent Process".to_owned(),
                        body: vec![
                            "Tray minimization".to_owned(),
                            "Multi-window support".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::PrimaryBlue,
                        popup: None,
                    },
                    MatrixCell {
                        id: "d_input".to_owned(),
                        dimension: "Input".to_owned(),
                        title: "Mouse, Hover & Keyboard".to_owned(),
                        body: vec![
                            "Multi-button wheel".to_owned(),
                            "Full shortcut modifiers".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::PrimaryBlue,
                        popup: None,
                    },
                    MatrixCell {
                        id: "d_ergo".to_owned(),
                        dimension: "Ergonomics".to_owned(),
                        title: "Compact Click Targets".to_owned(),
                        body: vec![
                            "18-24px density".to_owned(),
                            "Free window resize".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::PrimaryBlue,
                        popup: None,
                    },
                    MatrixCell {
                        id: "d_io".to_owned(),
                        dimension: "I/O & Storage".to_owned(),
                        title: "Direct Filesystem".to_owned(),
                        body: vec![
                            "Native dialogs via rfd".to_owned(),
                            "OS keychain / config dir".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::PrimaryBlue,
                        popup: None,
                    },
                ],
                popup: None,
            },
            MatrixColumn {
                id: "mobile".to_owned(),
                title: "Mobile Tier".to_owned(),
                subtitle: Some("Android & iOS".to_owned()),
                badge: Some("Touch".to_owned()),
                tone: SemanticTone::AmberWorker,
                cells: vec![
                    MatrixCell {
                        id: "m_life".to_owned(),
                        dimension: "Lifecycle".to_owned(),
                        title: "Transient Pause / Kill".to_owned(),
                        body: vec![
                            "Background suspension".to_owned(),
                            "Memory-pressure teardown".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::AmberWorker,
                        popup: None,
                    },
                    MatrixCell {
                        id: "m_input".to_owned(),
                        dimension: "Input".to_owned(),
                        title: "Capacitive Multi-Touch".to_owned(),
                        body: vec![
                            "No persistent hover".to_owned(),
                            "Pinch zoom & drag gestures".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::AmberWorker,
                        popup: None,
                    },
                    MatrixCell {
                        id: "m_ergo".to_owned(),
                        dimension: "Ergonomics".to_owned(),
                        title: "48dp Touch Targets".to_owned(),
                        body: vec![
                            "Safe area notch insets".to_owned(),
                            "Soft keyboard avoidance".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::AmberWorker,
                        popup: None,
                    },
                    MatrixCell {
                        id: "m_io".to_owned(),
                        dimension: "I/O & Storage".to_owned(),
                        title: "Sandboxed Storage".to_owned(),
                        body: vec![
                            "Scoped Storage (SAF)".to_owned(),
                            "16 KiB ELF page alignment".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::AmberWorker,
                        popup: None,
                    },
                ],
                popup: None,
            },
            MatrixColumn {
                id: "web".to_owned(),
                title: "Web Tier".to_owned(),
                subtitle: Some("WebAssembly / Browser".to_owned()),
                badge: Some("WASM".to_owned()),
                tone: SemanticTone::IndigoBridge,
                cells: vec![
                    MatrixCell {
                        id: "w_life".to_owned(),
                        dimension: "Lifecycle".to_owned(),
                        title: "Single-Threaded Loop".to_owned(),
                        body: vec![
                            "requestAnimationFrame".to_owned(),
                            "Tab visibility throttling".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::IndigoBridge,
                        popup: None,
                    },
                    MatrixCell {
                        id: "w_input".to_owned(),
                        dimension: "Input".to_owned(),
                        title: "DOM Event Capture".to_owned(),
                        body: vec![
                            "Synthetic touch + mouse".to_owned(),
                            "Browser clipboard API".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::IndigoBridge,
                        popup: None,
                    },
                    MatrixCell {
                        id: "w_ergo".to_owned(),
                        dimension: "Ergonomics".to_owned(),
                        title: "Fluid Viewport".to_owned(),
                        body: vec![
                            "devicePixelRatio sync".to_owned(),
                            "History hash routing".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::IndigoBridge,
                        popup: None,
                    },
                    MatrixCell {
                        id: "w_io".to_owned(),
                        dimension: "I/O & Storage".to_owned(),
                        title: "Browser Sandbox".to_owned(),
                        body: vec![
                            "IndexedDB / localStorage".to_owned(),
                            "FileReader streaming".to_owned(),
                        ],
                        badge: None,
                        tone: SemanticTone::IndigoBridge,
                        popup: None,
                    },
                ],
                popup: None,
            },
        ];
    });
    spec
}

fn build_article1_dry_run_sequence() -> DiagramSpec {
    let mut plan_pop = DiagramPopup::new(
        "BuildPlan JSON",
        "Deterministic execution plan emitted by crorust build --dry-run --json without mutating disk or host env.",
    );
    plan_pop
        .badge("ADR-0001")
        .sh_code("crorust build -p android --dry-run --json");

    let mut env_pop = DiagramPopup::new(
        "Child-Process-Only Env Synthesis",
        "Sets CARGO_ENCODED_RUSTFLAGS, CFLAGS, and SDKROOT strictly on the spawned Cargo Command (ADR-0007).",
    );
    env_pop.badge("ADR-0007").rust_code(
        "cmd.env(\"CARGO_ENCODED_RUSTFLAGS\", encoded_flags);\n// Host std::env is never mutated.",
    );

    let mut verify_pop = DiagramPopup::new(
        "Closed-Loop Verification",
        "Parses the final artifact wire format and returns a machine-readable VerificationReport JSON.",
    );
    verify_pop
        .badge("ADR-0003")
        .sh_code("crorust verify target/crorust/release/android/app.apk --json");

    DiagramBuilder::sequence(
        "article1_dry_run_build_plan_flow",
        "Dry-Run BuildPlan, Env Synthesis & Verify Sequence",
    )
    .subtitle("How crorust inspects, builds, and verifies a target without mutating host std::env")
    .participant(
        "dev",
        "Developer / CI",
        Some("Terminal or Agent"),
        SemanticTone::PrimaryBlue,
        None,
    )
    .participant(
        "cli",
        "crorust CLI",
        Some("ResolvedProject -> BuildPlan"),
        SemanticTone::OrangeRust,
        None,
    )
    .participant(
        "tc",
        "ToolchainManager",
        Some("~/.cache/crorust/"),
        SemanticTone::TealFoundation,
        None,
    )
    .participant(
        "cargo",
        "Child Cargo Process",
        Some("Isolated env"),
        SemanticTone::EmeraldSuccess,
        None,
    )
    .phase(
        "1. Inspect & Plan (Pure)",
        "dev",
        "cli",
        SemanticTone::IndigoBridge,
    )
    .message(
        "dev",
        "cli",
        "crorust i",
        SequenceMessageKind::SolidArrow,
        None,
    )
    .message(
        "dev",
        "cli",
        "crorust build -p android --dry-run --json",
        SequenceMessageKind::SolidArrow,
        Some(plan_pop),
    )
    .message(
        "cli",
        "dev",
        "BuildPlan JSON (no writes)",
        SequenceMessageKind::DashedReturn,
        None,
    )
    .phase(
        "2. Hermetic Staging & Child Spawn",
        "cli",
        "cargo",
        SemanticTone::AmberWorker,
    )
    .message(
        "cli",
        "tc",
        "Resolve SDK/NDK + streaming SHA-256",
        SequenceMessageKind::SolidArrow,
        None,
    )
    .message(
        "tc",
        "cli",
        "Verified sysroot & LLVM paths",
        SequenceMessageKind::DashedReturn,
        None,
    )
    .message(
        "cli",
        "cargo",
        "Spawn Cargo with child-only [env] (ADR-0007)",
        SequenceMessageKind::SolidArrow,
        Some(env_pop),
    )
    .message(
        "cargo",
        "cli",
        "Compiled cdylib / binary artifact",
        SequenceMessageKind::DashedReturn,
        None,
    )
    .phase(
        "3. Pure-Rust Packaging & Verify",
        "dev",
        "cli",
        SemanticTone::EmeraldSuccess,
    )
    .message(
        "cli",
        "cli",
        "Assemble & sign package in pure Rust",
        SequenceMessageKind::SelfCall,
        None,
    )
    .message(
        "dev",
        "cli",
        "crorust verify <artifact> --json",
        SequenceMessageKind::SolidArrow,
        Some(verify_pop),
    )
    .message(
        "cli",
        "dev",
        "VerificationReport JSON",
        SequenceMessageKind::DashedReturn,
        None,
    )
    .activation("cli", 1, 9, 0, SemanticTone::OrangeRust)
    .activation("tc", 4, 5, 0, SemanticTone::TealFoundation)
    .activation("cargo", 6, 7, 0, SemanticTone::EmeraldSuccess)
    .fragment(
        SequenceFragmentKind::Opt,
        "Zero host env mutation (ADR-0007)",
        "cli",
        "cargo",
        4,
        7,
        SemanticTone::TealFoundation,
    )
    .build()
}

fn build_article1_android_standalone_pipeline() -> DiagramSpec {
    DiagramBuilder::pipeline(
        "article1_android_standalone_vs_gradle",
        "Android Standalone Pipeline vs. Traditional Gradle Daemon",
    )
    .subtitle("Default use_gradle = false path alongside the shared ~/.cache/crorust/ toolchain store")
    .direction(FlowDirection::LeftToRight)
    .cluster("gradle_lane", "Traditional Gradle Path (Opt-In)", SemanticTone::SlateNeutral, |c| {
        c.node("g_daemon", "Gradle JVM Daemon", SemanticTone::SlateNeutral, |n| {
            n.rank(0).subtitle("Heavyweight daemon").lines(["build.gradle.kts", "aapt2 subprocess"]);
        })
        .node("g_pack", "AGP Resource & APK Pack", SemanticTone::SlateNeutral, |n| {
            n.rank(1).subtitle("JVM plugin graph").lines(["Manifest merge", "apksigner wrapper"]);
        });
    })
    .cluster("standalone_lane", "crorust Default Standalone Path (use_gradle = false)", SemanticTone::EmeraldSuccess, |c| {
        c.node("s_cargo", "Cargo + LLVM NDK", SemanticTone::OrangeRust, |n| {
            n.rank(0).badge("Stage 1").subtitle("Shared ~/.cache/crorust/").lines(["Cross-compiled .so", "16 KiB ELF pages"])
                .popup("Compiles Rust cdylib targets using staged NDK and LLVM tools.", |p| {
                    p.toml_code("[android]\nuse_gradle = false");
                });
        })
        .node("s_mvn", "crorust-mvn PubGrub", SemanticTone::PurpleEngine, |n| {
            n.rank(1).badge("Stage 2").subtitle("Zero Gradle daemon").lines([".module / POM solver", "Locked .mvn-part cache"])
                .popup("Resolves Android/Java Maven graphs and unpacks AAR/JAR dependencies in pure Rust.", |p| {
                    p.bullet("Streaming SHA-256 verification per artifact");
                });
        })
        .node("s_arsc", "crorust-android AXML/ARSC", SemanticTone::EmeraldSuccess, |n| {
            n.rank(2).badge("Stage 3").subtitle("Pure-Rust compiler").lines(["Binary XML & ARSC", ".9.png npTc/npLb crunch"])
                .popup("Builds AndroidResourceTreeIr, merges manifests via ManifestDomVisitor, and remaps R$styleable.", |p| {
                    p.bullet("Aligned ZIP sink preserves 16 KiB .so mmap alignment");
                });
        })
        .node("s_sign", "kotlinc + D8/R8 + Sig v3.1", SemanticTone::PrimaryBlue, |n| {
            n.rank(3).badge("Stage 4").subtitle("Direct JDK/DEX + Sign").lines(["JAR v1 + APK v2/v3/v3.1", "Key rotation support"])
                .popup("Drives hermetic kotlinc/D8/R8 directly and signs APKs/AABs with built-in debug or release keys.", |p| {
                    p.sh_code("crorust build -p android --release --format aab");
                });
        });
    })
    .edge("g_daemon", "g_pack", Some("JVM"))
    .edge_styled("s_cargo", "s_mvn", Some(".so"), EdgeStyle::AnimatedPulse, |_| {})
    .edge_styled("s_mvn", "s_arsc", Some("AAR"), EdgeStyle::AnimatedPulse, |_| {})
    .edge_styled("s_arsc", "s_sign", Some("ARSC"), EdgeStyle::AnimatedPulse, |_| {})
    .build()
}

fn build_article2_pure_rust_wire_formats_matrix() -> DiagramSpec {
    DiagramBuilder::matrix(
        "article2_pure_rust_wire_formats_map",
        "Pure-Rust Binary Containers & Signing Formats",
    )
    .subtitle("Wire-format writers and verifiers implemented across Android, Apple, Windows, and Linux")
    .matrix_column(MatrixColumn {
        id: "android".to_owned(),
        title: "Android".to_owned(),
        subtitle: Some("crorust-android (.apk / .aab)".to_owned()),
        badge: Some("APK / AAB".to_owned()),
        tone: SemanticTone::EmeraldSuccess,
        cells: vec![
            MatrixCell {
                id: "a_container".to_owned(),
                dimension: "Container".to_owned(),
                title: "AXML / ProtoXML & ARSC".to_owned(),
                body: vec!["StringPoolBuilder + FLAG_SPARSE".to_owned(), "Pure-Rust .9.png npTc/npLb".to_owned()],
                badge: None,
                tone: SemanticTone::EmeraldSuccess,
                popup: Some({
                    let mut p = DiagramPopup::new("Android Binary Resources", "Compiles XML and values.xml directly without aapt2.");
                    p.bullet("Supports XLIFF, <macro>, <aapt:attr>, and R$styleable remapping");
                    p
                }),
            },
            MatrixCell {
                id: "a_align".to_owned(),
                dimension: "Alignment".to_owned(),
                title: "16 KiB mmap Alignment".to_owned(),
                body: vec!["Uncompressed .so page aligned".to_owned(), "DEX 4-byte aligned".to_owned()],
                badge: None,
                tone: SemanticTone::EmeraldSuccess,
                popup: None,
            },
            MatrixCell {
                id: "a_sig".to_owned(),
                dimension: "Signature".to_owned(),
                title: "APK Sig Block 42".to_owned(),
                body: vec!["JAR v1 + v2 / v3 / v3.1".to_owned(), "Key rotation + ECDSA/RSA-PSS".to_owned()],
                badge: None,
                tone: SemanticTone::EmeraldSuccess,
                popup: None,
            },
            MatrixCell {
                id: "a_verify".to_owned(),
                dimension: "Verifier".to_owned(),
                title: "crorust verify (APK/AAB)".to_owned(),
                body: vec!["Digest + lineage checks".to_owned(), "JSON VerificationReport".to_owned()],
                badge: None,
                tone: SemanticTone::EmeraldSuccess,
                popup: Some({
                    let mut p = DiagramPopup::new("Verify Android Artifact", "Verifies JAR v1 and APK Sig Block 42 digests and rotation lineage.");
                    p.sh_code("crorust verify target/crorust/release/android/my_app.apk --json");
                    p
                }),
            },
        ],
        popup: None,
    })
    .matrix_column(MatrixColumn {
        id: "apple".to_owned(),
        title: "Apple".to_owned(),
        subtitle: Some("crorust-apple (.app / .dmg / .ipa)".to_owned()),
        badge: Some("Mach-O".to_owned()),
        tone: SemanticTone::PrimaryBlue,
        cells: vec![
            MatrixCell {
                id: "ap_container".to_owned(),
                dimension: "Container".to_owned(),
                title: "HFSX UDZO + koly DMG".to_owned(),
                body: vec!["Read-only HFSX ('HX') image".to_owned(), "UDIF blkx + 512-byte koly trailer".to_owned()],
                badge: None,
                tone: SemanticTone::PrimaryBlue,
                popup: None,
            },
            MatrixCell {
                id: "ap_align".to_owned(),
                dimension: "Alignment".to_owned(),
                title: "Fat / 64-bit Mach-O Slices".to_owned(),
                body: vec!["LC_CODE_SIGNATURE bounds".to_owned(), "Special slots -1..-7".to_owned()],
                badge: None,
                tone: SemanticTone::PrimaryBlue,
                popup: None,
            },
            MatrixCell {
                id: "ap_sig".to_owned(),
                dimension: "Signature".to_owned(),
                title: "CS_SuperBlob (0xfade0cc0)".to_owned(),
                body: vec!["v0x20500 hardened runtime".to_owned(), "CloudKit ticket 0x00010002".to_owned()],
                badge: None,
                tone: SemanticTone::PrimaryBlue,
                popup: Some({
                    let mut p = DiagramPopup::new("Apple Code Signature SuperBlob", "Builds and verifies CS_SuperBlob with DER entitlements and offline ticket stapling.");
                    p.rust_code("const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;\nconst CSSLOT_TICKETSLOT: u32 = 0x0001_0002;");
                    p
                }),
            },
            MatrixCell {
                id: "ap_verify".to_owned(),
                dimension: "Verifier".to_owned(),
                title: "crorust verify (DMG/IPA)".to_owned(),
                body: vec!["Streaming Mach-O verifier".to_owned(), "Ticket + CodeResources check".to_owned()],
                badge: None,
                tone: SemanticTone::PrimaryBlue,
                popup: Some({
                    let mut p = DiagramPopup::new("Verify Apple Bundle", "Checks Mach-O CodeDirectory hashes, entitlements, and DMG trailer.");
                    p.sh_code("crorust verify target/crorust/release/macos/my_app.dmg --json");
                    p
                }),
            },
        ],
        popup: None,
    })
    .matrix_column(MatrixColumn {
        id: "windows".to_owned(),
        title: "Windows".to_owned(),
        subtitle: Some("crorust-windows (.msix / .pri)".to_owned()),
        badge: Some("OPC / MSIX".to_owned()),
        tone: SemanticTone::IndigoBridge,
        cells: vec![
            MatrixCell {
                id: "w_container".to_owned(),
                dimension: "Container".to_owned(),
                title: "ECMA-376 OPC Package".to_owned(),
                body: vec!["AppxManifest.xml + [Content_Types]".to_owned(), "Optional MRM .pri tables".to_owned()],
                badge: None,
                tone: SemanticTone::IndigoBridge,
                popup: None,
            },
            MatrixCell {
                id: "w_align".to_owned(),
                dimension: "Alignment".to_owned(),
                title: "64 KiB Z_FULL_FLUSH".to_owned(),
                body: vec!["Per-block Deflate framing".to_owned(), "AppxBlockMap.xml digests".to_owned()],
                badge: None,
                tone: SemanticTone::IndigoBridge,
                popup: None,
            },
            MatrixCell {
                id: "w_sig".to_owned(),
                dimension: "Signature".to_owned(),
                title: "PKCS#7 Authenticode".to_owned(),
                body: vec!["SPC_INDIRECT_DATA_CONTENT".to_owned(), "AXPC/AXCD/AXCT/AXBM/AXCI".to_owned()],
                badge: None,
                tone: SemanticTone::IndigoBridge,
                popup: None,
            },
            MatrixCell {
                id: "w_verify".to_owned(),
                dimension: "Verifier".to_owned(),
                title: "crorust verify (MSIX)".to_owned(),
                body: vec!["RFC 3161 TSA timestamp".to_owned(), "Identity/@Publisher DN match".to_owned()],
                badge: None,
                tone: SemanticTone::IndigoBridge,
                popup: Some({
                    let mut p = DiagramPopup::new("Verify Windows MSIX", "Validates OPC block digests, Authenticode CMS signature, and Publisher DN.");
                    p.sh_code("crorust verify target/crorust/release/windows/my_app.msix --json");
                    p
                }),
            },
        ],
        popup: None,
    })
    .matrix_column(MatrixColumn {
        id: "linux".to_owned(),
        title: "Linux".to_owned(),
        subtitle: Some("crorust-linux (.AppImage)".to_owned()),
        badge: Some("SquashFS".to_owned()),
        tone: SemanticTone::OrangeRust,
        cells: vec![
            MatrixCell {
                id: "l_container".to_owned(),
                dimension: "Container".to_owned(),
                title: "SquashFS v4 (Gzip)".to_owned(),
                body: vec!["Pure-Rust backhand writer".to_owned(), "Optional host mksquashfs".to_owned()],
                badge: None,
                tone: SemanticTone::OrangeRust,
                popup: None,
            },
            MatrixCell {
                id: "l_align".to_owned(),
                dimension: "Alignment".to_owned(),
                title: "Static-PIE AI\\x02 Stub".to_owned(),
                body: vec!["FUSE-free musl launcher".to_owned(), "16 KiB non-ALLOC ELF sections".to_owned()],
                badge: None,
                tone: SemanticTone::OrangeRust,
                popup: None,
            },
            MatrixCell {
                id: "l_sig".to_owned(),
                dimension: "Signature".to_owned(),
                title: "OpenPGP v4 ELF Sections".to_owned(),
                body: vec![".sha256_sig (16 KiB)".to_owned(), ".sig_key (16 KiB)".to_owned()],
                badge: None,
                tone: SemanticTone::OrangeRust,
                popup: None,
            },
            MatrixCell {
                id: "l_verify".to_owned(),
                dimension: "Verifier".to_owned(),
                title: "crorust verify (AppImage)".to_owned(),
                body: vec!["RFC 4880 digest verify".to_owned(), "Optional pinned PGP key".to_owned()],
                badge: None,
                tone: SemanticTone::OrangeRust,
                popup: Some({
                    let mut p = DiagramPopup::new("Verify Linux AppImage", "Verifies SquashFS payload SHA-256 against the embedded OpenPGP v4 signature.");
                    p.sh_code("crorust verify target/crorust/release/linux/my_app.AppImage --pgp-key key.asc --json");
                    p
                }),
            },
        ],
        popup: None,
    })
    .build()
}

fn build_article2_verify_trust_policy_dag() -> DiagramSpec {
    DiagramBuilder::dag(
        "article2_verify_trust_policy_pipeline",
        "IntegrityVerifier vs. TrustPolicy Pipeline (ADR-0003)",
    )
    .subtitle("Separating binary format integrity checks from caller-configured cryptographic trust roots")
    .direction(FlowDirection::TopDown)
    .node("artifact", "Distribution Artifact", SemanticTone::SlateNeutral, |n| {
        n.rank(0).subtitle(".apk / .aab / .dmg / .ipa / .msix / .AppImage");
    })
    .node("parser", "Format Parser", SemanticTone::PrimaryBlue, |n| {
        n.rank(1).subtitle("Bounded wire-format reader").lines(["ParseBudget limits", "Zero-copy slice checks"]);
    })
    .node("integrity", "IntegrityVerifier", SemanticTone::IndigoBridge, |n| {
        n.rank(2).badge("ADR-0003").subtitle("Structural & hash verification").lines(["Block/chunk SHA-256", "Signature math check"])
            .popup("Proves internal bytes match the embedded signature without assuming who signed it.", |p| {
                p.rust_code("pub trait IntegrityVerifier { /* structural + digest proof */ }");
            });
    })
    .cluster("policy_cluster", "Caller TrustPolicy Modes", SemanticTone::TealFoundation, |c| {
        c.node("pol_int", "IntegrityOnly", SemanticTone::SlateNeutral, |n| {
            n.rank(3).subtitle("CI structure check").popup("Checks hashes and wire structure only.", |p| {
                p.sh_code("crorust verify app.apk --json");
            });
        })
        .node("pol_pin", "PinnedFingerprints", SemanticTone::EmeraldSuccess, |n| {
            n.rank(3).subtitle("SHA-256 pin match").popup("Requires signer certificate fingerprint match.", |p| {
                p.sh_code("crorust verify app.apk --pin-sha256 <HEX> --json");
            });
        })
        .node("pol_x509", "X509TrustStore", SemanticTone::PrimaryBlue, |n| {
            n.rank(3).subtitle("Chain & TSA root").popup("Validates X.509 certificate chain and RFC 3161 timestamps.", |p| {
                p.bullet("Shared minimal-DER CMS verifier in crorust-common");
            });
        })
        .node("pol_pgp", "PinnedOpenPgpKeys", SemanticTone::OrangeRust, |n| {
            n.rank(3).subtitle("RFC 4880 key pin").popup("Validates AppImage .sha256_sig against an explicit PGP public key.", |p| {
                p.sh_code("crorust verify app.AppImage --pgp-key release.asc --json");
            });
        });
    })
    .node("report", "#[must_use] VerificationReport", SemanticTone::EmeraldSuccess, |n| {
        n.rank(4).badge("JSON / CLI").subtitle("Fail-closed verdict & diagnostics");
    })
    .chain(["artifact", "parser", "integrity"])
    .edge("integrity", "pol_int", None)
    .edge("integrity", "pol_pin", None)
    .edge("integrity", "pol_x509", None)
    .edge("integrity", "pol_pgp", None)
    .edge("pol_int", "report", None)
    .edge("pol_pin", "report", None)
    .edge("pol_x509", "report", None)
    .edge("pol_pgp", "report", None)
    .build()
}

fn build_article3_shared_template_entrypoints() -> DiagramSpec {
    DiagramBuilder::dag(
        "article3_shared_template_entrypoints",
        "One Rust Crate + manifest.toml Across 6 Target Platforms",
    )
    .subtitle("How src/main.rs (desktop/iOS/web bin) and src/lib.rs (shared core + Android cdylib) feed all 6 pure-Rust bundlers")
    .direction(FlowDirection::TopDown)
    .node("manifest", "manifest.toml", SemanticTone::OrangeRust, |n| {
        n.rank(0)
            .badge("Config")
            .subtitle("deny_unknown_fields")
            .lines(["App identity & 512px icon", "Per-OS bundle & signing config"])
            .popup(
                "Single cross-platform manifest (or [package.metadata.crorust] in Cargo.toml) driving all 6 target bundlers.",
                |p| {
                    p.badge("Config SSOT")
                        .toml_code(
                            "package = \"my-app\"\nname = \"my_app\"\nbin = \"my-app\"\nversion = \"0.1.0\"\nicon = \"assets/icon.png\"\n\n[android.manifest]\npackage = \"com.example.myapp\"\n\n[macos]\nbundle_identifier = \"com.example.myapp\"",
                        );
                },
            );
    })
    .node("cargo", "Cargo.toml", SemanticTone::PrimaryBlue, |n| {
        n.rank(0)
            .badge("Cargo")
            .subtitle("bin + cdylib + rlib")
            .lines(["crate-type = [\"cdylib\", \"rlib\"]", "Target-gated platform deps"])
            .popup(
                "Standard Cargo manifest keeping your existing dependencies while exposing both a binary target and an Android cdylib.",
                |p| {
                    p.badge("Cargo.toml")
                        .toml_code(
                            "[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n\n[[bin]]\nname = \"my-app\"\npath = \"src/main.rs\"",
                        );
                },
            );
    })
    .node("main_rs", "src/main.rs", SemanticTone::IndigoBridge, |n| {
        n.rank(1)
            .badge("bin")
            .subtitle("Desktop, iOS & Web entrypoint")
            .lines(["Linux / macOS / Windows", "iOS Mach-O & WASM Trunk"])
            .popup(
                "Thin binary entrypoint used on Linux, macOS, Windows, iOS, and WebAssembly.",
                |p| {
                    p.badge("Binary Target")
                        .rust_code("fn main() {\n    my_app::run_app();\n}");
                },
            );
    })
    .node("lib_rs", "src/lib.rs", SemanticTone::PurpleEngine, |n| {
        n.rank(1)
            .badge("cdylib + rlib")
            .subtitle("Shared core + Android hook")
            .lines(["Shared UI & app state", "android_main / #[bevy_main]"])
            .popup(
                "Holds your core application logic and exports the Android NativeActivity or GameActivity entry symbol when targeting Android.",
                |p| {
                    p.badge("Library Target")
                        .rust_code(
                            "pub fn run_app() { /* shared desktop/mobile/web loop */ }\n\n#[cfg(target_os = \"android\")]\n#[no_mangle]\nfn android_main(app: winit::platform::android::activity::AndroidApp) {\n    run_app_android(app);\n}",
                        );
                },
            );
    })
    .node("t_android", "Android (.apk / .aab)", SemanticTone::EmeraldSuccess, |n| {
        n.rank(2)
            .badge("crorust-android")
            .subtitle("16 KiB .so + APK Sig v3.1")
            .lines(["AXML/ARSC without Gradle", "ADB run & LLDB debug"])
            .popup(
                "Compiles AXML/ARSC resources, aligns native .so libraries to 16 KiB pages, and signs APK v2/v3/v3.1 or Play Store .aab bundles.",
                |p| {
                    p.sh_code("crorust build -p android --release --format aab");
                },
            );
    })
    .node("t_ios", "iOS (.app / .ipa)", SemanticTone::PrimaryBlue, |n| {
        n.rank(2)
            .badge("crorust-apple")
            .subtitle("Mach-O + CS_SuperBlob")
            .lines(["DER entitlements", "libimobiledevice / simctl"])
            .popup(
                "Cross-compiles 64-bit Mach-O binaries, embeds Info.plist and DER entitlements, and signs .app or .ipa archives.",
                |p| {
                    p.sh_code("crorust build -p ios --release --format ipa");
                },
            );
    })
    .node("t_macos", "macOS (.app / .dmg)", SemanticTone::PrimaryBlue, |n| {
        n.rank(2)
            .badge("crorust-apple")
            .subtitle("HFSX UDZO + Notary v2")
            .lines(["Hardened runtime v0x20500", "Offline CloudKit stapling"])
            .popup(
                "Packages macOS .app bundles and streaming Read-Only HFSX UDIF .dmg disk images with CS_SuperBlob codesigning.",
                |p| {
                    p.sh_code("crorust build -p macos --release --format dmg");
                },
            );
    })
    .node("t_windows", "Windows (.exe / .msix)", SemanticTone::IndigoBridge, |n| {
        n.rank(2)
            .badge("crorust-windows")
            .subtitle("64 KiB Z_FULL_FLUSH + PKCS#7")
            .lines(["AppxBlockMap.xml digests", "Authenticode + RFC 3161 TSA"])
            .popup(
                "Emits standalone .exe binaries or signed Open Packaging Conventions (.msix) installers from any host OS.",
                |p| {
                    p.sh_code("crorust build -p windows --release --format msix");
                },
            );
    })
    .node("t_linux", "Linux (AppDir / .AppImage)", SemanticTone::OrangeRust, |n| {
        n.rank(2)
            .badge("crorust-linux")
            .subtitle("FUSE-free static-PIE + PGP v4")
            .lines(["Gzip SquashFS v4", ".sha256_sig ELF section"])
            .popup(
                "Bundles binary and shared-library closure into a FUSE-free Type-2 .AppImage with embedded OpenPGP v4 signatures.",
                |p| {
                    p.sh_code("crorust build -p linux --release");
                },
            );
    })
    .node("t_web", "Web (WASM dist/)", SemanticTone::TealFoundation, |n| {
        n.rank(2)
            .badge("Trunk / WASM")
            .subtitle("wasm32-unknown-unknown")
            .lines(["Optimized .wasm + JS glue", "Static dist/ asset bundle"])
            .popup(
                "Compiles your crate to WebAssembly and stages a ready-to-host static dist/ directory.",
                |p| {
                    p.sh_code("crorust build -p web --release");
                },
            );
    })
    .edge("manifest", "main_rs", None)
    .edge("manifest", "lib_rs", None)
    .edge("cargo", "main_rs", None)
    .edge("cargo", "lib_rs", None)
    .edge("lib_rs", "t_android", None)
    .edge("lib_rs", "main_rs", Some("rlib"))
    .edge("main_rs", "t_ios", None)
    .edge("main_rs", "t_macos", None)
    .edge("main_rs", "t_windows", None)
    .edge("main_rs", "t_linux", None)
    .edge("main_rs", "t_web", None)
    .build()
}

#[allow(clippy::too_many_arguments)]
fn fw_matrix_cell(
    id: &str,
    dimension: &str,
    title: &str,
    body: [&str; 2],
    tone: SemanticTone,
    badge: &str,
    summary: &str,
    kvs: [(&str, &str); 2],
    code_lang: &str,
    code: &str,
    template: TemplateSlug,
    template_label: &str,
) -> MatrixCell {
    let mut pop = DiagramPopup::new(title, summary);
    pop.badge(badge)
        .kvs(kvs)
        .bullets(body)
        .code(code_lang, code)
        .navigate(template_label, LinkDest::Template(template));
    MatrixCell {
        id: id.to_owned(),
        dimension: dimension.to_owned(),
        title: title.to_owned(),
        body: body.into_iter().map(str::to_owned).collect(),
        badge: None,
        tone,
        popup: Some(pop),
    }
}

fn build_article4_gui_framework_matrix() -> DiagramSpec {
    const D1: &str = "1. UI Paradigm & Mode";
    const D2: &str = "2. Renderer";
    const D3: &str = "3. State & Component Passing";
    const D4: &str = "4. Layout & Responsive";
    const D5: &str = "5. Updates & Idle CPU";
    const D6: &str = "6. Async & Network I/O";
    const D7: &str = "7. Inputs, Mobile & A11y";
    const D8: &str = "8. Best For & Caveats";

    DiagramBuilder::matrix(
        "article4_gui_framework_decision_matrix",
        "Six Rust UI Frameworks Compared: Mode, Rendering, State & Tradeoffs",
    )
    .subtitle(
        "Scan across any row to compare all six stacks—click any cell for code and deeper tradeoffs",
    )
    .matrix_column(MatrixColumn {
        id: "egui".to_owned(),
        title: "egui 0.36.2".to_owned(),
        subtitle: Some("Immediate-mode · Direct GPU".to_owned()),
        badge: Some("IMMEDIATE".to_owned()),
        tone: SemanticTone::OrangeRust,
        cells: vec![
            fw_matrix_cell(
                "eg_mode", D1, "Immediate-Mode UI",
                ["Re-runs ui() each frame", "Zero retained widget tree"],
                SemanticTone::OrangeRust, "Immediate Mode",
                "Widgets are plain function calls that draw and return a Response immediately—no widget objects to keep alive between frames.",
                [("Mode", "Immediate-Mode"), ("Rust Channel", "Stable")],
                "rs", "if ui.button(\"+\").clicked() {\n    self.count += 1;\n}",
                TemplateSlug::Minimal, "Inspect egui Starter",
            ),
            fw_matrix_cell(
                "eg_render", D2, "Direct GPU (epaint -> wgpu)",
                ["No embedded browser", "wgpu / glow + 1px AA"],
                SemanticTone::OrangeRust, "Direct GPU",
                "Tessellates shapes into triangle meshes on the CPU and renders straight through wgpu (or OpenGL glow) with zero WebView dependency.",
                [("Browser/WebView", "None"), ("Custom GPU", "egui_wgpu::Callback")],
                "rs", "let mut opts = epaint::TessellationOptions::default();\nopts.feathering = true;",
                TemplateSlug::Minimal, "Inspect egui Starter",
            ),
            fw_matrix_cell(
                "eg_state", D3, "Direct &mut self + Context",
                ["Borrow app struct inline", "Zero callback lifetimes"],
                SemanticTone::OrangeRust, "State Passing",
                "Pass &mut self straight into ui() and helper functions. Transient UI state (scroll offsets, open popups) lives in egui::Context keyed by Id.",
                [("Ownership", "&mut State"), ("Shared Temp", "ctx.data_mut()")],
                "rs", "fn counter_row(ui: &mut egui::Ui, count: &mut i32) {\n    if ui.button(\"-\").clicked() { *count -= 1; }\n    ui.label(format!(\"Count: {count}\"));\n    if ui.button(\"+\").clicked() { *count += 1; }\n}",
                TemplateSlug::Minimal, "Inspect egui Starter",
            ),
            fw_matrix_cell(
                "eg_layout", D4, "Single-Pass Cursor",
                ["ui.cursor() & available_width()", "Branch inline for breakpoints"],
                SemanticTone::OrangeRust, "Single-Pass",
                "Allocates rectangles sequentially from ui.cursor(); inspect available_width() inline to reflow between 1-column mobile and multi-column desktop.",
                [("Algorithm", "Cursor progression"), ("Breakpoints", "available_width()")],
                "rs", "let cols = if ui.available_width() < 560.0 { 1 } else { 3 };",
                TemplateSlug::Minimal, "Inspect egui Starter",
            ),
            fw_matrix_cell(
                "eg_update", D5, "Event-Driven (~0% Idle CPU)",
                ["ControlFlow::Wait parks thread", "request_repaint() wakes loop"],
                SemanticTone::OrangeRust, "0% Idle CPU",
                "Parks the UI thread between OS events via winit ControlFlow::Wait; only runs ui() when input arrives or request_repaint() is called.",
                [("Idle Loop", "ControlFlow::Wait"), ("Animation", "request_repaint_after()")],
                "rs", "ctx.request_repaint_after(std::time::Duration::from_millis(16));",
                TemplateSlug::Minimal, "Inspect egui Starter",
            ),
            fw_matrix_cell(
                "eg_async", D6, "ehttp / Channel + Wakeup",
                ["poll_promise::Promise<T>", "Works on native & WASM"],
                SemanticTone::OrangeRust, "Async I/O",
                "Background fetches send results over a channel or Promise and call ctx.request_repaint() to wake the sleeping UI thread.",
                [("HTTP Client", "ehttp / reqwest"), ("Wakeup", "ctx.request_repaint()")],
                "rs", "let ctx = ui.ctx().clone();\nehttp::fetch(req, move |res| {\n    ctx.request_repaint();\n    let _ = sender.send(res);\n});",
                TemplateSlug::Minimal, "Inspect egui Starter",
            ),
            fw_matrix_cell(
                "eg_input", D7, "winit + GameActivity + AccessKit",
                ["Sense::click_and_drag()", "Android GameActivity & IME"],
                SemanticTone::OrangeRust, "Inputs & A11y",
                "Translates winit mouse, multi-touch, and IME events into RawInput; supports AccessKit and Android GameActivity bridges.",
                [("Android", "GameActivity"), ("Accessibility", "AccessKit")],
                "rs", "let (_rect, resp) = ui.allocate_exact_size(size, Sense::click());\nif resp.clicked() { /* handle tap or click */ }",
                TemplateSlug::Minimal, "Inspect egui Starter",
            ),
            fw_matrix_cell(
                "eg_pros", D8, "Tools & Editors (Stable)",
                ["Best: dev tools, dashboards", "Caveat: custom consumer themes"],
                SemanticTone::OrangeRust, "Tradeoffs",
                "Fastest path from idea to working Rust UI with zero borrow-checker friction. Custom consumer-brand styling requires manual theme work.",
                [("Rust Channel", "Stable"), ("Upstream License", "MIT / Apache-2.0")],
                "toml", "eframe = \"0.36.2\"\negui = \"0.36.2\"",
                TemplateSlug::Minimal, "Inspect egui Starter",
            ),
        ],
        popup: None,
    })
    .matrix_column(MatrixColumn {
        id: "bevy".to_owned(),
        title: "Bevy 0.20".to_owned(),
        subtitle: Some("2D/3D ECS Engine · Direct GPU".to_owned()),
        badge: Some("ECS".to_owned()),
        tone: SemanticTone::TealFoundation,
        cells: vec![
            fw_matrix_cell(
                "bv_mode", D1, "Retained ECS World",
                ["Entities + Components + Systems", "UI & 3D share one World"],
                SemanticTone::TealFoundation, "ECS Engine",
                "UI nodes, 2D sprites, and 3D meshes are all entities in the same archetypal World, updated by parallel systems.",
                [("Mode", "Data-driven ECS"), ("Rust Channel", "Stable")],
                "rs", "app.add_systems(Update, handle_clicks);",
                TemplateSlug::Bevy, "Inspect Bevy Starter",
            ),
            fw_matrix_cell(
                "bv_render", D2, "Direct GPU (RenderWorld -> wgpu)",
                ["No embedded browser", "2D sprites, 3D PBR & WGSL"],
                SemanticTone::TealFoundation, "Direct GPU",
                "Extracts changed scene and UI state into a dedicated RenderWorld each frame for Vulkan, Metal, DX12, WebGPU, and WebGL2.",
                [("Browser/WebView", "None"), ("3D/Shaders", "First-class WGSL")],
                "rs", "commands.spawn((Sprite::from_image(assets.load(\"icon.png\")), Transform::default()));",
                TemplateSlug::Bevy, "Inspect Bevy Starter",
            ),
            fw_matrix_cell(
                "bv_state", D3, "World, Query & ResMut",
                ["Disjoint borrows checked upfront", "Events & Observers decouple UI"],
                SemanticTone::TealFoundation, "State Passing",
                "Systems declare exact Query<...> and ResMut<...> parameters so Bevy schedules them in parallel without nested callback closures.",
                [("State", "Component & Resource"), ("Events", "Message / Observer")],
                "rs", "fn handle_clicks(mut count: ResMut<Counter>, q: Query<&Interaction, Changed<Interaction>>) {\n    for i in &q { if *i == Interaction::Pressed { count.0 += 1; } }\n}",
                TemplateSlug::Bevy, "Inspect Bevy Starter",
            ),
            fw_matrix_cell(
                "bv_layout", D4, "bevy_ui (taffy Flexbox & Grid)",
                ["Val::Percent / Px / Vw / Vh", "Camera2d/3d viewport scaling"],
                SemanticTone::TealFoundation, "taffy Layout",
                "Computes Flexbox and CSS Grid layout via taffy on UI Node components alongside world-space 2D/3D camera projections.",
                [("Engine", "taffy Flexbox/Grid"), ("Units", "Px, Percent, Vw, Vh")],
                "rs", "commands.spawn(Node { width: Val::Percent(100.0), flex_direction: FlexDirection::Column, ..default() });",
                TemplateSlug::Bevy, "Inspect Bevy Starter",
            ),
            fw_matrix_cell(
                "bv_update", D5, "60-144 Hz Tick (Opt-in Sleep)",
                ["Continuous game loop default", "WinitSettings::desktop_app()"],
                SemanticTone::TealFoundation, "Frame Pacing",
                "Runs Update systems every frame for smooth 2D/3D animation; switch to WinitSettings::desktop_app() for low-power event-driven tools.",
                [("Default", "Continuous VSync"), ("Tool Mode", "WinitSettings::desktop_app()")],
                "rs", "app.insert_resource(WinitSettings::desktop_app());",
                TemplateSlug::Bevy, "Inspect Bevy Starter",
            ),
            fw_matrix_cell(
                "bv_async", D6, "IoTaskPool + System Polling",
                ["AsyncComputeTaskPool / IoTaskPool", "Poll Task<T> in Update system"],
                SemanticTone::TealFoundation, "Async Tasks",
                "Spawns futures onto Bevy's cross-platform IoTaskPool (native threads and WASM) and applies results inside an Update system.",
                [("Pool", "IoTaskPool::get()"), ("Sync", "Component Task<T>")],
                "rs", "let task = IoTaskPool::get().spawn(async move { fetch_score().await });\ncommands.spawn(PendingScore(task));",
                TemplateSlug::Bevy, "Inspect Bevy Starter",
            ),
            fw_matrix_cell(
                "bv_input", D7, "ButtonInput, Touches & Picking",
                ["GameActivity (#[bevy_main])", "bevy_a11y AccessKit bridge"],
                SemanticTone::TealFoundation, "Inputs & A11y",
                "Unifies keyboard, mouse, multi-touch (Touches), and pointer picking across desktop, Android GameActivity, iOS, and WASM.",
                [("Android", "GameActivity"), ("Accessibility", "bevy_a11y")],
                "rs", "fn track_touch(touches: Res<Touches>) {\n    for t in touches.iter_just_pressed() { info!(\"Tap at {:?}\", t.position()); }\n}",
                TemplateSlug::Bevy, "Inspect Bevy Starter",
            ),
            fw_matrix_cell(
                "bv_pros", D8, "2D/3D Games & Sims (Stable)",
                ["Best: games, shaders, 3D viz", "Caveat: heavy for form apps"],
                SemanticTone::TealFoundation, "Tradeoffs",
                "Top choice for 2D/3D games, simulations, and custom WGSL visualizers; heavier compile footprint if your app is mostly forms and tables.",
                [("Rust Channel", "Stable"), ("Upstream License", "MIT / Apache-2.0")],
                "toml", "bevy = \"0.20\"",
                TemplateSlug::Bevy, "Inspect Bevy Starter",
            ),
        ],
        popup: None,
    })
    .matrix_column(MatrixColumn {
        id: "dioxus".to_owned(),
        title: "Dioxus 0.7.10".to_owned(),
        subtitle: Some("Retained RSX · Embedded Browser".to_owned()),
        badge: Some("WEBVIEW".to_owned()),
        tone: SemanticTone::PrimaryBlue,
        cells: vec![
            fw_matrix_cell(
                "dx_mode", D1, "Retained Reactive (RSX)",
                ["React-style components & hooks", "Fine-grained signal reactivity"],
                SemanticTone::PrimaryBlue, "Retained Reactive",
                "Builds a retained virtual DOM tree with rsx! macros and re-runs only the component scopes that read a changed Signal<T>.",
                [("Mode", "Retained Reactive"), ("Rust Channel", "Stable")],
                "rs", "#[component]\nfn App() -> Element {\n    let mut count = use_signal(|| 0i32);\n    rsx! { button { onclick: move |_| count += 1, \"{count}\" } }\n}",
                TemplateSlug::Dioxus, "Inspect Dioxus Starter",
            ),
            fw_matrix_cell(
                "dx_render", D2, "Embedded Browser (wry / DOM)",
                ["Uses OS WebView on native", "Native DOM on WebAssembly"],
                SemanticTone::PrimaryBlue, "Embedded Browser",
                "Delegates painting to the OS WebView (WKWebView, WebView2, WebKitGTK) on native targets and direct DOM updates on Web.",
                [("Browser/WebView", "Yes (wry WebView)"), ("Web Target", "Native DOM")],
                "toml", "dioxus = { version = \"0.7.10\", features = [\"desktop\"] }",
                TemplateSlug::Dioxus, "Inspect Dioxus Starter",
            ),
            fw_matrix_cell(
                "dx_state", D3, "Copy Signal<T> + use_context",
                ["Generational arena handles", "Zero .clone() in closures"],
                SemanticTone::PrimaryBlue, "State Passing",
                "Stores reactive state in a generational arena so Signal<T> implements Copy—event closures capture state without Arc<Mutex<T>> boilerplate.",
                [("State", "Signal<T> (Copy)"), ("Context", "use_context_provider")],
                "rs", "let mut count = use_signal(|| 0i32);\nrsx! {\n    button { onclick: move |_| count -= 1, \"-\" }\n    button { onclick: move |_| count += 1, \"+\" }\n}",
                TemplateSlug::Dioxus, "Inspect Dioxus Starter",
            ),
            fw_matrix_cell(
                "dx_layout", D4, "Full Browser CSS & @media",
                ["CSS Flexbox, Grid & variables", "Tailwind & safe-area-inset"],
                SemanticTone::PrimaryBlue, "CSS Engine",
                "Uses full HTML/CSS Flexbox, Grid, media queries, and Tailwind CSS for responsive adaptation across mobile and desktop screens.",
                [("Layout", "CSS Flexbox / Grid"), ("Breakpoints", "@media rules")],
                "rs", "div { style: \"display: flex; flex-direction: column; gap: 16px; min-height: 100vh;\" }",
                TemplateSlug::Dioxus, "Inspect Dioxus Starter",
            ),
            fw_matrix_cell(
                "dx_update", D5, "Signal Scopes (~0% Idle CPU)",
                ["Only reader scopes re-run", "Minimal DOM patch diffs"],
                SemanticTone::PrimaryBlue, "Reactive Graph",
                "Tracks which component scopes read each Signal<T>; mutating a signal re-runs only affected components and patches the DOM.",
                [("Granularity", "Per-signal scope"), ("Idle CPU", "~0% (event-driven)")],
                "rs", "let doubled = use_memo(move || count() * 2);",
                TemplateSlug::Dioxus, "Inspect Dioxus Starter",
            ),
            fw_matrix_cell(
                "dx_async", D6, "spawn() / use_resource Futures",
                ["Mutate Copy Signal<T> in async", "Native Tokio or WASM futures"],
                SemanticTone::PrimaryBlue, "Async Coroutines",
                "Run async tasks directly inside component scope via spawn() or use_resource(); setting a Signal<T> schedules a UI patch automatically.",
                [("Hook", "use_resource / spawn"), ("Wakeup", "Automatic on Signal::set")],
                "rs", "spawn(async move {\n    let txt = fetch_status().await;\n    status.set(txt);\n});",
                TemplateSlug::Dioxus, "Inspect Dioxus Starter",
            ),
            fw_matrix_cell(
                "dx_input", D7, "OS WebView Events, IME & ARIA",
                ["Native touch scroll & pinch", "Built-in soft keyboard & ARIA"],
                SemanticTone::PrimaryBlue, "Inputs & A11y",
                "Inherits OS-native text selection, virtual keyboard IME, inertia scrolling, and screen-reader ARIA trees from the platform WebView.",
                [("Mobile IME", "OS WebView native"), ("Accessibility", "HTML ARIA")],
                "rs", "input { oninput: move |ev| query.set(ev.value()) }",
                TemplateSlug::Dioxus, "Inspect Dioxus Starter",
            ),
            fw_matrix_cell(
                "dx_pros", D8, "CSS & Web Teams (Stable)",
                ["Best: full CSS + Copy signals", "Caveat: Linux WebKitGTK headers"],
                SemanticTone::PrimaryBlue, "Tradeoffs",
                "Great for web-experienced teams wanting CSS layout and WASM DOM; Linux desktop builds require GTK3 and WebKitGTK dev headers.",
                [("Rust Channel", "Stable"), ("Upstream License", "MIT / Apache-2.0")],
                "toml", "dioxus = \"0.7.10\"",
                TemplateSlug::Dioxus, "Inspect Dioxus Starter",
            ),
        ],
        popup: None,
    })
    .matrix_column(MatrixColumn {
        id: "slint".to_owned(),
        title: "Slint 1.19".to_owned(),
        subtitle: Some("Compiled .slint DSL · Direct GPU".to_owned()),
        badge: Some("DSL".to_owned()),
        tone: SemanticTone::EmeraldSuccess,
        cells: vec![
            fw_matrix_cell(
                "sl_mode", D1, "Retained Compiled UI DSL",
                [".slint markup compiled at build", "Clean designer / Rust split"],
                SemanticTone::EmeraldSuccess, "Compiled DSL",
                "Declarative .slint markup compiles via slint-build into strongly typed Rust structs with live preview tooling.",
                [("Mode", "Retained Compiled DSL"), ("Rust Channel", "Stable")],
                "slint", "export component AppWindow inherits Window {\n    in-out property <int> count: 0;\n}",
                TemplateSlug::Slint, "Inspect Slint Starter",
            ),
            fw_matrix_cell(
                "sl_render", D2, "Direct GPU (FemtoVG / Skia)",
                ["No embedded browser", "Includes CPU software fallback"],
                SemanticTone::EmeraldSuccess, "Direct GPU",
                "Draws crisp vector primitives via FemtoVG (OpenGL/WebGL/wgpu) by default, with Skia and CPU software tile renderers for embedded screens.",
                [("Browser/WebView", "None"), ("Embedded", "CPU software renderer")],
                "toml", "slint = { version = \"1.19\", features = [\"compat-1-2\", \"std\", \"renderer-femtovg\"] }",
                TemplateSlug::Slint, "Inspect Slint Starter",
            ),
            fw_matrix_cell(
                "sl_state", D3, ".slint Props + Weak<T>",
                ["in-out properties & callbacks", "ui.as_weak() avoids Rc cycles"],
                SemanticTone::EmeraldSuccess, "State Passing",
                "Generated Rust handles expose getters/setters and callback hooks; closures capture ui.as_weak() and upgrade safely on click.",
                [("Boundary", ".slint <-> Rust"), ("Handle", "slint::Weak<T>")],
                "rs", "let weak = ui.as_weak();\nui.on_step(move |delta| {\n    if let Some(ui) = weak.upgrade() { ui.set_count(ui.get_count() + delta); }\n});",
                TemplateSlug::Slint, "Inspect Slint Starter",
            ),
            fw_matrix_cell(
                "sl_layout", D4, "Compiled Constraint Layouts",
                ["Vertical / Horizontal / Grid", "Reactive root.width checks"],
                SemanticTone::EmeraldSuccess, "Constraint Solver",
                "Propagates min/max/preferred sizes and stretch factors at compile time; adapt layouts declaratively using root.width expressions.",
                [("Layouts", "Vertical / Grid"), ("Responsive", "Declarative expressions")],
                "slint", "HorizontalLayout {\n    Button { text: \"-\"; clicked => { root.step(-1); } }\n    Text { text: \"Count: \\{root.count}\"; }\n    Button { text: \"+\"; clicked => { root.step(1); } }\n}",
                TemplateSlug::Slint, "Inspect Slint Starter",
            ),
            fw_matrix_cell(
                "sl_update", D5, "Lazy Property DAG (~0% Idle)",
                ["Dirty-marked property bindings", "Evaluated only on next render"],
                SemanticTone::EmeraldSuccess, "Property Graph",
                "Tracks property bindings as a DAG; changing a Rust-bound property lazily marks only dependent visual properties dirty.",
                [("Reactivity", "Compiled DAG"), ("Idle CPU", "~0% (event-driven)")],
                "slint", "in-out property <int> count: 0;\nproperty <string> label: count > 10 ? \"High\" : \"Low\";",
                TemplateSlug::Slint, "Inspect Slint Starter",
            ),
            fw_matrix_cell(
                "sl_async", D6, "spawn_local / invoke_from_event_loop",
                ["Safe cross-thread UI wakeup", "Works with Tokio or WASM"],
                SemanticTone::EmeraldSuccess, "Async Bridge",
                "Local futures run via slint::spawn_local(); background OS threads marshal updates back to the UI thread with invoke_from_event_loop().",
                [("Local Future", "slint::spawn_local"), ("Worker Thread", "invoke_from_event_loop")],
                "rs", "let weak = ui.as_weak();\nslint::invoke_from_event_loop(move || {\n    if let Some(ui) = weak.upgrade() { ui.set_count(42); }\n}).unwrap();",
                TemplateSlug::Slint, "Inspect Slint Starter",
            ),
            fw_matrix_cell(
                "sl_input", D7, "TouchArea, Flickable & AccessKit",
                ["android-activity 0.6 backend", "Built-in TextInput IME & A11y"],
                SemanticTone::EmeraldSuccess, "Inputs & A11y",
                "Provides TouchArea, kinetic Flickable scrolling, FocusScope keyboard navigation, IME text input, and AccessKit support.",
                [("Android", "android-activity 0.6"), ("Accessibility", "AccessKit")],
                "slint", "Flickable { TouchArea { clicked => { root.step(1); } } }",
                TemplateSlug::Slint, "Inspect Slint Starter",
            ),
            fw_matrix_cell(
                "sl_pros", D8, "Desktop & Embedded (Stable)",
                ["Best: live preview & low RAM", "Caveat: check commercial tiers"],
                SemanticTone::EmeraldSuccess, "Tradeoffs",
                "Polished native-feel UI with low memory usage; review Slint's GPLv3, royalty-free, and commercial licensing tiers before closed-source shipping.",
                [("Rust Channel", "Stable"), ("Upstream License", "GPLv3 / Royalty-free / Commercial")],
                "toml", "slint = \"1.19\"\n[build-dependencies]\nslint-build = \"1.19\"",
                TemplateSlug::Slint, "Inspect Slint Starter",
            ),
        ],
        popup: None,
    })
    .matrix_column(MatrixColumn {
        id: "iced".to_owned(),
        title: "Iced 0.14".to_owned(),
        subtitle: Some("Pure-Rust Elm MVU · Direct GPU".to_owned()),
        badge: Some("MVU".to_owned()),
        tone: SemanticTone::IndigoBridge,
        cells: vec![
            fw_matrix_cell(
                "ic_mode", D1, "Retained-Diff Elm MVU",
                ["State -> Message -> Update", "Pure-Rust immutable view()"],
                SemanticTone::IndigoBridge, "Elm MVU",
                "Follows Model-View-Update: view(&self) returns lightweight Element descriptions diffed against a retained widget tree.",
                [("Mode", "Elm MVU"), ("Rust Channel", "Stable")],
                "rs", "enum Message { Dec, Inc }\nfn update(state: &mut i32, msg: Message) { /* ... */ }",
                TemplateSlug::Iced, "Inspect Iced Starter",
            ),
            fw_matrix_cell(
                "ic_render", D2, "Direct GPU (iced_wgpu)",
                ["No embedded browser", "tiny-skia CPU fallback"],
                SemanticTone::IndigoBridge, "Direct GPU",
                "Batches cosmic-text glyphs and rounded quads into wgpu render passes, falling back to tiny-skia software rendering when no GPU is available.",
                [("Browser/WebView", "None"), ("Fallback", "tiny-skia CPU")],
                "toml", "iced = { version = \"0.14\", features = [\"wgpu\", \"tiny-skia\"] }",
                TemplateSlug::Iced, "Inspect Iced Starter",
            ),
            fw_matrix_cell(
                "ic_state", D3, "Immutable view(&self) + Message",
                ["Widgets never hold &mut state", "Unit-test update() headless"],
                SemanticTone::IndigoBridge, "State Passing",
                "Interactions emit typed Message enum variants handled deterministically in update(&mut self, msg), eliminating shared-mutable callbacks.",
                [("Pattern", "Model-View-Update"), ("Testability", "Pure Rust unit tests")],
                "rs", "fn update(state: &mut i32, msg: Message) {\n    match msg { Message::Dec => *state -= 1, Message::Inc => *state += 1 }\n}",
                TemplateSlug::Iced, "Inspect Iced Starter",
            ),
            fw_matrix_cell(
                "ic_layout", D4, "Two-Pass Length & responsive()",
                ["Length::Fill / Shrink / Portion", "responsive(|size| ...) branching"],
                SemanticTone::IndigoBridge, "Two-Pass Layout",
                "Resolves intrinsic sizes and flex portions in two passes; wrap subtrees in responsive(|size| ...) for mobile vs. desktop layouts.",
                [("Sizing", "Fill / Shrink / Fixed"), ("Breakpoints", "widget::responsive")],
                "rs", "container(content).width(Length::Fill).height(Length::Fill).center_x(Length::Fill)",
                TemplateSlug::Iced, "Inspect Iced Starter",
            ),
            fw_matrix_cell(
                "ic_update", D5, "Message Diff (~0% Idle CPU)",
                ["Diffs against widget::Tree", "Zero idle polling"],
                SemanticTone::IndigoBridge, "Retained Diff",
                "Rebuilds lightweight Element descriptions only on OS events or Messages and diffs against retained widget::Tree state.",
                [("Cache", "user_interface::Cache"), ("Idle CPU", "~0% (event-driven)")],
                "rs", "let ui = UserInterface::build(view(&state), logical_size, cache, &mut renderer);",
                TemplateSlug::Iced, "Inspect Iced Starter",
            ),
            fw_matrix_cell(
                "ic_async", D6, "Task::perform & Subscription",
                ["Return Task<Message> from update", "Native Tokio & WASM compatible"],
                SemanticTone::IndigoBridge, "Task::perform",
                "Async network futures return directly from update() via Task::perform(future, Message::Loaded), keeping side effects explicit.",
                [("One-shot", "Task::perform"), ("Streams", "Subscription::run")],
                "rs", "Message::Fetch => Task::perform(fetch_count(), Message::Loaded),\nMessage::Loaded(val) => { state.count = val; Task::none() }",
                TemplateSlug::Iced, "Inspect Iced Starter",
            ),
            fw_matrix_cell(
                "ic_input", D7, "winit Shell + AccessKit",
                ["Event::Mouse & Event::Touch", "NativeActivity mobile bridge"],
                SemanticTone::IndigoBridge, "Inputs & A11y",
                "Desktop uses Iced's winit shell and AccessKit; mobile targets pair iced_wgpu with a winit NativeActivity / UIKit bridge.",
                [("Mobile", "iced_wgpu + winit"), ("Accessibility", "AccessKit (desktop)")],
                "rs", "WindowEvent::Touch(t) => events.push(Event::Touch(finger_ev));",
                TemplateSlug::Iced, "Inspect Iced Starter",
            ),
            fw_matrix_cell(
                "ic_pros", D8, "Predictable Rust GUIs (Stable)",
                ["Best: testable Elm architecture", "Caveat: large Message enums"],
                SemanticTone::IndigoBridge, "Tradeoffs",
                "Ideal for structured productivity apps and teams who like Elm's predictability; large multi-screen apps require splitting Message enums.",
                [("Rust Channel", "Stable"), ("Upstream License", "MIT")],
                "toml", "iced = \"0.14\"",
                TemplateSlug::Iced, "Inspect Iced Starter",
            ),
        ],
        popup: None,
    })
    .matrix_column(MatrixColumn {
        id: "gpui".to_owned(),
        title: "GPUI 0.3.0".to_owned(),
        subtitle: Some("Entity Arena · Direct GPU".to_owned()),
        badge: Some("HYBRID GPU".to_owned()),
        tone: SemanticTone::PurpleEngine,
        cells: vec![
            fw_matrix_cell(
                "gp_mode", D1, "Hybrid Retained + Element Tree",
                ["Zed's code-first GPU framework", "Stateful Entity<T> + stateless div"],
                SemanticTone::PurpleEngine, "Hybrid GPU",
                "Combines retained Entity<T> models with lightweight stateless element trees rebuilt per render pass.",
                [("Mode", "Hybrid Entity + Elements"), ("Rust Channel", "Pinned Nightly")],
                "rs", "impl Render for CounterView {\n    fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement { /* ... */ }\n}",
                TemplateSlug::Gpui, "Inspect GPUI Starter",
            ),
            fw_matrix_cell(
                "gp_render", D2, "Direct GPU (gpui_renderer_wgpu)",
                ["No embedded browser", "CosmicTextSystem GPU glyphs"],
                SemanticTone::PurpleEngine, "Direct GPU",
                "Two-phase layout/paint builds a flat GPU Scene of quads, shadows, paths, and glyphs rasterized at high FPS by gpui_renderer_wgpu.",
                [("Browser/WebView", "None"), ("Text", "CosmicTextSystem")],
                "rs", "div().px_6().py_3().rounded_lg().bg(rgb(0x246bfd))",
                TemplateSlug::Gpui, "Inspect GPUI Starter",
            ),
            fw_matrix_cell(
                "gp_state", D3, "Entity<T> Arena + Context<Self>",
                ["cx.listener() safe re-borrows", "cx.observe / cx.subscribe"],
                SemanticTone::PurpleEngine, "State Passing",
                "Stores stateful views in App's entity arena; Entity<T> handles are Clone and mutate safely through cx.update() or cx.listener().",
                [("Handles", "Entity<T> / WeakEntity<T>"), ("Callbacks", "cx.listener(...)")],
                "rs", ".on_click(cx.listener(|this, _, _, cx| {\n    this.count += 1;\n    cx.notify();\n}))",
                TemplateSlug::Gpui, "Inspect GPUI Starter",
            ),
            fw_matrix_cell(
                "gp_layout", D4, "taffy Flexbox + Tailwind Builders",
                [".flex().flex_col().gap_4()", "window.viewport_size() checks"],
                SemanticTone::PurpleEngine, "taffy + Builders",
                "Exposes taffy Flexbox via chainable Tailwind-style Rust methods; inspect window.viewport_size() inside Render::render for breakpoints.",
                [("API", "Fluent Tailwind-in-Rust"), ("Engine", "taffy")],
                "rs", "div().size_full().flex().flex_col().items_center().justify_center().gap_4()",
                TemplateSlug::Gpui, "Inspect GPUI Starter",
            ),
            fw_matrix_cell(
                "gp_update", D5, "Explicit cx.notify() (~0% Idle)",
                ["Zero automatic polling", "Fine-grained entity redraws"],
                SemanticTone::PurpleEngine, "Explicit Notify",
                "Views only re-render when cx.notify() is invoked on their Entity<T> or an observed model notifies subscribers.",
                [("Trigger", "cx.notify()"), ("Idle CPU", "~0% (event-driven)")],
                "rs", "this.count += 1;\ncx.notify();",
                TemplateSlug::Gpui, "Inspect GPUI Starter",
            ),
            fw_matrix_cell(
                "gp_async", D6, "cx.spawn() + WeakEntity::update",
                ["AsyncWindowContext executor", "Background & foreground pools"],
                SemanticTone::PurpleEngine, "Async Executor",
                "Runs async tasks on GPUI's built-in foreground/background executors and safely updates the view via WeakEntity::update(cx, ...).",
                [("Spawn", "cx.spawn(async move |this, cx| ...)"), ("Safety", "WeakEntity<T>")],
                "rs", "cx.spawn(async move |this: WeakEntity<Self>, cx| {\n    let val = fetch_count().await;\n    let _ = this.update(cx, |v, cx| { v.count = val; cx.notify(); });\n}).detach();",
                TemplateSlug::Gpui, "Inspect GPUI Starter",
            ),
            fw_matrix_cell(
                "gp_input", D7, "Actions, KeyBindings & AndroidPlatform",
                ["Typed actions! & focus tree", "Hierarchical keyboard dispatch"],
                SemanticTone::PurpleEngine, "Inputs & Focus",
                "Uses a hierarchical focus tree and typed KeyBinding dispatch on desktop, plus AndroidPlatform MotionAction and iOS platform crates.",
                [("Shortcuts", "actions! + KeyBinding"), ("Android", "AndroidPlatform")],
                "rs", "gpui_platform::application().run(|cx| open_main_window(cx));",
                TemplateSlug::Gpui, "Inspect GPUI Starter",
            ),
            fw_matrix_cell(
                "gp_pros", D8, "High-FPS Tools (Pinned Nightly)",
                ["Best: IDEs & keyboard tools", "Caveat: requires pinned nightly"],
                SemanticTone::PurpleEngine, "Tradeoffs",
                "Built for dense, keyboard-centric dev tools and editors; currently requires a pinned nightly Rust toolchain via rust-toolchain.toml.",
                [("Rust Channel", "Pinned Nightly"), ("Upstream License", "Apache-2.0")],
                "toml", "gpui = \"0.3.0\"",
                TemplateSlug::Gpui, "Inspect GPUI Starter",
            ),
        ],
        popup: None,
    })
    .build()
}
