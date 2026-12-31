use egui_kittest::Harness;
use ruxt::navigation::{AppMode, CrorustChapter, NavigationState};

#[test]
fn test_two_pillar_navigation_transitions() {
    let mut nav = NavigationState::default();
    assert_eq!(nav.mode, AppMode::Home);
    assert_eq!(nav.current_hash(), "#/");

    // Transition to workspace
    nav.navigate_to_mode(AppMode::Workspace);
    assert_eq!(nav.mode, AppMode::Workspace);
    assert_eq!(nav.current_hash(), "#/workspace");

    // Transition back to home
    nav.navigate_to_mode(AppMode::Home);
    assert_eq!(nav.mode, AppMode::Home);
    assert_eq!(nav.current_hash(), "#/");

    // Hash routing aliases
    nav.apply_hash("#/workspace");
    assert_eq!(nav.mode, AppMode::Workspace);

    nav.apply_hash("#/showcase");
    assert_eq!(nav.mode, AppMode::Workspace);

    nav.apply_hash("#/ruxt");
    assert_eq!(nav.mode, AppMode::Workspace);

    assert_eq!(AppMode::Home.label(), "crorust");
    assert_eq!(AppMode::Workspace.label(), "ruxt");
    assert_eq!(CrorustChapter::Crates.title(), "In-Tree Crates (9 Crates)");

    nav.apply_hash("#/docs/ruxt/gpu-pipeline");
    assert_eq!(nav.mode, AppMode::Workspace);

    nav.apply_hash("#/docs/crorust/crates");
    assert_eq!(nav.mode, AppMode::Home);
    assert_eq!(nav.crorust_chapter, CrorustChapter::Crates);
}

#[test]
fn test_website_view_renders_headlessly() {
    let mut harness = Harness::new_ui(|ui| {
        let mut website = ruxt::site::WebsiteView::default();
        let mut nav = NavigationState::default();
        website.ui(ui, &mut nav);
    });

    harness.run_steps(2);
    assert!(harness.ctx.globally_used_rect().height() > 300.0);
}

#[test]
fn test_workspace_manual_renders_headlessly() {
    let mut harness = Harness::new_ui(|ui| {
        let mut manual = ruxt::manual::RuxtManualWindow::default();
        manual.ui(ui);
    });

    harness.run();
    assert!(harness.ctx.globally_used_rect().height() > 100.0);
}

#[test]
fn test_workspace_window_manager_renders_headlessly() {
    let mut harness = Harness::new_ui(|ui| {
        let mut windows = ruxt::workspace::WindowManager::default();
        windows.ui(ui);
        assert!(windows.is_window_open("📖 Ruxt Framework Manual"));
        assert!(windows.is_window_open("About crorust.ruxt"));
        assert!(
            !windows.is_window_open("📁 Universal File & Media Showcase"),
            "Universal File & Media Showcase must NOT be open by default"
        );
    });

    harness.run();
}

#[test]
fn test_about_window_deploy_cta_requests_templates_navigation() {
    use egui_kittest::kittest::Queryable;
    use ruxt::View as _;
    use ruxt::content::{LinkDest, TemplateSlug};

    let mut harness = Harness::builder()
        .with_size(egui::vec2(600.0, 600.0))
        .build_ui(|ui| {
            let mut about = ruxt::workspace::views::About::default();
            about.ui(ui);
        });

    harness.run_steps(2);
    harness
        .get_by_label_contains("Deploy This Template")
        .click();
    harness.run_steps(1);

    let nav_req: Option<LinkDest> = harness.ctx.data_mut(|d| {
        d.remove_temp::<Option<LinkDest>>(egui::Id::new("ruxt_workspace_nav_request"))
            .flatten()
    });
    assert_eq!(
        nav_req,
        Some(LinkDest::Template(TemplateSlug::Showcase)),
        "Deploy CTA in About must request navigation to the Showcase template page"
    );
}

#[test]
fn test_workspace_mobile_rules() {
    let mut harness = Harness::builder()
        .with_size(egui::vec2(360.0, 640.0))
        .build_ui(|ui| {
            let mut windows = ruxt::workspace::WindowManager::default();
            windows.ui(ui);

            // On mobile screen (< 550px):
            // 1. Sidebar is closed
            assert!(
                !windows.sidebar_open(),
                "Sidebar must be closed on mobile entry"
            );

            // 2. ONLY the Ruxt Framework Manual is open
            assert!(
                windows.is_window_open("📖 Ruxt Framework Manual"),
                "Ruxt Framework Manual must be open"
            );
            assert!(
                !windows.is_window_open("About crorust.ruxt"),
                "About window must be closed on mobile"
            );
            assert!(
                !windows.is_window_open("📦 Widget Showcase"),
                "Widget Showcase must be closed on mobile"
            );
            assert!(
                !windows.is_window_open("📝 Markdown Editor"),
                "Markdown Editor must be closed on mobile"
            );
        });

    harness.run();
}

#[test]
fn test_website_view_desktop_no_horizontal_scroll() {
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1200.0, 800.0))
        .build_ui(|ui| {
            let mut website = ruxt::site::WebsiteView::default();
            let mut nav = NavigationState::default();
            let output = website.ui(ui, &mut nav);

            // On 1200px desktop, content fits well within viewport bounds (zero horizontal overflow)
            assert!(
                output.content_size.x <= 1200.0,
                "Desktop content width must not overflow viewport (1200px), got {}",
                output.content_size.x
            );
        });

    harness.run_steps(2);
}

#[test]
fn test_website_view_split_screen_desktop_no_horizontal_scroll() {
    let mut harness = Harness::builder()
        .with_size(egui::vec2(700.0, 800.0))
        .build_ui(|ui| {
            let mut website = ruxt::site::WebsiteView::default();
            let mut nav = NavigationState::default();
            let output = website.ui(ui, &mut nav);

            // On 700px split-screen, content must fit without horizontal overflow
            assert!(
                output.content_size.x <= 700.0,
                "Desktop split screen content width must not overflow 700px, got {}",
                output.content_size.x
            );
        });

    harness.run_steps(2);
}

#[test]
fn test_website_view_mobile_fluid_fits_viewport() {
    let measured_width = std::sync::Arc::new(std::sync::Mutex::new(0.0f32));
    let measured_width_clone = measured_width.clone();

    let mut harness = Harness::builder()
        .with_size(egui::vec2(360.0, 640.0))
        .build_ui(move |ui| {
            let mut website = ruxt::site::WebsiteView::default();
            let mut nav = NavigationState::default();
            let output = website.ui(ui, &mut nav);
            if let Ok(mut w) = measured_width_clone.lock() {
                *w = output.content_size.x;
            }
        });

    harness.run_steps(2);
    let width = *measured_width.lock().unwrap();
    assert!(
        width <= 360.0,
        "Mobile content width must fluidly fit within 360px viewport without overflow, got {width}"
    );
}

#[test]
fn test_multi_subscriber_file_delivery() {
    ruxt::platform::dialog::clear_picked_file();
    let file = ruxt::platform::dialog::PickedFile::new("test.png", vec![1, 2, 3, 4]);
    ruxt::platform::dialog::deliver_picked_file(file);

    let mut gen1 = 0;
    let mut gen2 = 0;

    let sub1 = ruxt::platform::dialog::poll_picked_file_subscriber(&mut gen1);
    let sub2 = ruxt::platform::dialog::poll_picked_file_subscriber(&mut gen2);

    assert!(
        sub1.is_some(),
        "Subscriber 1 must receive the delivered file"
    );
    assert!(
        sub2.is_some(),
        "Subscriber 2 must also receive the delivered file"
    );
    assert_eq!(sub1.unwrap().name, "test.png");
    assert_eq!(sub2.unwrap().name, "test.png");

    // Second poll without new file delivered must return None
    assert!(ruxt::platform::dialog::poll_picked_file_subscriber(&mut gen1).is_none());
    assert!(ruxt::platform::dialog::poll_picked_file_subscriber(&mut gen2).is_none());

    // Delivering a new file updates generation and is delivered to both subscribers
    let file2 = ruxt::platform::dialog::PickedFile::new("test2.png", vec![5, 6]);
    ruxt::platform::dialog::deliver_picked_file(file2);

    let sub1_next = ruxt::platform::dialog::poll_picked_file_subscriber(&mut gen1);
    let sub2_next = ruxt::platform::dialog::poll_picked_file_subscriber(&mut gen2);
    assert_eq!(sub1_next.unwrap().name, "test2.png");
    assert_eq!(sub2_next.unwrap().name, "test2.png");

    // Retained delivery across 3 distinct subscriber windows (Showcase, MediaViewer, Editor)
    ruxt::platform::dialog::clear_picked_file();
    let file3 = ruxt::platform::dialog::PickedFile::new("shared_doc.md", b"# Title".to_vec());
    ruxt::platform::dialog::deliver_picked_file(file3);

    let mut showcase_gen = 0;
    let mut media_viewer_gen = 0;
    let mut editor_gen = 0;

    let s1 = ruxt::platform::dialog::poll_picked_file_subscriber(&mut showcase_gen);
    assert!(s1.is_some());
    assert_eq!(s1.unwrap().name, "shared_doc.md");

    // Other subscribers receive the SAME file in the same or subsequent frame without starvation:
    let s2 = ruxt::platform::dialog::poll_picked_file_subscriber(&mut media_viewer_gen);
    let s3 = ruxt::platform::dialog::poll_picked_file_subscriber(&mut editor_gen);
    assert!(s2.is_some());
    assert!(s3.is_some());
    assert_eq!(s2.unwrap().name, "shared_doc.md");
    assert_eq!(s3.unwrap().name, "shared_doc.md");

    // All subscribers are now up-to-date; subsequent poll returns None:
    assert!(ruxt::platform::dialog::poll_picked_file_subscriber(&mut showcase_gen).is_none());
    assert!(ruxt::platform::dialog::poll_picked_file_subscriber(&mut media_viewer_gen).is_none());
    assert!(ruxt::platform::dialog::poll_picked_file_subscriber(&mut editor_gen).is_none());

    // Calling clear_picked_file() drops the file from static memory
    ruxt::platform::dialog::clear_picked_file();
    let mut gen_zero = 0;
    assert!(ruxt::platform::dialog::poll_picked_file_subscriber(&mut gen_zero).is_none());
}

#[test]
fn test_chapter_slug_deep_linking() {
    let mut nav = NavigationState::default();
    nav.apply_hash("#/docs/crorust/crates");
    assert_eq!(nav.mode, AppMode::Home);
    assert_eq!(nav.crorust_chapter, CrorustChapter::Crates);
    assert!(
        nav.pending_hash_sync,
        "Navigating to crorust chapter must trigger pending_hash_sync"
    );
    assert_eq!(nav.current_hash(), "#/docs/crorust/crates");

    // Headless render of WebsiteView should consume pending_hash_sync and apply vertical offset
    let mut website = ruxt::site::WebsiteView::default();
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1080.0, 800.0))
        .build_ui(|ui| {
            website.ui(ui, &mut nav);
        });
    harness.run_steps(1);
    drop(harness);
    assert!(
        !nav.pending_hash_sync,
        "WebsiteView::ui must consume pending_hash_sync"
    );

    nav.apply_hash("#/docs/ruxt/gpu-pipeline");
    assert_eq!(nav.mode, AppMode::Workspace);
    assert_eq!(
        nav.ruxt_chapter,
        ruxt::manual::chapter::RuxtTutorialChapter::GpuPipeline
    );
    assert_eq!(nav.current_hash(), "#/docs/ruxt/gpu-pipeline");
}

#[test]
fn test_workbench_adaptive_renders_headlessly() {
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1080.0, 800.0))
        .build_ui(|ui| {
            let mut workbench = ruxt::site::terminal::TerminalWorkbench::default();
            workbench.ui(ui);

            // Switch host and target
            workbench.host = ruxt::site::terminal::HostOS::Windows;
            workbench.target = ruxt::site::terminal::TargetPlatform::WindowsMsix;
            assert_eq!(workbench.target_triple(), "x86_64-pc-windows-msvc");

            // Switch tabs
            workbench.active_tab = ruxt::site::terminal::WorkbenchTab::CliCommands;
            workbench.ui(ui);
            workbench.active_tab = ruxt::site::terminal::WorkbenchTab::CiWorkflow;
            workbench.ui(ui);
            workbench.active_tab = ruxt::site::terminal::WorkbenchTab::ManifestToml;
            workbench.ui(ui);
            workbench.active_tab = ruxt::site::terminal::WorkbenchTab::PackagingSpec;
            workbench.ui(ui);
        });

    harness.run_steps(2);
}

#[test]
fn test_workbench_cli_commands_tab_and_dropdown() {
    assert_eq!(
        ruxt::site::views::commands::ALL_CLI_COMMANDS.len(),
        11,
        "Expected all 11 crorust CLI subcommands in the workbench dropdown"
    );

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1080.0, 800.0))
        .build_ui(|ui| {
            let mut workbench = ruxt::site::terminal::TerminalWorkbench::default();
            workbench.active_tab = ruxt::site::terminal::WorkbenchTab::CliCommands;
            for idx in 0..ruxt::site::views::commands::ALL_CLI_COMMANDS.len() {
                workbench.selected_command_idx = idx;
                workbench.ui(ui);
            }
        });

    harness.run_steps(2);

    // Also verify deep-linking #/docs/crorust/commands activates the CLI Commands tab
    let mut nav = NavigationState::default();
    nav.apply_hash("#/docs/crorust/commands");
    let mut website = ruxt::site::WebsiteView::default();
    let mut deep_harness = Harness::builder()
        .with_size(egui::vec2(1080.0, 800.0))
        .build_ui(|ui| {
            website.ui(ui, &mut nav);
        });
    deep_harness.run_steps(1);
    drop(deep_harness);
    assert_eq!(
        website.workbench.active_tab,
        ruxt::site::terminal::WorkbenchTab::CliCommands
    );
}

#[test]
fn test_workbench_mobile_touch_renders_headlessly() {
    let mut harness = Harness::builder()
        .with_size(egui::vec2(360.0, 640.0))
        .build_ui(|ui| {
            let mut workbench = ruxt::site::terminal::TerminalWorkbench::default();
            workbench.ui(ui);
            assert_eq!(workbench.host, ruxt::site::terminal::HostOS::Linux);
        });

    harness.run_steps(2);
}

#[test]
fn test_website_view_mobile_responsiveness_360px() {
    let mut harness = Harness::builder()
        .with_size(egui::vec2(360.0, 740.0))
        .build_ui(|ui| {
            let mut website = ruxt::site::WebsiteView::default();
            let mut nav = NavigationState::default();
            website.ui(ui, &mut nav);
        });

    harness.run_steps(2);
    assert!(harness.ctx.globally_used_rect().height() > 300.0);
}

#[test]
fn test_website_view_extra_narrow_320px() {
    let measured_width = std::sync::Arc::new(std::sync::Mutex::new(0.0f32));
    let measured_width_clone = measured_width.clone();

    let mut harness = Harness::builder()
        .with_size(egui::vec2(320.0, 568.0))
        .build_ui(move |ui| {
            let mut website = ruxt::site::WebsiteView::default();
            let mut nav = NavigationState::default();
            let output = website.ui(ui, &mut nav);
            if let Ok(mut w) = measured_width_clone.lock() {
                *w = output.content_size.x;
            }
        });

    harness.run_steps(2);
    assert!(harness.ctx.globally_used_rect().height() > 300.0);
    let width = *measured_width.lock().unwrap();
    assert!(
        width <= 320.0,
        "Narrow 320px content width must not overflow viewport, got {width}"
    );
}

#[test]
fn test_crates_explorer_mobile_touch_renders_headlessly() {
    let mut harness = Harness::builder()
        .with_size(egui::vec2(360.0, 640.0))
        .build_ui(|ui| {
            let mut crates_view = ruxt::site::views::crates::CratesExplorerView::default();
            let mut nav = NavigationState::default();
            crates_view.ui(ui, &mut nav);
        });

    harness.run();
    assert!(harness.ctx.globally_used_rect().height() > 100.0);
}

#[test]
fn test_crates_explorer_unified_card_responsive_breakpoints() {
    for width in [360.0f32, 700.0, 1080.0] {
        let measured_w = std::sync::Arc::new(std::sync::Mutex::new(0.0f32));
        let measured_w_ref = measured_w.clone();
        let fonts_installed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fonts_ref = fonts_installed.clone();

        let mut harness = Harness::builder()
            .with_size(egui::vec2(width, 900.0))
            .build_ui(move |ui| {
                if !fonts_ref.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    ruxt::ui::fonts::install_fonts(ui.ctx());
                }
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                let mut crates_view = ruxt::site::views::crates::CratesExplorerView::default();
                let mut nav = NavigationState::default();
                let out = egui::ScrollArea::vertical()
                    .id_salt(("crates_unified", width as u32))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        crates_view.ui(ui, &mut nav);
                    });
                *measured_w_ref.lock().unwrap() = out.content_size.x;
            });

        harness.run_steps(2);
        let content_w = *measured_w.lock().unwrap();
        assert!(
            content_w <= width + 1.0,
            "CratesExplorerView at {width}px overflowed horizontally: {content_w}"
        );
    }
}

#[test]
fn test_responsive_scroll_strip_primitive() {
    let mut harness = Harness::builder()
        .with_size(egui::vec2(320.0, 400.0))
        .build_ui(|ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);

            let result = ruxt::ui::responsive_scroll_strip(ui, "test_strip", |ui| {
                assert_eq!(ui.style().wrap_mode, Some(egui::TextWrapMode::Extend));
                for i in 0..10 {
                    let _ = ui.button(format!("Very Long Horizontal Button Label #{i}"));
                }
                42
            });

            assert_eq!(result, 42);
        });

    harness.run();
}

#[test]
fn test_all_ui_icons_resolve_non_zero_glyph_and_non_zero_advance() {
    let checked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let checked_ref = checked.clone();

    let mut harness = Harness::builder()
        .with_size(egui::vec2(800.0, 600.0))
        .build_ui(move |ui| {
            // `ctx.set_fonts` takes effect on the next pass, so install on pass 0 and assert on pass >= 1.
            if !checked_ref.swap(true, std::sync::atomic::Ordering::SeqCst) {
                ruxt::ui::fonts::install_fonts(ui.ctx());
                return;
            }
            let mut missing = Vec::new();
            for icon in ruxt::ui::icons::UiIcon::ALL {
                let ch = icon.glyph();
                let icon_font = egui::FontId::new(
                    14.0,
                    egui::FontFamily::Name(ruxt::ui::fonts::ICON_FONT_FAMILY.into()),
                );
                let prop_font = egui::FontId::proportional(14.0);
                let icon_w = ui.fonts_mut(|f| f.glyph_width(&icon_font, ch));
                let prop_w = ui.fonts_mut(|f| f.glyph_width(&prop_font, ch));
                if icon_w <= 0.0 || prop_w <= 0.0 {
                    missing.push((*icon, ch, icon_w, prop_w));
                }
            }
            assert!(
                missing.is_empty(),
                "UiIcon variants failed to resolve in Phosphor.ttf: {missing:?}"
            );
        });
    harness.run_steps(2);
    assert!(checked.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn test_website_view_fits_all_responsive_breakpoints_without_overflow() {
    for (label, width, height) in [
        ("extra_narrow_mobile", 320.0, 568.0),
        ("mobile", 375.0, 812.0),
        ("tablet_split", 680.0, 800.0),
        ("tablet_landscape", 900.0, 800.0),
        ("desktop", 1280.0, 800.0),
        ("widescreen", 1440.0, 900.0),
    ] {
        let measured_w = std::sync::Arc::new(std::sync::Mutex::new(0.0f32));
        let measured_w_ref = measured_w.clone();
        let fonts_installed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fonts_ref = fonts_installed.clone();

        let mut harness = Harness::builder()
            .with_size(egui::vec2(width, height))
            .build_ui(move |ui| {
                if !fonts_ref.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    ruxt::ui::fonts::install_fonts(ui.ctx());
                }
                let mut website = ruxt::site::WebsiteView::default();
                let mut nav = NavigationState::default();
                let out = website.ui(ui, &mut nav);
                *measured_w_ref.lock().unwrap() = out.content_size.x;
            });
        harness.run_steps(2);
        let content_w = *measured_w.lock().unwrap();
        assert!(
            content_w <= width + 1.0,
            "{label} ({width}px) overflowed horizontally: content_size.x = {content_w}"
        );
    }
}

#[test]
fn test_all_dual_projected_native_routes_render_headlessly() {
    use ruxt::content::{ArticleSlug, TemplateSlug};
    use ruxt::navigation::{ArticleRoute, TemplateRoute};

    for width in [360.0f32, 768.0, 1200.0] {
        let mut step_idx = 0usize;
        let mut harness = Harness::builder()
            .with_size(egui::vec2(width, 800.0))
            .build_ui(move |ui| {
                if step_idx == 16 {
                    ui.ctx().set_visuals(egui::Visuals::light());
                } else {
                    ui.ctx().set_visuals(egui::Visuals::dark());
                }

                let out = match step_idx {
                    0 => {
                        let mut nav = NavigationState {
                            mode: AppMode::Templates,
                            template_route: TemplateRoute::Hub,
                            pending_hash_sync: true,
                            ..Default::default()
                        };
                        ruxt::site::views::render_templates_mode(ui, &mut nav)
                    }
                    1..=7 => {
                        let slug = TemplateSlug::ALL[step_idx - 1];
                        let mut nav = NavigationState {
                            mode: AppMode::Templates,
                            template_route: TemplateRoute::Detail(slug),
                            pending_hash_sync: true,
                            ..Default::default()
                        };
                        ruxt::site::views::render_templates_mode(ui, &mut nav)
                    }
                    8 => {
                        let mut nav = NavigationState {
                            mode: AppMode::Articles,
                            article_route: ArticleRoute::Hub,
                            pending_hash_sync: true,
                            ..Default::default()
                        };
                        ruxt::site::views::render_articles_mode(ui, &mut nav)
                    }
                    9..=13 => {
                        let slug = ArticleSlug::ALL[step_idx - 9];
                        let mut nav = NavigationState {
                            mode: AppMode::Articles,
                            article_route: ArticleRoute::Detail(slug),
                            pending_hash_sync: true,
                            ..Default::default()
                        };
                        ruxt::site::views::render_articles_mode(ui, &mut nav)
                    }
                    14 => {
                        let mut nav = NavigationState {
                            mode: AppMode::ExistingProject,
                            pending_hash_sync: true,
                            ..Default::default()
                        };
                        ruxt::site::views::render_existing_project_mode(ui, &mut nav)
                    }
                    _ => {
                        let mut nav = NavigationState {
                            mode: AppMode::Platforms,
                            pending_hash_sync: true,
                            ..Default::default()
                        };
                        ruxt::site::views::render_platforms_mode(ui, &mut nav)
                    }
                };

                assert!(
                    out.content_size.x <= width + 1.0,
                    "Route step {step_idx} overflowed at {width}px: {}",
                    out.content_size.x
                );
                step_idx += 1;
            });

        harness.run_steps(17);
    }
}

#[test]
fn test_hero_quickstart_terminal_tabs_and_clean_copy_payloads() {
    use ruxt::site::hero::{HeroInstallTab, render_hero};

    // 1. Verify every tab's clipboard payload is clean shell syntax (no `$ ` prefix or `#` comments)
    for &tab in HeroInstallTab::ALL {
        let payload = tab.clipboard_payload();
        assert!(!payload.is_empty());
        assert!(!tab.display_lines().is_empty());
        for line in payload.lines() {
            assert!(
                !line.trim_start().starts_with('$'),
                "Clipboard payload for {tab:?} must not include `$ ` prompt: {line}"
            );
            assert!(
                !line.contains('#'),
                "Clipboard payload for {tab:?} must not include inline comments: {line}"
            );
        }
    }

    // 2. Verify headless rendering across all tabs and themes at mobile (360px) and desktop (1080px)
    for width in [360.0f32, 1080.0] {
        for &tab in HeroInstallTab::ALL {
            let mut harness = Harness::builder()
                .with_size(egui::vec2(width, 600.0))
                .build_ui(move |ui| {
                    ruxt::ui::fonts::ensure_fonts_installed(ui.ctx());
                    ui.data_mut(|d| {
                        d.insert_temp(egui::Id::new("hero_quickstart_active_tab"), tab);
                    });
                    let mut nav = NavigationState::default();
                    render_hero(ui, &mut nav);
                });
            harness.run_steps(2);
            assert!(harness.ctx.globally_used_rect().height() > 120.0);
        }
    }
}

#[test]
fn test_hero_target_matrix_syncs_quickstart_and_workbench() {
    use ruxt::site::hero::{HeroInstallTab, render_hero_with_target};
    use ruxt::site::terminal::TargetPlatform;

    let all_targets = [
        TargetPlatform::AndroidApk,
        TargetPlatform::IosApp,
        TargetPlatform::MacOsDmg,
        TargetPlatform::WindowsMsix,
        TargetPlatform::LinuxAppImage,
        TargetPlatform::WebAssembly,
    ];

    for target in all_targets {
        let qs_payload = HeroInstallTab::Quickstart.clipboard_payload_for_target(target);
        assert!(
            qs_payload.contains("crorust i --fix\n")
                && qs_payload.contains("crorust i --fix --platform "),
            "Quickstart payload for {target:?} must include both all-platform and target-specific provisioning commands"
        );
        for line in qs_payload.lines() {
            assert!(!line.trim_start().starts_with('$'));
            assert!(!line.contains('#'));
        }

        let existing_payload = HeroInstallTab::ExistingCrate.clipboard_payload_for_target(target);
        assert!(
            existing_payload.contains("crorust i --fix\n")
                && existing_payload.contains("crorust i --fix --platform ")
                && existing_payload.contains("crorust build -p "),
            "ExistingCrate payload for {target:?} must sync with selected target and include all-platform provisioning"
        );
        for line in existing_payload.lines() {
            assert!(!line.trim_start().starts_with('$'));
            assert!(!line.contains('#'));
        }

        for tab in [HeroInstallTab::CargoInstall, HeroInstallTab::GitInstall] {
            let install_payload = tab.clipboard_payload_for_target(target);
            assert!(
                install_payload.contains("crorust i") && !install_payload.contains("doctor"),
                "{tab:?} payload must use `crorust i` instead of `crorust doctor`"
            );
        }

        let mut harness = Harness::builder()
            .with_size(egui::vec2(1080.0, 640.0))
            .build_ui(move |ui| {
                ruxt::ui::fonts::ensure_fonts_installed(ui.ctx());
                let mut nav = NavigationState::default();
                let mut active = target;
                render_hero_with_target(ui, &mut nav, &mut active);
            });
        harness.run_steps(2);
    }
}

#[test]
fn test_full_viewport_canvas_bg_pointer_and_ripple_physics() {
    use ruxt::site::canvas_bg::CanvasBgState;

    let mut state = CanvasBgState::default();
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_ui(move |ui| {
            let rect = ui.max_rect();
            state.paint_full_viewport(ui, rect, 140.0);
        });
    harness.hover_at(egui::pos2(420.0, 260.0));
    harness.run_steps(3);
}

#[test]
fn test_shared_canvas_bg_renders_across_all_non_workspace_modes() {
    use ruxt::content::{ArticleSlug, TemplateSlug};
    use ruxt::navigation::{ArticleRoute, TemplateRoute};

    let modes = [
        NavigationState {
            mode: AppMode::Home,
            ..Default::default()
        },
        NavigationState {
            mode: AppMode::Templates,
            template_route: TemplateRoute::Hub,
            ..Default::default()
        },
        NavigationState {
            mode: AppMode::Templates,
            template_route: TemplateRoute::Detail(TemplateSlug::Bevy),
            ..Default::default()
        },
        NavigationState {
            mode: AppMode::Articles,
            article_route: ArticleRoute::Hub,
            ..Default::default()
        },
        NavigationState {
            mode: AppMode::Articles,
            article_route: ArticleRoute::Detail(ArticleSlug::PureRustPackagingDeepDive),
            ..Default::default()
        },
        NavigationState {
            mode: AppMode::ExistingProject,
            ..Default::default()
        },
        NavigationState {
            mode: AppMode::Platforms,
            ..Default::default()
        },
    ];

    let mut website = ruxt::site::WebsiteView::default();
    let mut step = 0usize;
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1080.0, 760.0))
        .build_ui(|ui| {
            let mut nav = modes[step % modes.len()].clone();
            let out = website.render_site_mode(ui, &mut nav);
            assert!(
                out.content_size.x <= 1081.0,
                "Mode {:?} overflowed horizontally: {}",
                nav.mode,
                out.content_size.x
            );
            step += 1;
        });

    harness.hover_at(egui::pos2(380.0, 240.0));
    harness.run_steps(modes.len());
    drop(harness);

    assert!(
        website.canvas_bg.smooth_pointer.is_some(),
        "Shared CanvasBgState must track pointer smoothly across all non-Workspace site pages"
    );
}

#[test]
fn test_premium_topbar_crow_emblem_and_report_help_action() {
    assert_eq!(
        ruxt::RuxtApp::GITHUB_ISSUES_URL,
        "https://github.com/adi1ahmad/crorust/issues"
    );

    let svg_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/ruxt-logo.svg");
    assert!(
        svg_path.is_file(),
        "assets/ruxt-logo.svg must remain present for Workspace & fun inverted pigeon toggle"
    );

    for dark in [true, false] {
        let mut harness = Harness::builder()
            .with_size(egui::vec2(320.0, 120.0))
            .build_ui(move |ui| {
                ui.ctx().set_visuals(if dark {
                    egui::Visuals::dark()
                } else {
                    egui::Visuals::light()
                });
                let resp = ruxt::ui::render_crow_emblem(ui, 20.0, true);
                assert_eq!(resp.rect.width(), 20.0);
                assert_eq!(resp.rect.height(), 20.0);
            });
        harness.run_steps(2);
    }
}
