use criterion::{criterion_group, criterion_main, Criterion};
use crorust_android::ResourceTreeIr;
use std::hint::black_box;
use std::path::PathBuf;

fn create_synthetic_res_tree(root: &std::path::Path, dir_count: usize) -> Vec<(String, PathBuf)> {
    let mut pkg_res_dirs = Vec::with_capacity(dir_count);
    for i in 0..dir_count {
        let pkg = format!("com.example.lib{i}");
        let res_dir = root.join(format!("lib{i}")).join("res");
        let values_dir = res_dir.join("values");
        let values_es_dir = res_dir.join("values-es");
        let drawable_dir = res_dir.join("drawable-xhdpi");
        let layout_dir = res_dir.join("layout");
        std::fs::create_dir_all(&values_dir).unwrap();
        std::fs::create_dir_all(&values_es_dir).unwrap();
        std::fs::create_dir_all(&drawable_dir).unwrap();
        std::fs::create_dir_all(&layout_dir).unwrap();

        let strings_xml = format!(
            r#"<resources>
    <string name="lib_{i}_title">Library {i}</string>
    <string name="lib_{i}_subtitle">Subtitle {i}</string>
    <color name="lib_{i}_accent">#FF336699</color>
</resources>"#
        );
        std::fs::write(values_dir.join("strings.xml"), &strings_xml).unwrap();
        std::fs::write(
            values_es_dir.join("strings.xml"),
            format!(r#"<resources><string name="lib_{i}_title">Libreria {i}</string></resources>"#),
        )
        .unwrap();
        std::fs::write(
            drawable_dir.join(format!("ic_lib_{i}.png")),
            b"\x89PNG\r\n\x1a\n",
        )
        .unwrap();
        std::fs::write(
            layout_dir.join(format!("view_lib_{i}.xml")),
            b"<LinearLayout xmlns:android=\"http://schemas.android.com/apk/res/android\"/>",
        )
        .unwrap();

        pkg_res_dirs.push((pkg, res_dir));
    }
    pkg_res_dirs
}

fn bench_resource_tree_ir(c: &mut Criterion) {
    let temp = tempfile::tempdir().unwrap();
    let pkg_res_dirs = create_synthetic_res_tree(temp.path(), 16);

    c.bench_function("android_resource_tree_ir_16_aars", |b| {
        b.iter(|| {
            let tree = ResourceTreeIr::collect_pkg_res_dirs(black_box(&pkg_res_dirs)).unwrap();
            let ir = tree.to_resource_table_ir().unwrap();
            black_box((tree.file_resources.len(), ir.entries.len()));
        });
    });
}

criterion_group!(benches, bench_resource_tree_ir);
criterion_main!(benches);
