fn main() {
    println!("cargo:rerun-if-changed=ui/app.slint");
    println!("cargo:rerun-if-changed=assets/icon.png");
    slint_build::compile("ui/app.slint").expect("Failed to compile Slint UI definition");
}
