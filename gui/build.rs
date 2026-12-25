fn main() {
    let mut config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations("lang")
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    // The tests of the window look for its elements. A release has no use for their names.
    if std::env::var("PROFILE").is_ok_and(|profile| profile == "debug") {
        config = config.with_debug_info(true);
    }
    if let Err(error) = slint_build::compile_with_config("ui/app.slint", config) {
        panic!("{error}");
    }
    println!("cargo:rerun-if-changed=lang");
}
