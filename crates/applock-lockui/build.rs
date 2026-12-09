//! Build script compiling the Slint lock screen UI and embedding a slim Windows icon resource.

#[path = "../../assets/icon/embed_icon.rs"]
mod embed_icon;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    slint_build::compile("../../ui/lockui/lock.slint")?;
    embed_icon::generate_icon_catalog(false)?;
    embed_icon::embed_compact_app_icon()
}
