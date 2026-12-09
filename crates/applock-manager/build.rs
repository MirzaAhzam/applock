//! Build script compiling the Slint Manager UI, embedding the Windows app icon, and generating the icon catalog.

#[path = "../../assets/icon/embed_icon.rs"]
mod embed_icon;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    slint_build::compile("../../ui/manager/manager.slint")?;
    embed_icon::generate_icon_catalog(true)?;
    embed_icon::embed_app_icon()
}
