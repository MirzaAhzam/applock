//! Build script compiling the Slint Manager UI and embedding the Windows app icon.

#[path = "../../assets/icon/embed_icon.rs"]
mod embed_icon;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    slint_build::compile("../../ui/manager/manager.slint")?;
    embed_icon::embed_app_icon()
}
