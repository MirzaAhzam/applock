//! Build script embedding the `AppLock` Windows application icon resource.

#[path = "../../assets/icon/embed_icon.rs"]
mod embed_icon;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    embed_icon::embed_app_icon()
}
