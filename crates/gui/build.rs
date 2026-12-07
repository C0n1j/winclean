fn main() {
    #[cfg(target_os = "windows")]
    {
        let icon_path = "../../assets/icon.ico";
        println!("cargo:rerun-if-changed={icon_path}");

        let mut res = winresource::WindowsResource::new();
        res.set_icon(icon_path);
        if let Err(err) = res.compile() {
            panic!("failed to embed Windows icon resource: {err}");
        }
    }
}
