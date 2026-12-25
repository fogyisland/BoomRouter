//! 构建脚本：把应用图标嵌入 exe 资源（Explorer 文件图标 / 任务栏默认图标）。
//!
//! windows-gnu 目标通过 windres 编译 .rc；windres 缺失时直接报错中止，
//! 不静默跳过（图标缺失会退化为系统默认白色窗口图标）。

fn main() {
    // 仅对 Windows 目标生效；交叉编译其它平台时无需资源。
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let icon = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/br-icon.ico");
    let mut resource = winresource::WindowsResource::new();
    resource.set_icon(icon);
    if let Err(error) = resource.compile() {
        panic!("嵌入图标资源失败（需要 windres，Windows GNU 工具链）: {error}");
    }
}
