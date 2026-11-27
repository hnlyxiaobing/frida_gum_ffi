# hnlyxiaobing/frida_gum_ffi

为 Frida Gum 提供进程内插桩的最小 MoonBit FFI 面。默认构建使用桌面 stub；真实后端依赖仓库外 devkit 并显式 opt-in，WSL2 冒烟已完成，Android/设备验证尚未完成。

本包是独立发布单元。完整说明（能力边界、公开 API、依赖、验证、风险与未决）见本仓库 `README.md`；公开签名以 `pkg.generated.mbti` 为准。

许可：Apache-2.0。
