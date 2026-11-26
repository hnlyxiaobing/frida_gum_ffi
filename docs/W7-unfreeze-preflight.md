# W7 解冻前置飞行检查（M7-1 裁决 + M7-2 计划）

> 建立：**2026-11-26** ｜ 状态：**M7-1 已由用户裁决通过（承担合规责任），选型 C，红线解锁，进入 M7-2**
> 关联：`2026-11-16-gated-instrumentation-dev-plan.md` §3 硬约束 4/5、§4 W7；`2026-11-16-test-system-design.md` §5 F-D 红线、§10 L3/R runner；`CHANGELOG.md`。
> 本文件是 W7 解冻的**决策留痕与执行计划**，不是法律意见；G1 兼容性标注一律为 `[推断]`。

---

## 1. M7-1 裁决记录（合规决策留痕）

W7 解冻的唯一合法入口是 M7-1「法务终裁书面结论」（开发文档 §4 W7）。**未取得 M7-1 前，硬约束 4 禁止获取与落盘任何真实 frida-gum devkit/源码包**，M7-2/3/4 全部不能启动。

**2026-11-26 用户裁决**（项目负责人承担合规责任）：

| 项 | 裁决 |
|---|---|
| M7-1 法务状态 | 用户作为项目负责人承担合规责任，**授权解锁红线**，进入 M7-2（知悉 wxWindows 3.1 + 15 组件含 LGPL-2.1×5、GPL-2 隐患的风险） |
| 选型 | **C：frida-gum devkit 完整路线**（桌面 Linux/Windows + Android arm64） |
| G2 替代路线 | 不采纳 B（ShadowHook 仅 Android 且缺 listener 语义）；G2 评估材料留存备查 |
| 止损 | M7-2 链接失败 → 回 stub，门禁信号不变；真实结论永不进入 `moon test` 通过计数 |

> 本裁决是用户本人的合规责任承担声明，替代外部法务终裁。若后续取得正式法律意见与本裁决冲突，以法律意见为准并重新评估。

---

## 2. G1 事实层（已恢复，来源可复现）

开发文档 §4 曾记述 G1 清单「随删除丢失」（B11）。**实际 git 历史完整保留**：`git show e08affb^:docs/LICENSE-AUDIT-G1.md` 可恢复 15/15 组件许可清单（URL + 摘录 + 访问日期 2026-11-09 齐备，钉定 revision），`git show e08affb^:docs/G2-ALTERNATIVES-EVAL.md` 可恢复替代库评估。本轮解冻以该恢复内容为 M7-1 输入，不重新联网抓取。

**许可家族分布（钉定 revision，`[仅据文档]`）**：

| 家族 | 数量 | 组件 |
|---|---|---|
| 宽松（BSD/MIT/zlib/Apache-2.0/0BSD/PD） | 10 | capstone / libffi / libunwind / minizip-ng / openssl / quickjs / sqlite / v8 / xz(liblzma) / libdwarf 的 BSD 部分 |
| 弱 copyleft（LGPL-2.1 系 / Library GPL v2） | 5 | glib / glib-networking / json-glib / tinycc / libsoup |
| 强 copyleft 隐患 | 1 | libdwarf 树内 dwarfdump/ = GPL-2（须确认 devkit 只链 libdwarf 库本体） |

**关键风险（法律解读均 `[推断]`，不构成合规结论）**：
1. LGPL §6 静态链接义务（glib 等 5 个）是最重义务项，与 wxWindows 例外第 2 条并行适用、互不替代；例外第 3 条明示「拷入本库的 GPL / Library GPL 代码不受例外覆盖」。
2. libdwarf 的 dwarfdump/（GPL-2）若编入 `libfrida-gum.a` → 纯 copyleft 传染，闭源静态分发不可行；**须在 devkit 实物核对时确认只链 libdwarf 库**（M7-2/Q12）。
3. devkit 实际编入子集未知（15 个 wrap 是构建依赖全集）；`libfrida-gum.a` 编入哪些（尤其 v8/quickjs/tinycc 等 GumJS/运行时组件）须按 devkit 实物核对（Q12）。

完整 15 组件逐项清单（含证据 URL 与摘录）：`git show e08affb^:docs/LICENSE-AUDIT-G1.md`。

---

## 3. G2 选型结论（为何选 C）

G2 评估（`git show e08affb^:docs/G2-ALTERNATIVES-EVAL.md`）对比了 ShadowHook / ByteHook / xHook / Dobby 与 frida-gum：

- 四个替代均是「用户写类型化 proxy 函数」模型，**没有** `GumInvocationListener` 等价物（通用 enter/leave + args/retval/depth）——复刻 `InvocationContext` 需自研 ABI trampoline/寄存器提取层，把胶水成本从「转发」推到「trampoline 编译器」级别。
- ShadowHook/ByteHook 仅 Android；本库目标含桌面 Linux x86-64（开发/测试主场）。仅 Dobby 平台面够，但 listener 语义缺口同样存在。
- 选型 C 保留 frida-gum 原生的 Interceptor + InvocationContext + get_depth 语义，本库接口（已冻结的 mbti）与契约面不变；真实后端是新增实现分支，不改旧契约（防火墙）。

---

## 4. M7-2 devkit 链接冒烟计划（x86-64 Linux，WSL2 Ubuntu）

**目标**：把 stub 同构契约接到真实 frida-gum devkit，取得 init/close 真实句柄；验证链接通过、运行时能初始化。止损：链接失败 → 回 stub，门禁信号不变。

### 4.1 devkit 元数据（钉定）

| 项 | 值 |
|---|---|
| 版本 | frida-gum **17.27.6**（发布 2026-11-25，最新稳定非 pre-release） |
| 资产 | `frida-gum-devkit-17.27.6-linux-x86_64.tar.xz`（glibc，12.8 MB） |
| 下载 URL | `https://github.com/frida/frida/releases/download/17.27.6/frida-gum-devkit-17.27.6-linux-x86_64.tar.xz` |
| SHA-256 | 下载后 `sha256sum` 自算并登记（release 无附属校验文件）；**哈希不符则拒绝执行** |
| musl 变体 | `frida-gum-devkit-17.27.6-linux-x86_64-musl.tar.xz`（仅 Alpine 等 musl 环境备用） |

### 4.2 仓库外落盘与登记（红线纪律）

- devkit 解压到**仓库外**路径，例如 `~/frida-devkit/17.27.6/`（WSL 内）；**绝不入库**（`_build/` 已 gitignore，devkit 路径在项目外双重保险）。
- 登记内容写入本文件 §4.4（下载后补）：绝对路径、SHA-256、解压后 `lib/` 与 `include/` 清单、`libfrida-gum.a` 大小。
- 真实链接/冒烟的**结论**只在本文件与 CHANGELOG 登记，不进入 `moon test` 通过计数；对应测试用例保持 `#skip`（L3/R runner 纪律）。

### 4.3 环境（WSL2 Ubuntu x86-64）

本机 WSL2 Ubuntu（`Linux ... x86_64 GNU/Linux`）可用，但 `gcc`/`moon` 未预装。M7-2 前准备：
- `sudo apt update && sudo apt install -y build-essential`（gcc/make）
- 安装 moon 工具链（与仓库 ci.yml 同口径：显式安装 latest）
- 验证 `gcc --version`、`moon version`、`uname -m` = x86_64

### 4.4 链接步骤（执行时填写）

> 以下为计划，M7-2 执行时按实际结果补全。链接失败则触发止损（回 stub，不改门禁信号）。

1. 下载 devkit 到仓库外 → `sha256sum` 核对登记。
2. 解压，确认 `include/frida-gum.h` 与 `lib/libfrida-gum.a`（或 `.so`）存在。
3. 摸清 MoonBit `moon.pkg` 的 `link` 语法（`link.native` / `options(link: {...})`），配置 devkit 的 include 路径与静态库。
4. 新建真实后端 C 文件（如 `real/mb_gum_real.c`），实现 `extern "C"` 声明的 `mb_gum_*` 符号集，内部调用 devkit API（`gum_init_embedded` / `gum_deinit_embedded` / `gum_interceptor_obtain` 等）；与 stub **符号同名**，通过构建配置切换后端。
5. 冒烟：构建一个最小 MoonBit 可执行，调用 `Gum::init()` / `Gum::close()`，拿到非空真实句柄、退出码 0；失败则排查链接并止损。
6. 登记：SHA-256、句柄实测、结论（成功/失败+原因）。

### 4.5 止损纪律

- 链接失败 / devkit API 不匹配 → **回 stub**（`moon.pkg` 恢复 `native-stub` 指向 stub），门禁信号测试不变，旧 21 个用例零改动全绿。
- 真实后端是**新增实现分支**，不修改 `frida_gum_ffi.mbt` 的 `extern` 签名与 `gum.mbt` 的契约逻辑（API 冻结防火墙）。
- 真实结论一律标 `[仍需实测]` 或 R runner 登记，不写成「已通过」。

---

## 5. 红线纪律（解冻后仍常驻）

1. **devkit 不入库**：仅仓库外路径 + SHA-256 登记；`.gitignore` 与 CI 不引入任何真实二进制。
2. **真实结论不进通过计数**：L3 oracle / R runner 结果保持 `#skip` + 原因，`moon test` 通过计数只含 stub 世界用例。
3. **stub 路径零改动**：真实后端是新增分支；旧 21 个用例在任何里程碑后必须仍全绿（回归防火墙）。
4. **五门禁全绿才可合入**：每个里程碑独立提交、独立过 check/build/test/fmt/info+快照。

---

## 6. 后续里程碑

| 里程碑 | 内容 | 环境 | 状态 |
|---|---|---|---|
| M7-1 | 法务/用户终裁 | — | ✅ 用户裁决通过（2026-11-26） |
| M7-2 | devkit 链接冒烟（init/close 真实句柄） | WSL2 Ubuntu x86-64 | 🔄 进行中 |
| M7-3 | 真实 hook + E1 真实被钩线程验证（补 B23 POSIX 缺口） | WSL2 Ubuntu x86-64 | ⏳ 待 M7-2 |
| M7-4 | Android arm64 真实 hook（仓库外样本 + SHA-256 + SKIPPED） | Android arm64 设备/模拟器 | ⏳ 待评估环境 |
