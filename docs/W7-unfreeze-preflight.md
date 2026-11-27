# W7 解冻前置飞行检查（M7-1 裁决 + M7-2 计划）

> 建立：**2026-11-26** ｜ 状态：**M7-1 用户裁决通过（选型 C，红线解锁）；M7-2 冒烟成功（moon 链接 devkit + init/close 真实句柄，止损未触发）；M7-3 真实 hook + E1 跨线程验证成功（B23 POSIX 缺口填补，止损未触发）；W7 技术债收尾（共享 marshal 提取 + region_at 真实化）已完成；M7-4 标记为环境阻塞（本机无 adb/NDK/模拟器，2026-11-26 探测确认），待设备/NDK 就绪后启动**
> 关联：`2026-11-16-gated-instrumentation-dev-plan.md` §1 硬约束 4/5、§5 W7；`2026-11-16-test-system-design.md` §3 F-D 红线、§5 L3/R runner；`CHANGELOG.md`。
> 本文件是 W7 解冻的**决策留痕与执行计划**，不是法律意见；G1 兼容性标注一律为 `[推断]`。

---

## 1. M7-1 裁决记录（合规决策留痕）

W7 解冻的合规入口是 M7-1「合规裁决记录」（开发文档 §5 W7）。**未取得 M7-1 用户授权或正式法务意见前，硬约束 4 禁止获取与落盘任何真实 frida-gum devkit/源码包**，M7-2/3/4 全部不能启动。2026-11-26 已取得用户授权；该授权不是正式法务意见，G1 不据此标记闭环。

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

开发文档 §0 B11 曾记述 G1 清单「随删除丢失」。**实际 git 历史完整保留**：`git show e08affb^:docs/LICENSE-AUDIT-G1.md` 可恢复 15/15 组件许可清单（URL + 摘录 + 访问日期 2026-11-09 齐备，钉定 revision），`git show e08affb^:docs/G2-ALTERNATIVES-EVAL.md` 可恢复替代库评估。本轮解冻以该恢复内容为 M7-1 输入，不重新联网抓取。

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
| SHA-256 | `bc03338a2cd34fb33422174a0de1166ab6a108417c0815a7cee20fcf5b332722`（2026-11-26 WSL 实算；与 GitHub API 报 size=12817388 字节交叉验证一致；release 无附属校验文件） |
| musl 变体 | `frida-gum-devkit-17.27.6-linux-x86_64-musl.tar.xz`（仅 Alpine 等 musl 环境备用） |

### 4.2 仓库外落盘与登记（红线纪律）

- devkit 解压到**仓库外**路径，例如 `~/frida-devkit/17.27.6/`（WSL 内）；**绝不入库**（`_build/` 已 gitignore，devkit 路径在项目外双重保险）。
- 登记内容已写入本文件 §4.4：落盘路径 `/home/hnlyh/frida-devkit/17.27.6/`（WSL 内，仓库外）、SHA-256、解压清单。
- 真实链接/冒烟的**结论**只在本文件与 CHANGELOG 登记，不进入 `moon test` 通过计数；L3/R 自动化 runner 当前未实现，源码无 `#skip` 占位用例，不得写成显式 SKIPPED。

### 4.3 环境（WSL2 Ubuntu x86-64）

本机 WSL2 Ubuntu（`Linux Bing 6.18.33.2-microsoft-standard-WSL2 x86_64`，默认用户 `hnlyh`，`systemd=true`）可用。
- ✅ moon 工具链已装（2026-11-26，与 ci.yml 同口径 latest）：`moon 0.1.20261119 / moonc v0.10.22+124d61d05`，位于 `~/.moon/bin`（与 Windows 侧 v0.10.22 一致）。
- ⏳ **gcc 待装（阻塞）**：WSL 内无任何 C 编译器（`gcc`/`cc`/`clang` 全无），`apt-get` 可用但 `sudo` 需密码（agent 无法自动输入）→ 需用户手动执行 `sudo apt update && sudo apt install -y build-essential`。
- 注意：WSL 启动时 `$HOME` 被污染为 Windows 路径（`C:Usershnlyh`），执行 moon/构建前须 `export HOME=/home/hnlyh` 修正。

### 4.4 链接步骤（执行时填写）

> 以下为计划，M7-2 执行时按实际结果补全。链接失败则触发止损（回 stub，不改门禁信号）。

1. ✅ 下载 devkit 到 `/home/hnlyh/frida-devkit/17.27.6/` → `sha256sum` 核对：`bc03338a…`（见 §4.1），与 GitHub 报 size=12817388 交叉一致。
2. ✅ 解压（`tar -xf`）：结构扁平——`frida-gum.h`（头文件）+ `libfrida-gum.a`（静态库）+ `frida-gum-example.c`（官方示例，金标准）。无独立 include/lib 子目录。
3. ✅ 摸清 `moon.pkg` link 语法：据 `pkg.schema.json`（moon 仓库）的 `NativeLinkConfig`，字段为 `cc` / `cc-flags` / **`cc-link-flags`**（主可执行文件链接器 flags，传 `-L… -lfrida-gum -lm …`）/ `stub-cc` / **`stub-cc-flags`**（stub 编译 flags，传 `-I…`）。配置形如 `options(link: { "native": { "cc-link-flags": "…", "stub-cc-flags": "-I<devkit>" } })`。官方 example.c 给出链接库全集：`-lfrida-gum -lm -lresolv -latomic -ldl -lrt -pthread`；`gum_make_call_listener(on_enter,on_leave,data,destroy)` 已封装 GObject vtable，无需自研胶水。
4. ✅ 新建真实后端 C（`real/mb_gum_real.c`，已提交 `fd0112d`）：18 个生产符号，init/close/interceptor/transaction 走真实 devkit，其余 14 个返回契约错误码满足链接；与 stub 符号同名，默认 `moon.pkg` 仍指向 stub（real 不参与默认编译）。
5. ✅ 冒烟（WSL 沙箱 `~/frida_m72`，副本不污染主树）：切换 `moon.pkg` 到 real + 配置 `link.native`（根包 `stub-cc-flags: -I<devkit>`，cmd/main `cc-link-flags: -L<devkit> -lfrida-gum -lm -lresolv -latomic -ldl -lrt -pthread`），最小 main 仅调 `Gum::init()`/`close()`。
   - **`moon build` exit 0**：编译 `real/mb_gum_real.c`（`frida-gum.h` 解析成功）+ 链接 `libfrida-gum.a` 成功 → 证明 MoonBit `link.native` 配置生效（package.html 「link 不支持 native」系过时描述）。
   - **`moon run cmd/main` exit 0**：输出 `Gum::init() OK, runtime/interceptor from real devkit` → `Gum::close() OK`。runtime=`&mb_runtime_token`（非空）、interceptor=`gum_interceptor_obtain()` 返回非 NULL（`mb_gum_transaction` 校验 `!= NULL` 通过且 devkit 未崩溃）。
   - 旁证：纯 `gcc` 编译运行官方 `frida-gum-example.c` 亦成功（真实 hook `open`/`close`，listener 捕获 4 次调用，detach 后停止，exit 0）→ devkit 实物 + 真实插桩在 WSL Linux x86-64 可用（为 M7-3 铺路）。
6. ✅ 结论：**M7-2 冒烟成功，止损未触发**。主包冻结契约（`Gum::init`/`close`）可无缝接到真实 devkit，无需改 `.mbt`。默认构建仍用 stub（防火墙 21/21 绿）；real 后端为 opt-in 分支。

### 4.5 止损纪律

- 链接失败 / devkit API 不匹配 → **回 stub**（`moon.pkg` 恢复 `native-stub` 指向 stub），门禁信号测试不变，旧 21 个用例零改动全绿。
- 真实后端是**新增实现分支**，不修改 `frida_gum_ffi.mbt` 的 `extern` 签名与 `gum.mbt` 的契约逻辑（API 冻结防火墙）。
- 真实结论按里程碑实际验证范围登记为「WSL 本地冒烟成功」或「未实现/待验证」，不扩大为全平台或合规通过。

---

## 5. M7-3 真实 hook + E1 跨线程验证（2026-11-26）

**目标**：把 M7-2 仅 init/close 的真实后端推进到真实 hook；在 POSIX 多线程环境下实测 E1 不变式——被钩线程只把原始字节入队、**绝不执行** MoonBit closure，owner 线程 `pump`/`drain` 才执行 closure，且 closure 看到的 `InvocationContext` 是被钩线程的上下文。这填补了开发文档 §0 B23 的缺口：stub 世界是单线程确定性模拟，E1 跨线程从未在真实多线程下跑过。

### 5.1 真实后端实现（`real/mb_gum_real.c`，本里程碑提交）

M7-2 已落地 4 个真实符号（`init_embedded`/`deinit_embedded`/`interceptor_obtain`/`transaction`）；本里程碑把剩余 **14 个生产符号**全部真实化，错误码与 stub 逐字节同构：

- **attach / attach_address / detach / set_callbacks**：真实 `gum_interceptor_attach` + `gum_make_call_listener`（封装 GObject vtable，无需自研胶水）；hook 表 `real_hook[8]` 持有 `{id, target, listener, cb, closure}`，`closure` 为 `#owned`，detach/deinit 时 `moonbit_decref` 释放。`attach` 失败（含 `GUM_ATTACH_ALREADY_ATTACHED`）→ `MB_ERR_ATTACH_FAILED`(2)。
- **符号解析**：遍历 `gum_module_map_new()` 各 module 调 `gum_module_find_export_by_name`；未找到 → `MB_ERR_UNKNOWN_SYMBOL`(1)。
- **memory_read / memory_write**：`gum_memory_read`（返回 malloc 缓冲，`g_free` 释放）/ `gum_memory_write`；失败映射契约错误码。
- **enumerate_modules / module_at / modules_free**：缓存 `gum_module_map_new()` + `gum_module_map_get_values()`；`module_at` 用 `gum_module_get_range()` → `range->base_address`/`.size` 序列化（注：`gum_module_get_base_address`/`get_size` 在 17.27.6 **不存在**，曾致 undefined reference 链接失败，已修正）。
- **region_at（真实化，W7 技术债收尾）**：devkit 无全量区间枚举 API（仅单地址 `gum_memory_query_region`），改为解析 `/proc/self/maps`（Linux/Android 通用，与 devkit 无关）：lazy 缓存 `GPtrArray *real_regions`（元素 `struct real_region{base,end,prot,path[256]}`），首次调用 `real_parse_maps()` 扫描 `/proc/self/maps`，按 index 序列化与 `internal.mbt` 解析器字节级同构的记录（`base` u64 / `end` u64 / `prot` u8 / `path_len` u16 / `path`）；index 越界返回 `0`（枚举结束），未初始化返回 `5`，缓冲不足返回 `6`；文件不可读时返回空数组不崩溃；`deinit_embedded` 释放缓存。
- **current_context**：从 `GumInvocationContext` 取 `thread_id`/`depth`/args/return，序列化 50 字节记录（与 `internal.mbt` 解析器字节级同构）。
- **marshal_pending / marshal_dropped / marshal_drain**：ring buffer 核心（结构/变量/锁/enqueue/dequeue/clear）已提取到 header-only `shared/mb_marshal.h`，stub 与 real 两后端共同 include，消除两份复制的漂移风险（W7 技术债收尾）；非 Windows 走 `pthread_mutex_t`，Windows 走 SRWLOCK（`MB_MARSHAL_LOCK()/UNLOCK()` 宏）。`on_enter`/`on_leave`（devkit 在**被钩线程**回调）**只**调 `mb_fill_record` + `mb_marshal_enqueue`，**绝不触碰 MoonBit closure**；`marshal_drain` 在 owner 线程运行，恢复 `mb_ctx` 后调 `cb(closure)`。逻辑逐字节对照 stub 原实现，stub 路径 21 用例零改动全绿，证明提取零行为差异。

> **E1 纪律（测试设计 §3 F-D 红线）**：被钩线程绝不能执行 MoonBit closure——MoonBit 运行时非线程安全，且 closure 可能重入 hook API 造成死锁/损坏。本实现用 marshal 队列解耦：被钩线程 enqueue 原始字节，owner 线程 drain 才调 closure。

### 5.2 WSL 沙箱冒烟（`~/frida_m73`，仓库外副本，已清理）

切配与 M7-2 相同（real 后端 + `link.native`）。新增沙箱临时文件 `cmd/main/main.mbt`（冒烟驱动）+ `cmd/main/smoke_helper.c`（pthread 派生 fire 线程，在线程内调 `open`，并通过 `gettid()` 暴露 fire 线程 tid；owner 线程取自身 tid 作对照）。

**实测输出（`moon run cmd/main`，exit 0）**：

```
PASS: attach returns nonzero hook
PASS: pending 0 before fire
PASS: fire thread ran (tid nonzero)
PASS: pending 2 after fire (enter+leave)        ← 被钩线程只入队，closure 未执行
PASS: pump delivered 2                            ← owner 线程才执行 closure
PASS: enter callback ran once
PASS: leave callback ran once
PASS: E1: enter tid == fire tid                   ← closure 看到被钩线程上下文
PASS: E1: leave tid == fire tid
PASS: E1: fire tid != owner tid                   ← closure 实跑在 owner 线程
PASS: E1: pending 0 after pump
PASS: E1: dropped 0
PASS: detach: no callbacks delivered
PASS: modules count >= 1
PASS: memory_read 16 bytes
ALL M7-3 SMOKE CHECKS PASSED (real backend, E1 cross-thread, B23)
```

**关键证据（E1 不变式 + B23 填补）**：

1. `pending 2 after fire` 时 `enter/leave callback ran` **尚未**发生 → 证明被钩线程（fire 线程）仅把记录入队，**未执行** MoonBit closure（若直执 closure，计数器此时已为 1）。
2. `pump delivered 2` 后 `enter/leave callback ran once` → closure 在 owner 线程的 pump 调用中执行。
3. `enter tid == fire tid` **且** `fire tid != owner tid` → closure 运行在 owner 线程（pump 调用栈），但 `InvocationContext.thread_id` 正确还原为**被钩的 fire 线程** tid → 跨线程 marshal 字节保真，E1 不变式成立。
4. `detach: no callbacks delivered` → `gum_interceptor_detach` 生效，后续 fire 不再入队。
5. `modules count >= 1` + `memory_read 16 bytes` → 真实 `gum_module_map_new` / `gum_memory_read` API 可用。

**结论**：M7-3 成功，止损未触发。E1 在真实 POSIX OS 线程下**首次实测通过**，B23（开发文档 §0）缺口填补。M7-3 当时的 `region_at` 降级为已知限制，属于**历史结论**；该限制已由 §5.3 的 `/proc/self/maps` 实现消除，不再是当前缺口。

> 沙箱纪律：冒烟驱动（`main.mbt` / `smoke_helper.c`）是沙箱临时文件，已随 `~/frida_m73` 清理，**不入库**；真实结论不进 `moon test` 计数，L3/R 自动化 runner 仍未实现，源码无 `#skip` 占位。结论仅在本文件与 CHANGELOG 留痕。

### 5.3 W7 技术债收尾冒烟（共享 marshal 提取 + region_at 真实化，`~/frida_w7`，已清理）

切配同 M7-3（real 后端 + `link.native`）。冒烟驱动在 M7-3 16 项基础上新增 3 项 region 断言；`smoke_helper.c` 的 tid 口径统一为 `pthread_self()`（与 real 后端 `mb_thread_id()` 一致，避免内核 TID 与 pthread 句柄口径不一致的误报）。

**实测输出（`moon run cmd/main`，exit 0）**：M7-3 原 16 项全 PASS（验证 marshal 提取到 `shared/mb_marshal.h` 零行为差异），并新增：

```
PASS: regions count >= 1
PASS: region0 base < end
PASS: at least one readable region exists
ALL W7 TECHDEBT SMOKE CHECKS PASSED (real backend, shared marshal + real region_at)
```

**证据**：`regions count >= 1` 证明 `/proc/self/maps` 解析成功（此前降级返回 `MB_ERR_GENERIC` 会在契约层 raise，不可能得到非空数组）；`region0 base < end` + `at least one readable region exists` 证明序列化的 `base`/`end`/`protection` 字段与 `internal.mbt` 解析器字节级同构、数据合理。

**结论**：W7 技术债收尾完成——marshal ring buffer 核心去重（`shared/mb_marshal.h` 双后端共用），`region_at` 由降级改为真实实现；stub 路径 21 用例防火墙零改动全绿，real 后端 19/19 冒烟 PASS。`region_at` 不再是已知限制。

---

## 6. 红线纪律（解冻后仍常驻）

1. **devkit 不入库**：仅仓库外路径 + SHA-256 登记；`.gitignore` 与 CI 不引入任何真实二进制。
2. **真实结论不进通过计数**：L3 oracle / R runner 当前未实现，源码无 `#skip` 占位；`moon test` 通过计数只含默认 stub 世界用例，WSL 真实冒烟结果单列。
3. **stub 路径零改动**：真实后端是新增分支；旧 21 个用例在任何里程碑后必须仍全绿（回归防火墙）。
4. **五门禁全绿才可合入**：每个里程碑独立提交、独立过 check/build/test/fmt/info+快照。

---

## 7. 后续里程碑

| 里程碑 | 内容 | 环境 | 状态 |
|---|---|---|---|
| M7-1 | 用户授权/合规裁决记录 | — | ✅ 用户授权通过（2026-11-26；不是正式法务意见，G1 未闭环） |
| M7-2 | devkit 链接冒烟（init/close 真实句柄） | WSL2 Ubuntu x86-64 | ✅ 成功（2026-11-26） |
| M7-3 | 真实 hook + E1 真实被钩线程验证（补 B23 POSIX 缺口） | WSL2 Ubuntu x86-64 | ✅ 成功（2026-11-26，见 §5） |
| W7 技术债 | 共享 marshal 提取到 `shared/mb_marshal.h` + real 后端 `region_at` 真实化（`/proc/self/maps`） | WSL2 Ubuntu x86-64 | ✅ 完成（2026-11-26，提交 `564c0fe`，见 §5.3） |
| M7-4 | Android arm64 真实 hook（仓库外样本 + SHA-256 登记） | Android arm64 设备/模拟器 | ⏸ 阻塞：本机无 adb/NDK/SDK/模拟器（2026-11-26 探测确认），待环境就绪 |
