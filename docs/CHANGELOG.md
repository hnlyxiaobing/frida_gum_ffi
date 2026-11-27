# CHANGELOG · frida_gum_ffi

本文件登记本仓库全部行为/契约/文档变更。公开 API 冻结基线为 `pkg.generated.mbti`（`moon info` 生成），只允许纯加法；语义变更走新函数新类型防火墙，旧 API 语义永不改变。

## 2026-11-26 · W7 部分完成——M7-4 Android arm64 标记为环境阻塞（本轮工作结束，零代码变更）

- **W7 部分完成**：M7-1（用户授权选型 C，红线解锁；不是正式法务意见，G1/G2 仍未闭环）/ M7-2（devkit 链接冒烟，init/close 真实句柄）/ M7-3（真实 hook + E1 跨线程验证，B23 POSIX 缺口填补）+ W7 技术债收尾（共享 marshal 提取到 `shared/mb_marshal.h` + real 后端 `region_at` 真实化解析 `/proc/self/maps`，提交 `564c0fe`）已完成。Windows 五门禁（21/21，两个 `.mbti` 零漂移）**只验证默认 stub**；真实后端另有 WSL 沙箱冒烟证据（M7-3 16/16 + 技术债 19/19），不代表 Android 或全平台通过。
- **M7-4 标记为环境阻塞**：探测确认本机无 Android 工具链——`adb` / `emulator` / `ndk-build` 均不存在，`ANDROID_HOME` / `ANDROID_SDK_ROOT` / `NDK_HOME` 环境变量未设，常见 SDK/NDK 路径全空。M7-4（Android arm64 真实 hook）待设备/模拟器 + NDK 就绪后启动。
- **止损/红线纪律不变**：真实结论永不进入 `moon test` 通过计数（L3/R 自动化 runner 未实现，源码无 `#skip` 占位）；stub 路径旧 21 用例防火墙零改动全绿；devkit 不入库，切配不入库。
- 零代码/契约变更：本条目仅状态登记，不修改 `.mbt` / `.c` / `moon.pkg`。

## 2026-11-26 · W7 技术债收尾（共享 marshal 提取 + region_at 真实化，零 API 变更）

- **共享 marshal 提取**：`stub/mb_gum_stub.c` 与 `real/mb_gum_real.c` 各自复制的 marshal ring buffer 核心（结构/变量/锁/enqueue/dequeue/clear）提取到 header-only `shared/mb_marshal.h`，两后端共同 include，消除两份复制的漂移风险。非 Windows 走 `pthread_mutex_t`，Windows 走 SRWLOCK（`MB_MARSHAL_LOCK()/UNLOCK()` 宏）。逻辑逐字节对照 stub 原实现，stub 路径 21 用例零改动全绿（防火墙验证提取零行为差异）。
- **region_at 真实化**：real 后端 `mb_gum_region_at` 由降级返回 `MB_ERR_GENERIC`(8) 改为解析 `/proc/self/maps`（Linux/Android 通用，不依赖 devkit 全量枚举 API）：lazy 缓存 `GPtrArray *real_regions`（元素 `struct real_region{base,end,prot,path[256]}`），按 index 序列化与 `internal.mbt` 解析器字节级同构的记录；`deinit_embedded` 释放缓存；文件不可读返回空数组不崩溃。
- **WSL 沙箱冒烟**（`~/frida_w7`，仓库外副本，已清理）：real 后端 `moon build` exit 0；`moon run cmd/main` **19/19 PASS**——M7-3 原 16 项（验证 marshal 提取零差异）+ 新增 3 项 region 断言（`regions count >= 1` / `region0 base < end` / `at least one readable region exists`，验证 `/proc/self/maps` 解析与序列化正确）。详见 `docs/W7-unfreeze-preflight.md` §5.3。
- **零 API / 契约变更**：`pkg.generated.mbti` 与 `cmd/main/pkg.generated.mbti` 零漂移（`region_at` 是私有 shim 不导出，marshal 提取不碰 `.mbt`）；Windows 五门禁全绿（check/build/test 21-21/fmt/info）。
- **默认构建不变**：根 `moon.pkg` 仍指向 stub；real 后端与 devkit 仍为 opt-in（仓库外，仅 WSL 沙箱切配，切配不入库）。`region_at` 不再是已知限制（M7-3 登记的降级项已消除）。

## 2026-11-26 · W7 M7-3 真实 hook + E1 跨线程验证成功（B23 POSIX 缺口填补，止损未触发）

- **M7-3 达成**：在 WSL2 Ubuntu x86-64 沙箱（`~/frida_m73`，仓库外副本，已清理）中切换 `moon.pkg` 到 `real/mb_gum_real.c` + `link.native`（切配同 M7-2），把 M7-2 仅 init/close 的真实后端推进到**真实 hook**，并在 POSIX 多线程下实测 E1 不变式。
- **真实后端落地**（`real/mb_gum_real.c`，本提交）：14 个生产符号全部真实化——`attach`/`attach_address`/`detach`/`set_callbacks`（真实 `gum_interceptor_attach` + `gum_make_call_listener`，hook 表 `real_hook[8]`，`closure` 为 `#owned` 由 detach/deinit `moonbit_decref` 释放）；`memory_read`/`memory_write`（`gum_memory_read`/`gum_memory_write`）；`enumerate_modules`/`module_at`/`modules_free`（`gum_module_map_new` + `gum_module_get_range`）；`current_context`（50 字节记录，与 `internal.mbt` 解析器字节级同构）；`marshal_pending`/`marshal_dropped`/`marshal_drain`（ring buffer `mb_marshal_q[256]` + `pthread_mutex_t`，被钩线程只入队不执 closure，owner 线程 drain 才调 closure）。错误码与 stub 逐字节同构。
- **E1 实测通过（B23 填补）**：`moon run cmd/main` exit 0，16 项 PASS 全绿。关键证据：fire 线程触发后 `pending 2` 但 closure **未**执行；owner 线程 `pump delivered 2` 后 closure 才执行；closure 看到的 `thread_id` == fire 线程 tid ≠ owner 线程 tid → 跨线程 marshal 字节保真，E1 不变式在真实多线程下首次实测成立。`detach` 后不再入队；`modules`/`memory_read` 真实 API 可用。详见 `docs/W7-unfreeze-preflight.md` §5.2。
- **已知降级（登记，不阻塞）**：`region_at` 因 devkit 无全量区间枚举 API 暂返回 `MB_ERR_GENERIC`(8) → 契约层 `DevkitError`，不伪装成功；后续评估 `/proc/self/maps` 解析或 devkit 全区间 API。
- **止损未触发**：链接/运行/真实 hook 均成功；主包冻结契约（`.mbt` extern 签名 + `gum.mbt` 契约逻辑）零改动。
- **默认构建不变**：根 `moon.pkg` 仍指向 stub，旧 21 用例防火墙零改动全绿；real 后端为 opt-in 分支（devkit 仓库外，仅 WSL 沙箱切配，未入库）。冒烟驱动（`main.mbt`/`smoke_helper.c`）是沙箱临时文件已清理，不入库。
- 零 API / 契约变更：`pkg.generated.mbti` 零漂移（real 后端不参与默认构建的接口生成）。

## 2026-11-26 · W7 M7-2 冒烟成功（moon 链接真实 devkit + init/close 真实句柄，止损未触发）

- **M7-2 达成**：在 WSL2 Ubuntu x86-64 沙箱中，切换 `moon.pkg` 到 `real/mb_gum_real.c` + 配置 `link.native`（根包 `stub-cc-flags: -I<devkit>`，`cmd/main` `cc-link-flags: -L<devkit> -lfrida-gum -lm -lresolv -latomic -ldl -lrt -pthread`），最小可执行仅调 `Gum::init()`/`close()`。
- **实测结果**：`moon build` exit 0（`frida-gum.h` 解析 + 链接 `libfrida-gum.a` 成功）→ 证明 MoonBit `link.native` 配置生效；`moon run cmd/main` exit 0，输出 `Gum::init() OK` → `Gum::close() OK`，runtime/interceptor 为真实非空句柄。旁证：纯 gcc 跑官方 `frida-gum-example.c` 亦成功（真实 hook open/close，listener 捕获 4 次调用）。
- **止损未触发**：链接成功，无需回 stub；主包冻结契约（`Gum::init`/`close`）无缝接真实 devkit，未改任何 `.mbt`。
- **默认构建不变**：根 `moon.pkg` 仍指向 stub，旧 21 用例防火墙零改动全绿；real 后端为 opt-in 分支（devkit 仓库外，仅 WSL 沙箱切配，未入库切配）。
- **新增产出**：`real/mb_gum_real.c`（18 生产符号，提交 `fd0112d`）；`docs/W7-unfreeze-preflight.md` §4.4 步骤 1-6 全部 ✅、§6 M7-2 标记完成、状态行进入 M7-3。
- 零 API / 契约变更：`pkg.generated.mbti` 零漂移（real 后端不参与默认构建的接口生成）。

## 2026-11-26 · W7 解冻启动（M7-1 用户裁决通过，选型 C，进入 M7-2，零代码变更）

- **2026-11-26 用户裁决**（项目负责人承担合规责任）：知悉 wxWindows 3.1 + 15 组件含 LGPL-2.1×5 / GPL-2 隐患的风险，授权解锁许可红线，进入 M7-2；替代 2026-11-16 的选项 A 冻结裁决。若后续取得正式法律意见与本裁决冲突，以法律意见为准并重新评估。
- 选型 **C**：frida-gum devkit 完整路线（桌面 Linux/Windows + Android arm64）；不采纳 B（ShadowHook 仅 Android 且缺 `GumInvocationListener` 等价物，需自研 trampoline 胶水）。
- **G1 事实层恢复**：原以为随 `e08affb` 删除丢失，实测 git 历史完整保留（`git show e08affb^:docs/LICENSE-AUDIT-G1.md` / `git show e08affb^:docs/G2-ALTERNATIVES-EVAL.md`），以恢复内容为 M7-1 输入，不重新联网抓取。
- 新建 `docs/W7-unfreeze-preflight.md`：M7-1 裁决留痕 + G1 15 组件许可摘要 + G2 选型结论 + M7-2 冒烟计划（devkit **17.27.6** / 仓库外落盘 + SHA-256 登记 / WSL2 Ubuntu x86-64 / 止损纪律）。
- **红线纪律常驻**：devkit 不入库、真实结论不进 `moon test` 通过计数（L3/R 自动化 runner 未实现，源码无 `#skip` 占位）、stub 路径旧 21 用例零改动全绿（防火墙：真实后端是新增实现分支，不改旧契约）。
- 零 API / 契约 / 行为变更：本里程碑仅文档与决策留痕，不修改 `.mbt` / `.c` / `moon.pkg`，快照零漂移。

## 2026-11-26 · 仓库卫生与门禁脚本化（零 API/行为变更）

- 新增 `.gitattributes`：文本源码与清单统一 `eol=lf`，消除本机 `core.autocrlf=true` 下 `moon fmt` 重写造成的「status 显示 M / diff 为空」虚假变更；`git ls-files --eol` 复核无 `i/lf w/crlf`。
- `.githooks/pre-commit` 升级为快提交门禁：`moon check --deny-warn` + `moon fmt --check` + `moon info` 后对受版本控制快照做 numstat 加法校验（删除列必须为 0）；启用仓库本地 `core.hooksPath=.githooks`。
- 登记方法偏离：rollout-skill M0-3「统一测试驱动 `register(x)`」以测试内 builder 替代，理由与边界写入测试设计 §3.1，开发文档 §7 同步。

## 2026-11-16 · W1 文档自包含与悬空引用清理（零 API 变更）

- 背景：历史提交 e08affb 删除了 docs/ 下 7 份设计/决策/许可文档，但代码注释、CI 与 README 仍残留 25+ 处 `docs/*` 悬空引用（B5/B11/B12/B13/B21）。
- 改写全部悬空引用为仓库内自包含指向（README §1/§2/§3/§6 或本文件）：`frida_gum_ffi.mbt`、`gum.mbt`、`internal.mbt`、`frida_gum_ffi_test.mbt`、`frida_gum_ffi_wbtest.mbt`、`cmd/main/main.mbt`、`stub/mb_gum_stub.c`。
- `gum.mbt` 注释中不存在的 `invoke_closure` 命名修正为实际内联适配器 `fn(f) { f() }`（B21）。
- **登记例外（消息文本）**：`LicenseReviewRequired` 错误消息中的文档指向由 `docs/DECISIONS.md` 改为 `README §2/§6`；错误变体、触发条件与既有断言口径（消息非空）不变，仅诊断文本更新。
- `stub/mb_gum_stub.c` 头部测试缝清单 10 → 12（补 `mb_gum_test_live_glues` / `mb_gum_test_glue_closure_rc`，B5）；「公开 shim」措辞统一为「生产 shim」。
- `.github/workflows/ci.yml`：删除已不存在的 `pkg.generated.mbti.r1` 说明；依赖示例 `bobzhang/zip@0.1.2` 改为本模块零依赖事实；门禁 5 错误消息中 `docs/API.md` 改为 README + 本文件（B12）。
- `.github/workflows/copilot-setup-steps.yml`：「四道门禁」修正为五道；zip 依赖示例同步移除。
- README：§3 索引补齐（GumError / trait / 别名 / external 类型）；§2 补回调桥、E1 marshal、shim 收敛、冻结口径（hook_count 恒 0 / memory_write 映射不对称 / point 容错）与 stub 世界容量；非目标中兄弟模块名引用移除（自包含纪律）；「唯一说明文档」改为入口文档。
- 新建本文件与两份设计文档（`2026-11-16-gated-instrumentation-dev-plan.md` / `2026-11-16-test-system-design.md`）。

## 2026-11-16 · W2 错误变体触发补齐 13/13（零 API 变更，仅 C 测试缝）

- 新增测试缝 `mb_gum_test_force_init_status` / `mb_gum_test_force_enum_status`（一次性强制 status，消费后自动清零，deinit 亦清零防跨用例泄漏）；测试缝 12 → 14。
- 新增白盒用例：DevkitNotFound（强制 init 探针 status=8，消息含 status 数字）；ModuleEnumerateFailed 双路径（modules/regions 各一次，复用同一变体口径钉住）；一次性消费后世界恢复断言。
- 新增黑盒用例：memory_write 失败映射冻结口径不对称双断言（写 → MemoryWriteFailed(addr,len)，同地址读 → InvalidAddress(addr)）。
- 簿记实测：13/13 变体均有显式用例（此前 10/13）。测试 12 → 14。

## 2026-11-16 · W4 demo 失败退出码 fail-closed（行为增强，登记例外）

- **fail-closed 修复**：`cmd/main` demo 失败路径由 exit 0（fail-open）改为 **exit 1**；成功路径输出与退出码不变。退出码集合新增 1（模板 demo 非发布 CLI，属登记内行为增强）。
- 新增 `--selftest-fail` 确定性失败注入旗标：走**真实公开 API 失败路径**（非法地址读 → InvalidAddress）；因 GumError 为只读 suberror 下游不可构造变体（编译器 4036，新事实 B26），不伪造错误。
- cmd/main 新增官方核心库 `moonbitlang/core/env` import（非第三方依赖）；快照无导出面变化。
- 实跑：`moon run cmd/main` exit 0；`moon run cmd/main -- --selftest-fail` exit 1 + "demo failed"。

## 2026-11-16 · W3 地址 hook 与 trait 落地（选项 A，纯加法）

- 新增 `pub fn Gum::attach_address(Self, Address, (InvocationContext) -> Unit, (InvocationContext) -> Unit) -> HookId raise GumError`：stub 世界地址表内查找，与符号入口同 hook 表/同错误码约定；未知地址 → UnknownSymbol（十进制地址串），跨入口重复挂接 → AttachFailed。
- 新增 `pub impl InstrumentationBackend for Gum`（attach 经 attach_address 适配 nop 回调；detach/read 转发）；trait 冻结签名零改动，消除 trait 空转（B15）。
- 工具链适配：`pub extend Gum with InstrumentationBackend::{read}` 显式方法提升（替代已弃用的隐式提升，产生加法 `Gum::read`）；attach 尾段提取为私有 `Gum::finish_attach`（行为逐字节同构，旧用例零改动全绿）。
- 新增 C 生产 shim `mb_gum_attach_address`；新增黑盒/白盒用例各 1（地址全链路/上下文保真/trait 派发逐字节等价）。测试 14 → 16。

## 2026-11-16 · W5 marshal 队列可观察值查询（纯加法）

- 新增 `pub fn Gum::pending_callbacks(Self) -> Int32 raise GumError` / `pub fn Gum::dropped_callbacks(Self) -> Int32 raise GumError`：C 侧持锁读队列深度 / 累计丢弃计数；close 后 NotInitialized；错误码约定与 drain 同构（-5 取负）。
- 新增 C 生产 shim `mb_gum_marshal_pending` / `mb_gum_marshal_dropped`（不动既有测试缝）；生产 shim 15 → 18。
- 新增白盒用例：与测试缝同值/分批派发递减/滞留丢弃/溢出丢弃累计/close 拒绝。测试 16 → 17。

## 2026-11-16 · W6 截断扫描/边界矩阵/变形律/变异自检（含 fail-closed 修复，登记例外）

- **fail-closed 修复（B27）**：`parse_context_record` 两处潜在越界 panic（头部 <25 字节读 argc；has_ret=1 但返回值 8 字节被截断）改为返回 None。生产路径 stub 恒回传完整 50 字节，公开 API 行为不变；属「损坏输入从 panic 变拒绝」行为增强。
- 新增白盒用例：50 字节记录全前缀 0..49 截断扫描零 panic；畸形 argc（3/0xFFFFFFFF）与 point 容错口径（0/3/255 归 Leave）钉住；变形律 P1（init-close 重置律）与 P3（FIFO 分批律）。
- 新增黑盒用例：内存边界值矩阵（基址前/末尾合法/越界一字节/长度 0、1、4096、4097/负长度/UINT64_MAX，读写双断言）。测试 17 → 21。
- 变异自检（T-W6-4）：M1 删除末尾越界守卫 → 黑盒进程崩溃变红；M2 溢出丢弃不计数 → 11 败；M3 入队线程直执闭包 → 11 败；三类均还原（SHA-256 一致）复绿 21/21。原设计 M1「加法形式回绕检查」在长度上界守卫下与减法式数学等价（B28），已替换为真实缺陷。

## 2026-11-16 · W7 真实 devkit 对接（选项 A：维持 G1/G2 冻结）

- 用户裁决采纳推荐项 A：零代码变更；门禁信号测试与 stub 同构继续维护；当时真实面未实现，M7-1..4 待未来合规裁决解冻。该历史状态已被 2026-11-26 用户授权选型 C 取代。