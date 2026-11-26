# M7-3 真实 hook + E1 被钩线程验证 实现计划

> 关联：`docs/W7-unfreeze-preflight.md` §6 里程碑 M7-3；`docs/2026-11-16-gated-instrumentation-dev-plan.md` §4 W7 L200；`docs/2026-11-16-test-system-design.md` A8 / B23 / C7。
> 前置：M7-2 已成功（`db7940d`，moon 链接 devkit + init/close 真实句柄）。

## Repository Research

### 当前架构
- 双后端：**stub**（默认，`stub/mb_gum_stub.c`，21 用例防火墙）+ **real**（opt-in，`real/mb_gum_real.c`，仅 WSL 沙箱切 `moon.pkg` 启用）。默认 `moon.pkg` 指向 stub，real 不参与默认编译 → Windows/CI 五门禁不受影响，`pkg.generated.mbti` 零漂移。
- M7-2 已验证：moon 能编译 real C 并静态链接 `libfrida-gum.a`，`Gum::init/close` 拿到真实非空句柄，`moon run` exit 0。
- `real/mb_gum_real.c` 当前 18 个生产符号：**4 个真实**（init/deinit/interceptor/transaction）+ **14 个占位**（返回契约错误码，满足链接）。

### 契约冻结（real 必须严格保持等价，因为 MoonBit 侧解析与断言按此写定，公共 API 冻结）
- **错误码**（`stub/mb_gum_stub.c` L16-27）：`0` OK / `1` unknown symbol / `2` attach failed / `5` not initialized / `6` buffer / `7` invalid address / `8` generic。`module_at`/`region_at`：`1` 有效、`0` 结束、其余错误码。`marshal_drain`：`>=0` 派发条数、`<0` 错误码取负。`current_context`：`>0` 写入字节、`0` 无上下文。
- **记录格式**（小端，`internal.mbt` 解析 ⇄ stub 序列化，两侧同构）：
  - 上下文：`point(u8)` + `depth(u32)` + `thread_id(u64)` + `fn_addr(u64)` + `argc(u32)` + `args(2×u64)` + `has_ret(u8)` + `ret(u64)`。
  - 模块：`name_len(u16)` + name + `path_len(u16)` + path + `base(u64)` + `size(u64)`。
  - 区间：`base(u64)` + `end(u64)` + `prot(u8)` + `path_len(u16)` + path。
- **E1 marshal 语义**（stub L29-33、L803-938）：被钩线程只做 `mb_fill_record` + `mb_marshal_enqueue`（纯 C、带锁、队列满则丢弃计数绝不阻塞）；owner 线程 `mb_gum_marshal_drain` 出队后**在调用线程**执行 `cb(closure)`，已注销钩子的滞留事件安全丢弃；`mb_gum_current_context` 回读 owner 线程的 `mb_ctx` 槽。
- **rc 约定**（stub L9-14）：`#owned closure`，`set_callbacks` 获所有权，触发不 incref，`detach`/`deinit` 成对 `moonbit_decref`。

### devkit API（已从 `frida-gum.h` 仓库外副本确认）
- attach：`gum_interceptor_attach(ic, target, listener, options)` → `GumAttachReturn`（`GUM_ATTACH_OK=0`，负数为各类失败）。
- detach：`gum_interceptor_detach(ic, listener)` + `g_object_unref(listener)`。
- listener：`gum_make_call_listener(on_enter, on_leave, data, data_destroy)` 已封装 GObject vtable → **无需自研胶水**。
- context 访问器：`get_nth_argument` / `get_return_value` / `get_thread_id` / `get_depth` / `get_return_address`。**无 `get_function`** → `fn_addr` 由 attach 时的 target 存入 listener `data`，回调时取出。
- memory：`gum_memory_read(addr, len, &n)` 返回 malloc buffer（须 `g_free`）；`gum_memory_write(addr, bytes, len)` → `gboolean`。
- 符号：`gum_module_find_export_by_name(module, name)` / `find_symbol_by_name` → `GumAddress`；`gum_process_get_main_module()`；`gum_module_map_new()` + `gum_module_map_get_values()` → `GPtrArray*`（全模块枚举）。
- region：`gum_memory_query_region(addr, &range, &prot)`（单地址查询；**全量枚举 API 待确认**，见 Risks）。

## Files and Modules
- `real/mb_gum_real.c`：扩展实现 14 个占位符号 + E1 marshal（**复制** stub 的队列/序列化逻辑，独立维护，避免触碰冻结的 stub）；新增 real 私有 hook 表与 `on_enter`/`on_leave` 回调。
- `docs/W7-unfreeze-preflight.md`：追加 §4.5（或新 §7）M7-3 实跑验证记录（冒烟输出、thread_id 证据、B23 结论）；§6 M7-3 标记完成。
- `docs/CHANGELOG.md`：新增 M7-3 完成条目。
- **不动**：`stub/mb_gum_stub.c`、所有 `.mbt`、根/`cmd/main` 的 `moon.pkg`（默认仍 stub）、`pkg.generated.mbti`（零漂移）。

## Implementation Steps（依赖序）

1. **E1 marshal 落地 real C**：从 stub 复制 `mb_marshal_record` 结构、环形队列（`mb_marshal_q`/head/tail/count）、`mb_marshal_enqueue`/`dequeue`（POSIX 锁用 `pthread_mutex` —— B23 实测路径）、`mb_fill_record`、`mb_gum_current_context`、`mb_gum_marshal_pending`/`dropped`/`drain`。`drain` 里去掉 stub 的 glue 测试缝分支，real 统一走 hook 表查找 `(cb, closure)`。
2. **real 私有 hook 表**：`struct real_hook { uint64_t id; GumInvocationListener *listener; uint64_t target; mb_closure_fn cb; void *closure; int live; }`，固定容量数组 + 自增 id（从 1 起，0 表失败）。
3. **attach / attach_address / detach**：
   - `attach`：遍历 `gum_module_map_new()` 的 values，用 `gum_module_find_export_by_name` 解析符号 → 失败返回 `0`；成功分配 hook 表项 → `gum_make_call_listener(on_enter, on_leave, data=hook项, destroy=noop)` → `gum_interceptor_begin_transaction` + `attach` + `end_transaction` → `GUM_ATTACH_OK` 返回 id，否则 `detach`+`unref`+回收表项+返回 `0`。
   - `attach_address`：直接用 `addr` 作 target，其余同上。
   - `detach`：查 hook 表 → `gum_interceptor_detach` + `g_object_unref(listener)` + `moonbit_decref(closure)` + 标记 dead → 返回 OK。
4. **set_callbacks**：查 hook 表 → 若已有 closure 先 `moonbit_decref` → 保存新 `(cb, closure)` → 返回 OK；未初始化/找不到返回对应错误码。与 stub rc 约定严格一致。
5. **on_enter / on_leave（被钩线程）**：从 `data` 取 hook 项（检查 `live`，dead 则直接返回）→ 从 `GumInvocationContext` 取 `thread_id`/`depth`/`args[0..1]`/`ret`（仅 leave）→ `mb_fill_record` → `mb_marshal_enqueue`。**纯 C，绝不触碰 MoonBit 闭包。**
6. **memory_read / memory_write**：调 devkit，映射错误码（`gum_memory_read` 返回 NULL → `7` invalid address；buffer 非法 → `6`；未初始化 → `5`），`memcpy` 到 `dst`，`g_free` devkit buffer。
7. **enumerate_modules / module_at / modules_free**：`gum_module_map_new()` → 缓存 `GPtrArray` values → `module_at` 按 index 取 `GumModule`，序列化为模块记录格式（取 name/path/base/size）→ `modules_free` 释放 map。
8. **region_at**：先确认 devkit 全量枚举 API；若缺失，M7-3 降级返回 `8`（generic/不支持）并文档登记（regions 非 E1 验证核心），或用 `/proc/self/maps` 解析（Linux 专用，可后续补）。**不阻塞核心验证。**
9. **WSL 沙箱冒烟**（沙箱副本，不污染主树）：切 real 配置（同 M7-2），写最小冒烟 main：`init` → `attach("open")` 拿到 id>0 → `set_callbacks` →  spawn 子线程调 `open("/etc/hosts")` → `pump_callbacks` → 回调内读 `current_context`，断言 `thread_id == 子线程 id 且 ≠ owner 线程 id`、`point_cut == Enter` → 再 `pump` 拿到 leave → `detach` → `close`。实跑核对输出 + exit 0。
10. **登记 + 提交**：验证结论写入 `preflight` + `CHANGELOG` → Windows 五门禁确认零污染 → 提交。

## Dependencies and Considerations
- **不触碰 stub / .mbt / 默认 moon.pkg**：real 是独立 opt-in 分支，防火墙 21 用例零改动，`mbti` 零漂移。
- **闭包跨线程安全依赖 E1 设计本身**：被钩 native 线程只入队（纯 C），闭包只在 owner 线程 `drain` 执行。与 stub Windows 模式同构；M7-3 实跑即验证此不变量在**真实 native 被钩线程**下成立（这是 B23 缺口的核心）。
- **listener `data` 生命周期**：`data` 指向 real hook 表项（静态数组，进程级不释放），`data_destroy` 设为 noop（detach 负责清理表项 + decref）；detach 后若 on_enter 仍触发 → 表项已标记 dead，回调检查 dead 不入队；marshal 队列的"找不到 live cb 则丢弃"兜底滞留竞态。
- **`gum_init_embedded` 进程级单例**：与 stub 一致，重复 init 返回 `9`（already initialized）。
- **符号解析范围**：`open` 等 libc 符号不在 main module，须遍历 `module_map` 全模块找 export。
- **测试红线常驻**：M7-3 验证用沙箱独立可执行，**不进 `moon test`**；真实结论不进通过计数；L3/R runner 保持显式 SKIPPED（exit-78 约定）。

## Validation
1. **Windows 五门禁**（默认 stub）：`check --deny-warn` / `build` / `test` 21-21 / `fmt --check` / `info` + `mbti` 零漂移 → 全绿（real 未参与默认编译）。
2. **WSL 沙箱（real）**：
   - `moon build` exit 0（编译 real C + 链接 devkit）。
   - 冒烟 main exit 0，输出含：`attach` 返回 id>0；子线程 `open` 触发后 `pump` 派发 Enter+Leave 回调；回调内 `current_context` 的 `thread_id` == 子线程 id 且 ≠ owner 线程 id；`detach` 后再次 `open` 不再触发（dropped 或 pending 不增）。
   - `marshal_pending`/`dropped` 可观察：触发后 pending 先增后减，dropped 为 0（可选追加满队列丢弃路径验证）。
   - `memory_read` 读已知地址（如代码段地址）返回非全零字节，length 匹配。
   - `modules` 枚举返回 ≥1 条，含主模块名。
3. **止损**：任一真实 API 映射失败 → 该符号保留占位错误码，不阻塞其余；E1 跨线程崩溃 → 回退到「仅 init/close + memory + modules（不 attach）」子集，文档登记失败原因。

## Risks
- **detach 与 on_enter 竞态**：detach 后被钩线程可能仍在 on_enter 中 → 表项静态不释放 + 标记 dead + 回调检查 dead 不入队 + marshal 兜底丢弃。风险低。
- **`gum_memory_read` 返回的 malloc buffer 泄漏**：忘 `g_free` → 多轮调用观察 RSS 或可选 valgrind 验证。
- **devkit 全量 region 枚举 API 缺失**：`region_at` 可能无法真实实现 → M7-3 降级（返回错误码 + 文档登记），不阻塞 E1 核心验证；后续补 `/proc/self/maps` 或 devkit 其他 API。
- **MoonBit 闭包被 on_enter 隐式接触**：若误在被钩线程碰闭包 → 崩溃 → E1 设计已隔离，代码评审 + 实跑双保险。
- **两份 marshal 逻辑漂移**（real 复制 stub）→ M7-3 验证通过后，评估提取共享文件（需动 stub，单独提交 + 五门禁 + 21 用例回归），不在本计划范围内。
