# W7 技术债收尾：共享 marshal 提取 + 真实 region_at 实现计划

> 范围：两项不依赖 Android 环境的 W7 真实后端技术债（M7-3 plan 标记为 post-M7-3）。
> 红线纪律常驻：stub 路径旧 21 用例零改动全绿（防火墙）；API 冻结（`.mbt` 不动，mbti 零漂移）；真实结论不进 `moon test` 计数；real 后端仅 opt-in（WSL 沙箱切配验证，不入库切配）。

---

## 1. Repository Research（调研结论）

### 1.1 marshal 重复现状（漂移风险源）

`stub/mb_gum_stub.c` 与 `real/mb_gum_real.c` 各自复制了一份 marshal ring buffer 核心逻辑：

| 构件 | stub 位置 | real 位置 | 是否字节级相同 |
|---|---|---|---|
| `struct mb_marshal_record` | stub L217-228 | real L73-84 | ✅ 相同 |
| `MB_MARSHAL_CAPACITY` (256) | stub L230 | real（头部） | ✅ 相同 |
| 队列全局变量 `mb_marshal_q/head/tail/count/dropped` | stub L232-236 | real L87-91 | ✅ 相同 |
| 锁 | stub L239-247（`#ifdef _WIN32` SRWLOCK / pthread，用 `MB_MARSHAL_LOCK()` 宏） | real L92（直接 pthread） | ⚠️ 封装不同，行为等价 |
| `mb_marshal_enqueue` | stub L803-815 | real L191-203 | ✅ 逻辑相同 |
| `mb_marshal_dequeue` | stub L818-829 | real L205-216 | ✅ 逻辑相同 |
| `mb_marshal_clear_locked` | stub L329-332 | real L218-222 | ✅ 相同 |
| `mb_fill_record` | stub L832-852 | real L225-246 | ❌ 不同（见下） |
| `mb_gum_marshal_pending/dropped/drain` | stub L857-926+ | real L687-745+ | ❌ 不同（见下） |

**不能共享的部分（后端特有，保留在各 .c）**：
- `mb_fill_record`：引用后端特有的 `mb_depth`（stub 模拟全局 / real 真实全局）与 `mb_thread_id()`（stub 模拟 / real 调 gettid）；且 real 设 `r->source = MB_MARSHAL_SRC_HOOK` 而 stub 不设（行为等价：都走 drain 的 hook 查找分支）。留在各后端。
- `mb_gum_marshal_pending/dropped`：引用后端特有的 `mb_state`。留在各后端。
- `mb_gum_marshal_drain`：引用 `mb_state`/`mb_ctx`/`mb_depth` + hook 查找（stub 有 `mb_find_hook` + glue 表双分支；real 只有 `real_find_hook`，无 glue）。留在各后端。

**结论**：漂移风险集中在 ring buffer 核心（结构/变量/锁/enqueue/dequeue/clear）——这是将来最可能被修改的部分（容量、丢弃策略），复制两份易漏改。把这部分提取为共享头即可消除漂移，且不触碰后端特有逻辑。

### 1.2 region_at 现状与契约

- **当前 real 实现**（`real/mb_gum_real.c` L636-646）：降级返回 `MB_ERR_GENERIC`(8)，MoonBit 侧 `Gum::regions()` 映射为 `ModuleEnumerateFailed(8)`（`gum.mbt` L342-345）。已在 preflight §5.1 与 CHANGELOG 登记为已知限制。
- **记录格式契约**（`internal.mbt` L117-131 `parse_region_record`）：
  - `base` u64 @ [0,8)，`end` u64 @ [8,16)，`prot` u8 @ [16]（bit0=R, bit1=W, bit2=X），`path_len` u16 @ [17,19)，`path` @ [19, 19+path_len)
  - 最小 19 字节；`ENUM_BUFFER_CAPACITY = 512`（MoonBit 侧 dst 容量）
- **返回约定**（`internal.mbt` L18 + stub L722-756 金标准）：`1` = 有效记录，`0` = 枚举结束（index 越界），`5` = 未初始化，`6` = 缓冲不足，其余 = 错误码。
- **MoonBit 错误映射**（`gum.mbt` L335-346）：`1` push / `0` break / `5` raise NotInitialized / 其他 raise `ModuleEnumerateFailed(st)`。
- **devkit 限制**：frida-gum 17.27.6 仅有 `gum_memory_query_region`（单地址查询），无全量区间枚举 API。故采用 `/proc/self/maps` 解析（Linux/Android 通用，real 后端仅在此类平台运行）。

---

## 2. Files and Modules

| 文件 | 变更 |
|---|---|
| **新建** `shared/mb_marshal.h` | header-only：`struct mb_marshal_record`、`MB_MARSHAL_CAPACITY`、`MB_MARSHAL_SRC_HOOK`、队列 static 变量、锁宏（`#ifdef _WIN32` 兼容）、`mb_marshal_enqueue/dequeue/clear_locked`（static inline）。include guard + 必要 include。 |
| `stub/mb_gum_stub.c` | 删除重复的 marshal 结构/变量/锁/enqueue/dequeue/clear 定义（L214-247、L803-829），文件顶部 `#include "../shared/mb_marshal.h"`。保留 stub 特有：`MB_MARSHAL_SRC_GLUE`、`mb_fill_record`、pending/dropped/drain、glue 逻辑。 |
| `real/mb_gum_real.c` | 删除重复定义（L72-92、L189-222），顶部 `#include "../shared/mb_marshal.h"`；`pthread_mutex_lock` 直接调用改为共享头的 `MB_MARSHAL_LOCK()` 宏（Linux 下展开等价）。保留 `mb_fill_record`、pending/dropped/drain、real_hook 查找。 |
| `real/mb_gum_real.c`（region_at） | 新增 `real_parse_maps()` 解析 `/proc/self/maps` 填入 `GPtrArray`（每项含 base/end/prot/path）；`real_regions` lazy 缓存；`mb_gum_region_at` 改为真实实现；`mb_gum_deinit_embedded` 释放缓存。 |
| `docs/W7-unfreeze-preflight.md` | §5.1 把 region_at 从「降级」改为「真实实现（/proc/self/maps）」；§5.2 冒烟补 region 验证行。 |
| `docs/CHANGELOG.md` | 新增本技术债条目。 |

**不改动**：任何 `.mbt`、`moon.pkg`（native-stub 仍列单个 .c；共享头通过 `#include` 纳入，无需改配置）、`.mbti`（预期零漂移）。

---

## 3. Implementation Steps（依赖顺序）

1. **新建 `shared/mb_marshal.h`**：从 stub.c 逐行搬入 `struct mb_marshal_record`、`MB_MARSHAL_CAPACITY`、`MB_MARSHAL_SRC_HOOK`、队列变量、锁宏（保留 `#ifdef _WIN32` 分支）、`mb_marshal_enqueue/dequeue/clear_locked`，改为 `static inline`。加 `#ifndef MB_MARSHAL_H` guard，include `<stdint.h>`/`<string.h>`，非 Windows 下 `<pthread.h>`。**逐字节对照 stub 原实现，确保逻辑零差异**。
2. **改 stub.c**：删重复段，加 `#include "../shared/mb_marshal.h"`。保留 `MB_MARSHAL_SRC_GLUE`（在共享头之后定义）。确认 `mb_marshal_clear_locked` 调用点（L329 定义删除后、L365/L436 调用）仍由共享头提供。Windows 五门禁必须 21/21（行为不变防火墙）。
3. **改 real.c（marshal 部分）**：删重复段，加 include；把直接 `pthread_mutex_lock`/`unlock` 换成 `MB_MARSHAL_LOCK()`/`UNLOCK()` 宏。WSL 沙箱 `moon build` 须通过（编译期验证头可用性 + 宏展开正确）。
4. **改 real.c（region_at）**：
   - 新增 `struct real_region { uint64_t base, end; uint8_t prot; char *path; }`；`static GPtrArray *real_regions = NULL;`
   - `real_parse_maps()`：`fopen("/proc/self/maps","r")`，逐行 `fscanf`/手动解析 `start-end perms ... inode path`；base/end 用 `strtoull` 十六进制；prot 从 perms 前 3 字符映射 r→1/w→2/x→4；path 取 inode 后剩余并 trim 前导空格（空 path → 空串）；`g_ptr_array_add`。解析失败（文件打不开）→ 返回 0 个 region（空数组），不崩溃。
   - `mb_gum_region_at(index, dst, capacity)`：检查 `mb_state`/`mb_buf_ok`；`real_regions == NULL` 时调 `real_parse_maps()`；index 越界 → 返回 0；取 region 算 `need = 19 + strlen(path)`，`need > capacity` → `MB_ERR_BUFFER`；序列化（`mb_put_u64`×2 + prot + `mb_put_u16` + memcpy），返回 1。
   - `mb_gum_deinit_embedded`：`if (real_regions) { g_ptr_array_free(real_regions, TRUE); real_regions = NULL; }`（TRUE 释放每项的 path 字符串与 struct）。
5. **文档更新**：preflight §5.1 region_at 段落改为真实实现描述；§5.2 冒烟输出补 region 检查 PASS 行；CHANGELOG 加条目。
6. **Windows 五门禁**：`moon check --deny-warn` / `moon build` / `moon test`（21/21）/ `moon fmt --check` / `moon info` + 两个 `.mbti` 零漂移。
7. **WSL 沙箱冒烟**：复制主树 → 切配 real 后端（同 M7-3 切配）→ `moon build` 0 → 重跑 M7-3 冒烟（16/16，证明 marshal 提取后行为不变）→ 冒烟加 region 断言：`let regs = g.regions()`，检查 `regs.length() > 0`、首项 `base < end`、prot 三比特取值合法（0..7）。清理沙箱。
8. **提交**：`shared/mb_gum_real.c` 改名注意——提交 `shared/mb_gum_marshal.h`（新）+ `stub/mb_gum_stub.c`（M）+ `real/mb_gum_real.c`（M）+ 两个 docs。pre-commit 门禁。

---

## 4. Dependencies and Considerations

- **header-only + 相对 include**：`stub.c`/`real.c` 用 `#include "../shared/mb_marshal.h"`。moon 编译 C 时从源文件所在目录解析相对 include（标准 C 编译器行为）。若编译报找不到头，在 real 后端切配的 `stub-cc-flags` 加 `-I<root>` 或 `-I.`；**默认 stub 构建不加额外 flag**（避免改 moon.pkg 影响防火墙）——先试相对 include，失败再补 -I 且仅在沙箱切配时加。
- **`static` 变量不冲突**：stub 与 real 从不同时编译（`native-stub` 二选一），header-only 的 static 变量在各自编译单元各一份，无链接冲突。
- **GPtrArray / glib 可用**：real.c 已 `#include <frida-gum.h>`（含 glib），`g_ptr_array_new`/`g_ptr_array_free`/`g_malloc`/`g_free` 可用。path 字符串用 `g_strdup` 分配，`g_ptr_array_free(arr, TRUE)` 会调 `g_free` 释放每项（需每项是单个 g_malloc 分配的指针——所以 `struct real_region` 应整体 `g_malloc` 分配，path 也 g_strdup，free 时 TRUE 释放 struct 但 path 需先 g_free……）。**注意**：`g_ptr_array_free(arr, TRUE)` 只 free 数组元素指针（即 struct 指针），不递归 free struct 内的 path。所以要么：(a) struct 不含指针，path 存定长数组（如 `char path[256]`，截断超长）；(b) 自定义 free 函数。选 (a) 更简单：`struct real_region { uint64_t base, end; uint8_t prot; char path[256]; }`，超长 path 截断到 255（同时 need 计算用实际 strlen，若 > capacity 仍返回 BUFFER）。`g_ptr_array_free(arr, TRUE)` 释放每个 struct。
- **path 超长**：`/proc/self/maps` 单行 path 极少超 256；若超，struct 截断到 255，`need = 19 + 255 = 274 < 512`，不会触发 BUFFER，但 path 被截断（与真实不符）。可接受（极端情况）；或在解析时若 path > 255 跳过该 region。计划选「截断并登记」。
- **`mb_put_u64`/`mb_put_u16`/`mb_buf_ok`**：real.c 已有这些辅助（M7-3 实现），复用。
- **`clear_locked` 调用约定不变**：stub/real 现有的 `mb_marshal_clear_locked` 调用点（持锁上下文）保持不动，只是定义来源从本文件改为共享头。
- **API 冻结**：region_at / marshal_* 均为私有 shim（不导出，mbti 不含）。改实现不影响公共 API，mbti 预期零漂移。

---

## 5. Validation

- **Windows 五门禁**（stub 路径，防火墙）：`moon check --deny-warn`=0 / `moon build`=0 / `moon test` **21/21** / `moon fmt --check`=0 / `moon info` 后 `git diff --exit-code pkg.generated.mbti cmd/main/pkg.generated.mbti`=0。
- **WSL 沙箱**（real 路径）：
  1. `moon build` exit 0（共享头编译通过 + region 新代码编译通过）。
  2. M7-3 冒烟重跑 **16/16 PASS**（marshal 提取后行为不变，E1 跨线程仍成立）。
  3. 新增 region 断言 PASS：`g.regions()` 非空、首项 base<end、prot∈{0..7}。
- **行为不变性**：提取前后 stub 编译产物行为完全一致 → 以 21 测试为判据（无快照依赖，纯断言）。

---

## 6. Risks

| 风险 | 处理 / 止损 |
|---|---|
| 共享头相对 include 在 moon 编译下找不到 | 先试 `#include "../shared/mb_marshal.h"`；失败则在沙箱切配 `stub-cc-flags` 加 `-I<root>`（仅沙箱，不改默认 moon.pkg）。不影响 stub 默认构建。 |
| 提取 marshal 引入一字节行为差异 → 21 测试变红 | 逐行对照 stub 原实现搬运；以 21 测试为防火墙，红则立即回退该步。 |
| real region_at 解析 /proc/self/maps 崩溃（空行/超长/特殊行） | 解析函数逐字段防御（`strtoull` 错误检查、perms 长度检查、path trim）；文件打不开 → 返回空数组不崩溃；沙箱冒烟验证。 |
| GPtrArray 泄漏或 double-free | deinit 路径显式 free；冒烟跑 init→regions→close 循环多次无崩溃/无 ASan 报错（若沙箱可开 ASan）。 |
| path 截断致 region 信息失真 | 登记为已知限制（极端 path > 256）；stub 世界不受影响。 |
| real 改动影响 stub 默认构建 | real/mb_gum_real.c 默认不参与编译（moon.pkg 指向 stub），Windows 五门禁只跑 stub，天然隔离。 |
