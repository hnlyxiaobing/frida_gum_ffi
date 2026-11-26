/*
 * frida_gum_ffi — 真实 frida-gum devkit 后端。
 *
 * 合规：见 docs/W7-unfreeze-preflight.md（M7-1 用户裁决解锁红线，选型 C）。
 * devkit 二进制**不入库**，仅在仓库外路径（WSL: ~/frida-devkit/17.27.6/）链接；
 * 本文件是项目自产的桥接层源码，可入库。
 *
 * 启用方式（仅仓库外沙箱，不提交 moon.pkg 改动）：
 *   1. 根包 moon.pkg 的 native-stub 从 ["stub/mb_gum_stub.c"] 改为 ["real/mb_gum_real.c"]，
 *      并加 link: { "native": { "stub-cc-flags": "-I<devkit>/extract" } }；
 *   2. cmd/main/moon.pkg 加 link: { "native": { "cc-link-flags":
 *      "-L<devkit>/extract -lfrida-gum -lm -lresolv -latomic -ldl -lrt -pthread" } }；
 *   3. WSL 内 `moon build` / `moon run cmd/main`。
 * 默认构建（含 CI / Windows 五门禁）仍使用 stub，本文件不参与编译，故不破坏冻结契约。
 *
 * 契约：错误码 / 记录格式 / E1 marshal 语义 / rc 约定与 stub/mb_gum_stub.c 严格一致
 * （MoonBit 侧解析与断言按此写定，公共 API 冻结）。E1 不变量：被钩线程只入队
 * （纯 C），MoonBit 闭包只在 owner 线程 mb_gum_marshal_drain 中执行。
 *
 * 范围：18 个生产符号全部真实化。region_at 解析 /proc/self/maps（devkit 无全量
 * 枚举 API，故用 procfs；Linux/Android 通用）。marshal ring buffer 核心提取至
 * shared/mb_marshal.h，与 stub 共享以消除两份复制的漂移风险。
 */
#include <stdint.h>
#include <string.h>
#include <pthread.h>

#include "moonbit.h"
#include "frida-gum.h"

/* ---- status code 契约（与 stub L16-27 一致）---- */
#define MB_GUM_OK 0
#define MB_ERR_UNKNOWN_SYMBOL 1
#define MB_ERR_ATTACH_FAILED 2
#define MB_ERR_LICENSE_REVIEW 3
#define MB_ERR_PTRACE_DENIED 4
#define MB_ERR_NOT_INITIALIZED 5
#define MB_ERR_BUFFER 6
#define MB_ERR_INVALID_ADDRESS 7
#define MB_ERR_GENERIC 8
#define MB_ERR_ALREADY_INITIALIZED 9

#define MB_POINT_ENTER 1
#define MB_POINT_LEAVE 2

#define MB_CTX_HEADER_SIZE 25
#define MB_CTX_MAX_ARGS 2
#include "../shared/mb_marshal.h"
#define MB_MAX_HOOKS 8

typedef void (*mb_closure_fn)(void *closure);

/* ---- 运行时状态 ---- */
enum { MB_ST_UNINIT = 0, MB_ST_ACTIVE = 2 };
static int mb_state = MB_ST_UNINIT;
static int mb_runtime_token = 0;

/* ---- 调用上下文槽（mb_gum_current_context 回传给 MoonBit 闭包）---- */
struct mb_ctx {
  int32_t active;
  uint8_t point;
  int32_t depth;
  uint64_t thread_id;
  uint64_t fn_addr;
  int32_t argc;
  uint64_t args[MB_CTX_MAX_ARGS];
  uint8_t has_ret;
  uint64_t ret;
};
static struct mb_ctx mb_ctx;
static int32_t mb_depth = 0;

/* marshal ring buffer 核心（结构/变量/锁/enqueue/dequeue/clear）见 shared/mb_marshal.h。 */

/* ---- real hook 表 ---- */
struct real_hook {
  int live;
  uint64_t id;
  uint64_t target;
  GumInvocationListener *listener;
  mb_closure_fn cb;
  void *closure; /* #owned：detach/deinit 成对 moonbit_decref */
};
static struct real_hook real_hooks[MB_MAX_HOOKS];
static uint64_t real_next_hook_id = 1;

/* ---- modules 枚举缓存 ---- */
static GumModuleMap *real_modules = NULL;
static GPtrArray *real_module_values = NULL;
static int real_modules_token = 0;

/* ---- regions 枚举缓存（/proc/self/maps 快照，lazy 解析）---- */
struct real_region {
  uint64_t base;
  uint64_t end;
  uint8_t prot;
  char path[256];
};
static GPtrArray *real_regions = NULL;

/* ===================== 内部工具 ===================== */

static uint64_t mb_thread_id(void) {
  /* POSIX：pthread_self()，并发存活线程互异即可。 */
  return (uint64_t)(uintptr_t)pthread_self();
}

static void mb_put_u16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xFF);
  p[1] = (uint8_t)((v >> 8) & 0xFF);
}

static void mb_put_u32(uint8_t *p, uint32_t v) {
  mb_put_u16(p, (uint16_t)(v & 0xFFFF));
  mb_put_u16(p + 2, (uint16_t)((v >> 16) & 0xFFFF));
}

static void mb_put_u64(uint8_t *p, uint64_t v) {
  mb_put_u32(p, (uint32_t)(v & 0xFFFFFFFFULL));
  mb_put_u32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static int32_t mb_buf_ok(const uint8_t *dst, int32_t capacity) {
  if (capacity < 0 || dst == NULL) {
    return 0;
  }
  if (capacity > Moonbit_array_length((void *)dst)) {
    return 0;
  }
  return 1;
}

static struct real_hook *real_find_hook(uint64_t hook_id) {
  int32_t i;
  for (i = 0; i < MB_MAX_HOOKS; i++) {
    if (real_hooks[i].live && real_hooks[i].id == hook_id) {
      return &real_hooks[i];
    }
  }
  return NULL;
}

static struct real_hook *real_find_hook_by_target(uint64_t target) {
  int32_t i;
  for (i = 0; i < MB_MAX_HOOKS; i++) {
    if (real_hooks[i].live && real_hooks[i].target == target) {
      return &real_hooks[i];
    }
  }
  return NULL;
}

static void real_release_hook(struct real_hook *h) {
  if (h->listener != NULL) {
    GumInterceptor *ic = gum_interceptor_obtain();
    if (ic != NULL) {
      gum_interceptor_detach(ic, h->listener);
    }
    g_object_unref(h->listener);
    h->listener = NULL;
  }
  if (h->closure != NULL) {
    moonbit_decref(h->closure);
    h->closure = NULL;
    h->cb = NULL;
  }
  h->live = 0;
}

static void real_release_all_hooks(void) {
  int32_t i;
  for (i = 0; i < MB_MAX_HOOKS; i++) {
    if (real_hooks[i].live) {
      real_release_hook(&real_hooks[i]);
    }
  }
}

/* marshal enqueue/dequeue/clear 由 shared/mb_marshal.h 提供（MB_MARSHAL_LOCK 宏）。 */

/* 浅拷贝上下文（无任何 MoonBit 指针），可在任意线程执行。 */
static void mb_fill_record(
  struct mb_marshal_record *r,
  uint64_t hook_id,
  uint64_t fn_addr,
  int32_t point,
  uint64_t arg0,
  uint64_t arg1,
  uint64_t ret
) {
  memset(r, 0, sizeof(*r));
  r->hook_id = hook_id;
  r->point = (uint8_t)point;
  r->source = MB_MARSHAL_SRC_HOOK;
  r->depth = mb_depth;
  r->thread_id = mb_thread_id();
  r->fn_addr = fn_addr;
  r->argc = MB_CTX_MAX_ARGS;
  r->args[0] = arg0;
  r->args[1] = arg1;
  r->has_ret = (point == MB_POINT_LEAVE) ? 1 : 0;
  r->ret = ret;
}

/* ===================== listener 回调（被钩线程，只入队） ===================== */

static void real_on_enter(GumInvocationContext *ctx, gpointer data) {
  struct real_hook *h = (struct real_hook *)data;
  struct mb_marshal_record rec;
  uint64_t a0, a1;
  if (h == NULL || !h->live) {
    return; /* detach 竞态：表项已 dead，安全跳过 */
  }
  a0 = (uint64_t)(uintptr_t)gum_invocation_context_get_nth_argument(ctx, 0);
  a1 = (uint64_t)(uintptr_t)gum_invocation_context_get_nth_argument(ctx, 1);
  mb_fill_record(&rec, h->id, h->target, MB_POINT_ENTER, a0, a1, 0);
  (void)mb_marshal_enqueue(&rec);
}

static void real_on_leave(GumInvocationContext *ctx, gpointer data) {
  struct real_hook *h = (struct real_hook *)data;
  struct mb_marshal_record rec;
  uint64_t ret;
  if (h == NULL || !h->live) {
    return;
  }
  ret = (uint64_t)(uintptr_t)gum_invocation_context_get_return_value(ctx);
  mb_fill_record(&rec, h->id, h->target, MB_POINT_LEAVE, 0, 0, ret);
  (void)mb_marshal_enqueue(&rec);
}

/* ===================== 符号解析（仓库外 devkit，不入库） ===================== */

/* 遍历已加载模块找导出符号地址；找不到返回 0。 */
static uint64_t real_resolve_symbol(const char *name) {
  GumModuleMap *map;
  GPtrArray *vals;
  uint64_t addr = 0;
  guint i;
  if (name == NULL || name[0] == '\0') {
    return 0;
  }
  map = gum_module_map_new();
  if (map == NULL) {
    return 0;
  }
  vals = gum_module_map_get_values(map);
  for (i = 0; vals != NULL && i < vals->len; i++) {
    GumModule *m = (GumModule *)g_ptr_array_index(vals, i);
    GumAddress a = gum_module_find_export_by_name(m, name);
    if (a != 0) {
      addr = (uint64_t)a;
      break;
    }
  }
  g_object_unref(map);
  return addr;
}

/* ===================== 18 个生产符号 ===================== */

MOONBIT_FFI_EXPORT
void *mb_gum_init_embedded(void) {
  if (mb_state == MB_ST_ACTIVE) {
    return (void *)&mb_runtime_token; /* 幂等：不重复初始化 */
  }
  gum_init_embedded();
  mb_state = MB_ST_ACTIVE;
  mb_depth = 0;
  mb_marshal_dropped = 0;
  MB_MARSHAL_LOCK();
  mb_marshal_clear_locked();
  MB_MARSHAL_UNLOCK();
  return (void *)&mb_runtime_token;
}

MOONBIT_FFI_EXPORT
void mb_gum_deinit_embedded(void *runtime) {
  if (runtime == NULL || runtime != (void *)&mb_runtime_token) {
    return;
  }
  real_release_all_hooks();
  if (real_modules != NULL) {
    g_object_unref(real_modules);
    real_modules = NULL;
    real_module_values = NULL;
  }
  if (real_regions != NULL) {
    g_ptr_array_free(real_regions, TRUE);
    real_regions = NULL;
  }
  MB_MARSHAL_LOCK();
  mb_marshal_clear_locked();
  MB_MARSHAL_UNLOCK();
  mb_state = MB_ST_UNINIT;
  gum_deinit_embedded();
}

MOONBIT_FFI_EXPORT
void *mb_gum_interceptor_obtain(void *runtime) {
  if (runtime == NULL || runtime != (void *)&mb_runtime_token) {
    return NULL;
  }
  if (mb_state != MB_ST_ACTIVE) {
    return NULL;
  }
  return (void *)gum_interceptor_obtain();
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_transaction(void *interceptor, int32_t begin) {
  GumInterceptor *ic = (GumInterceptor *)interceptor;
  if (interceptor == NULL || mb_state != MB_ST_ACTIVE) {
    return MB_ERR_NOT_INITIALIZED;
  }
  if (begin) {
    gum_interceptor_begin_transaction(ic);
  } else {
    gum_interceptor_end_transaction(ic);
  }
  return MB_GUM_OK;
}

MOONBIT_FFI_EXPORT
uint64_t mb_gum_attach(void *interceptor, uint8_t *symbol) {
  char name[256];
  int32_t len;
  uint64_t addr;
  int32_t i;
  if (interceptor == NULL || mb_state != MB_ST_ACTIVE) {
    return 0;
  }
  if (symbol == NULL) {
    return 0;
  }
  len = Moonbit_array_length((void *)symbol);
  if (len <= 0 || len >= (int32_t)sizeof(name)) {
    return 0;
  }
  memcpy(name, symbol, (size_t)len);
  name[len] = '\0';
  addr = real_resolve_symbol(name);
  if (addr == 0) {
    return 0; /* unknown symbol */
  }
  if (real_find_hook_by_target(addr) != NULL) {
    return 0; /* already attached */
  }
  for (i = 0; i < MB_MAX_HOOKS; i++) {
    if (!real_hooks[i].live) {
      struct real_hook *h = &real_hooks[i];
      h->live = 1;
      h->id = real_next_hook_id++;
      h->target = addr;
      h->cb = NULL;
      h->closure = NULL;
      h->listener = gum_make_call_listener(real_on_enter, real_on_leave, h, NULL);
      if (h->listener == NULL) {
        h->live = 0;
        return 0;
      }
      {
        GumAttachReturn rc = gum_interceptor_attach(
          (GumInterceptor *)interceptor, (gpointer)addr, h->listener, NULL
        );
        if (rc != GUM_ATTACH_OK) {
          g_object_unref(h->listener);
          h->listener = NULL;
          h->live = 0;
          return 0;
        }
      }
      return h->id;
    }
  }
  return 0; /* hook 表满 */
}

MOONBIT_FFI_EXPORT
uint64_t mb_gum_attach_address(void *interceptor, uint64_t addr) {
  int32_t i;
  if (interceptor == NULL || mb_state != MB_ST_ACTIVE || addr == 0) {
    return 0;
  }
  if (real_find_hook_by_target(addr) != NULL) {
    return 0;
  }
  for (i = 0; i < MB_MAX_HOOKS; i++) {
    if (!real_hooks[i].live) {
      struct real_hook *h = &real_hooks[i];
      h->live = 1;
      h->id = real_next_hook_id++;
      h->target = addr;
      h->cb = NULL;
      h->closure = NULL;
      h->listener = gum_make_call_listener(real_on_enter, real_on_leave, h, NULL);
      if (h->listener == NULL) {
        h->live = 0;
        return 0;
      }
      {
        GumAttachReturn rc = gum_interceptor_attach(
          (GumInterceptor *)interceptor, (gpointer)addr, h->listener, NULL
        );
        if (rc != GUM_ATTACH_OK) {
          g_object_unref(h->listener);
          h->listener = NULL;
          h->live = 0;
          return 0;
        }
      }
      return h->id;
    }
  }
  return 0;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_detach(void *interceptor, uint64_t hook_id) {
  struct real_hook *h;
  if (interceptor == NULL || mb_state != MB_ST_ACTIVE) {
    return MB_ERR_NOT_INITIALIZED;
  }
  h = real_find_hook(hook_id);
  if (h == NULL) {
    return MB_ERR_GENERIC;
  }
  real_release_hook(h);
  return MB_GUM_OK;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_set_callbacks(
  void *runtime,
  uint64_t hook_id,
  mb_closure_fn cb,
  void *closure
) {
  struct real_hook *h;
  /* #owned(closure)：获得所有权，失败路径也负责释放 */
  if (runtime == NULL || runtime != (void *)&mb_runtime_token ||
      mb_state != MB_ST_ACTIVE || cb == NULL) {
    if (closure != NULL) {
      moonbit_decref(closure);
    }
    return MB_ERR_NOT_INITIALIZED;
  }
  h = real_find_hook(hook_id);
  if (h == NULL) {
    if (closure != NULL) {
      moonbit_decref(closure);
    }
    return MB_ERR_GENERIC;
  }
  if (h->closure != NULL) {
    moonbit_decref(h->closure); /* 覆盖旧回调，成对释放 */
  }
  h->cb = cb;
  h->closure = closure;
  return MB_GUM_OK;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_memory_read(uint64_t address, uint8_t *dst, int32_t length) {
  guint8 *buf;
  gsize n = 0;
  if (!mb_buf_ok(dst, length)) {
    return MB_ERR_BUFFER;
  }
  if (mb_state != MB_ST_ACTIVE) {
    return MB_ERR_NOT_INITIALIZED;
  }
  if (address == 0 || length <= 0) {
    return MB_ERR_INVALID_ADDRESS;
  }
  buf = gum_memory_read((gconstpointer)address, (gsize)length, &n);
  if (buf == NULL || n == 0) {
    if (buf != NULL) {
      g_free(buf);
    }
    return MB_ERR_INVALID_ADDRESS;
  }
  if ((int32_t)n < length) {
    length = (int32_t)n;
  }
  memcpy(dst, buf, (size_t)length);
  g_free(buf);
  return MB_GUM_OK;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_memory_write(uint64_t address, uint8_t *src, int32_t length) {
  if (src == NULL || length <= 0) {
    return MB_ERR_BUFFER;
  }
  if (mb_state != MB_ST_ACTIVE) {
    return MB_ERR_NOT_INITIALIZED;
  }
  if (address == 0) {
    return MB_ERR_INVALID_ADDRESS;
  }
  if (!gum_memory_write((gpointer)address, (const guint8 *)src, (gsize)length)) {
    return MB_ERR_INVALID_ADDRESS;
  }
  return MB_GUM_OK;
}

MOONBIT_FFI_EXPORT
void *mb_gum_enumerate_modules(void) {
  if (mb_state != MB_ST_ACTIVE) {
    return NULL;
  }
  if (real_modules != NULL) {
    g_object_unref(real_modules);
  }
  real_modules = gum_module_map_new();
  if (real_modules == NULL) {
    real_module_values = NULL;
    return NULL;
  }
  real_module_values = gum_module_map_get_values(real_modules);
  return (void *)&real_modules_token;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_module_at(
  void *modules,
  int32_t index,
  uint8_t *dst,
  int32_t capacity
) {
  const gchar *name;
  const gchar *path;
  uint64_t base, size;
  uint32_t name_len, path_len, need;
  uint8_t *p;
  GumModule *m;
  if (modules == NULL || modules != (void *)&real_modules_token) {
    return 0;
  }
  if (!mb_buf_ok(dst, capacity)) {
    return MB_ERR_BUFFER;
  }
  if (mb_state != MB_ST_ACTIVE) {
    return MB_ERR_NOT_INITIALIZED;
  }
  if (real_module_values == NULL || index < 0 ||
      (guint)index >= real_module_values->len) {
    return 0;
  }
  m = (GumModule *)g_ptr_array_index(real_module_values, index);
  name = gum_module_get_name(m);
  path = gum_module_get_path(m);
  {
    const GumMemoryRange *rng = gum_module_get_range(m);
    base = (rng != NULL) ? (uint64_t)rng->base_address : 0;
    size = (rng != NULL) ? (uint64_t)rng->size : 0;
  }
  name_len = (uint32_t)(name != NULL ? strlen(name) : 0);
  path_len = (uint32_t)(path != NULL ? strlen(path) : 0);
  need = 2 + name_len + 2 + path_len + 8 + 8;
  if (need > (uint32_t)capacity) {
    return MB_ERR_BUFFER;
  }
  p = dst;
  mb_put_u16(p, (uint16_t)name_len);
  p += 2;
  if (name_len > 0) {
    memcpy(p, name, name_len);
    p += name_len;
  }
  mb_put_u16(p, (uint16_t)path_len);
  p += 2;
  if (path_len > 0) {
    memcpy(p, path, path_len);
    p += path_len;
  }
  mb_put_u64(p, base);
  p += 8;
  mb_put_u64(p, size);
  return 1;
}

MOONBIT_FFI_EXPORT
void mb_gum_modules_free(void *modules) {
  if (modules == NULL || modules != (void *)&real_modules_token) {
    return;
  }
  if (real_modules != NULL) {
    g_object_unref(real_modules);
    real_modules = NULL;
    real_module_values = NULL;
  }
}

/* 跳过 /proc/self/maps 行的前 n 个空格分隔字段，返回剩余（path 起点或行尾）。 */
static char *real_maps_skip_fields(char *line, int n) {
  int fields = 0;
  char *p = line;
  while (*p && fields < n) {
    if (*p == ' ') {
      fields++;
      while (*p == ' ') p++;
    } else {
      p++;
    }
  }
  return p;
}

/* 解析 /proc/self/maps 填充 real_regions（lazy，首次 region_at 调用）。
 * 文件不可读 → 空数组，不崩溃。行格式：start-end perms offset dev inode [path]。 */
static void real_parse_maps(void) {
  FILE *f;
  char line[1024];
  real_regions = g_ptr_array_new_with_free_func(g_free);
  f = fopen("/proc/self/maps", "r");
  if (f == NULL) {
    return;
  }
  while (fgets(line, (int)sizeof(line), f) != NULL) {
    struct real_region *reg;
    unsigned long long start = 0, end = 0;
    char perms[8] = {0};
    int nfield;
    char *path_start;
    size_t plen;
    nfield = sscanf(line, "%llx-%llx %7s %*s %*s %*s", &start, &end, perms);
    if (nfield < 2) {
      continue;
    }
    reg = (struct real_region *)g_malloc0(sizeof(struct real_region));
    reg->base = (uint64_t)start;
    reg->end = (uint64_t)end;
    reg->prot = 0;
    if (perms[0] == 'r') reg->prot |= 1;
    if (perms[1] == 'w') reg->prot |= 2;
    if (perms[2] == 'x') reg->prot |= 4;
    path_start = real_maps_skip_fields(line, 5);
    plen = strlen(path_start);
    while (plen > 0 && (path_start[plen - 1] == '\n' || path_start[plen - 1] == '\r')) {
      path_start[--plen] = '\0';
    }
    while (*path_start == ' ') {
      path_start++;
      plen--;
    }
    if (plen >= sizeof(reg->path)) {
      plen = sizeof(reg->path) - 1;
    }
    memcpy(reg->path, path_start, plen);
    reg->path[plen] = '\0';
    g_ptr_array_add(real_regions, reg);
  }
  fclose(f);
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_region_at(int32_t index, uint8_t *dst, int32_t capacity) {
  struct real_region *reg;
  uint8_t *p;
  uint32_t path_len;
  uint32_t need;
  if (mb_state != MB_ST_ACTIVE) {
    return MB_ERR_NOT_INITIALIZED;
  }
  if (!mb_buf_ok(dst, capacity)) {
    return MB_ERR_BUFFER;
  }
  if (real_regions == NULL) {
    real_parse_maps();
  }
  if (index < 0 || index >= (int32_t)real_regions->len) {
    return 0; /* 枚举结束 */
  }
  reg = (struct real_region *)g_ptr_array_index(real_regions, (guint)index);
  path_len = (uint32_t)strlen(reg->path);
  need = 8 + 8 + 1 + 2 + path_len; /* 19 + path_len */
  if (need > (uint32_t)capacity) {
    return MB_ERR_BUFFER;
  }
  p = dst;
  mb_put_u64(p, reg->base);
  p += 8;
  mb_put_u64(p, reg->end);
  p += 8;
  *p = reg->prot;
  p += 1;
  mb_put_u16(p, (uint16_t)path_len);
  p += 2;
  if (path_len > 0) {
    memcpy(p, reg->path, path_len);
  }
  return 1;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_current_context(uint8_t *dst, int32_t capacity) {
  uint32_t need;
  uint8_t *p;
  int32_t i;
  if (!mb_buf_ok(dst, capacity)) {
    return MB_ERR_BUFFER;
  }
  if (mb_state != MB_ST_ACTIVE) {
    return MB_ERR_NOT_INITIALIZED;
  }
  if (!mb_ctx.active) {
    return 0;
  }
  need = (uint32_t)(MB_CTX_HEADER_SIZE + MB_CTX_MAX_ARGS * 8 + 1 + 8);
  if (need > (uint32_t)capacity) {
    return MB_ERR_BUFFER;
  }
  p = dst;
  *p++ = mb_ctx.point;
  mb_put_u32(p, (uint32_t)mb_ctx.depth);
  p += 4;
  mb_put_u64(p, mb_ctx.thread_id);
  p += 8;
  mb_put_u64(p, mb_ctx.fn_addr);
  p += 8;
  mb_put_u32(p, (uint32_t)mb_ctx.argc);
  p += 4;
  for (i = 0; i < MB_CTX_MAX_ARGS; i++) {
    mb_put_u64(p, mb_ctx.args[i]);
    p += 8;
  }
  *p++ = mb_ctx.has_ret;
  mb_put_u64(p, mb_ctx.ret);
  return (int32_t)need;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_marshal_pending(void) {
  int32_t n;
  if (mb_state != MB_ST_ACTIVE) {
    return -MB_ERR_NOT_INITIALIZED;
  }
  MB_MARSHAL_LOCK();
  n = mb_marshal_count;
  MB_MARSHAL_UNLOCK();
  return n;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_marshal_dropped(void) {
  if (mb_state != MB_ST_ACTIVE) {
    return -MB_ERR_NOT_INITIALIZED;
  }
  return mb_marshal_dropped;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_marshal_drain(int32_t max_events) {
  int32_t delivered = 0;
  if (max_events <= 0) {
    return -MB_ERR_BUFFER;
  }
  if (mb_state != MB_ST_ACTIVE) {
    return -MB_ERR_NOT_INITIALIZED;
  }
  while (delivered < max_events) {
    struct mb_marshal_record r;
    struct mb_ctx saved;
    int32_t saved_depth;
    mb_closure_fn cb = NULL;
    void *closure = NULL;
    struct real_hook *h;
    if (!mb_marshal_dequeue(&r)) {
      break;
    }
    h = real_find_hook(r.hook_id);
    if (h != NULL) {
      cb = h->cb;
      closure = h->closure;
    }
    if (cb == NULL || closure == NULL) {
      mb_marshal_dropped++; /* detach 竞态：滞留事件安全丢弃 */
      continue;
    }
    saved = mb_ctx;
    saved_depth = mb_depth;
    memset(&mb_ctx, 0, sizeof(mb_ctx));
    mb_ctx.active = 1;
    mb_ctx.point = r.point;
    mb_ctx.depth = r.depth;
    mb_ctx.thread_id = r.thread_id;
    mb_ctx.fn_addr = r.fn_addr;
    mb_ctx.argc = r.argc;
    mb_ctx.args[0] = r.args[0];
    mb_ctx.args[1] = r.args[1];
    mb_ctx.has_ret = r.has_ret;
    mb_ctx.ret = r.ret;
    mb_depth = r.depth + 1;
    cb(closure); /* MoonBit 闭包唯一执行点：owner 线程（drain 调用方） */
    mb_depth = saved_depth;
    mb_ctx = saved;
    delivered++;
  }
  return delivered;
}
