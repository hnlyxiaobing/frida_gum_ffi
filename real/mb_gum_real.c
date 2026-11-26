/*
 * frida_gum_ffi — 真实 frida-gum devkit 后端（M7-2 冒烟分支）。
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
 *   3. WSL 内 `moon build` / `moon run cmd/main` 冒烟。
 * 默认构建（含 CI / Windows 五门禁）仍使用 stub，本文件不参与编译，故不破坏冻结契约。
 *
 * M7-2 冒烟范围：仅验证 init/close 拿到真实句柄。下列符号中，
 *   init_embedded / deinit_embedded / interceptor_obtain / transaction 走真实 devkit；
 *   其余 14 个生产符号返回契约错误码（不被冒烟 main 调用，仅满足链接）。
 * 完整真实实现（attach/memory/modules/regions/marshal + E1 被钩线程验证）属 M7-3。
 *
 * 状态码契约与 stub 一致（stub/mb_gum_stub.c L16-27）：0 OK / 5 not initialized / 8 generic。
 */
#include <stdint.h>

#include "moonbit.h"
#include "frida-gum.h"

#define MB_GUM_OK 0
#define MB_ERR_NOT_INITIALIZED 5
#define MB_ERR_GENERIC 8

/* gum_init_embedded 为 void（隐式全局运行时），返回非空 token 表示已初始化。 */
static int mb_runtime_token = 0;

typedef void (*mb_closure_fn)(void *closure);

/* ===================== 真实实现（init / close 冒烟路径）===================== */

MOONBIT_FFI_EXPORT
void *mb_gum_init_embedded(void) {
  gum_init_embedded();
  return (void *)&mb_runtime_token;
}

MOONBIT_FFI_EXPORT
void mb_gum_deinit_embedded(void *runtime) {
  (void)runtime;
  gum_deinit_embedded();
}

MOONBIT_FFI_EXPORT
void *mb_gum_interceptor_obtain(void *runtime) {
  (void)runtime;
  return (void *)gum_interceptor_obtain();
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_transaction(void *interceptor, int32_t begin) {
  if (interceptor == NULL) {
    return MB_ERR_NOT_INITIALIZED;
  }
  if (begin) {
    gum_interceptor_begin_transaction((GumInterceptor *)interceptor);
  } else {
    gum_interceptor_end_transaction((GumInterceptor *)interceptor);
  }
  return MB_GUM_OK;
}

/* ===================== 占位实现（M7-2 不调用，满足链接）===================== */

MOONBIT_FFI_EXPORT
uint64_t mb_gum_attach(void *interceptor, uint8_t *symbol) {
  (void)interceptor;
  (void)symbol;
  return 0; /* 0 = attach 失败 */
}

MOONBIT_FFI_EXPORT
uint64_t mb_gum_attach_address(void *interceptor, uint64_t addr) {
  (void)interceptor;
  (void)addr;
  return 0;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_detach(void *interceptor, uint64_t hook_id) {
  (void)interceptor;
  (void)hook_id;
  return MB_ERR_NOT_INITIALIZED;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_set_callbacks(
  void *runtime,
  uint64_t hook_id,
  mb_closure_fn cb,
  void *closure
) {
  (void)runtime;
  (void)hook_id;
  (void)cb;
  (void)closure;
  return MB_ERR_NOT_INITIALIZED;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_memory_read(uint64_t address, uint8_t *dst, int32_t length) {
  (void)address;
  (void)dst;
  (void)length;
  return MB_ERR_NOT_INITIALIZED;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_memory_write(uint64_t address, uint8_t *src, int32_t length) {
  (void)address;
  (void)src;
  (void)length;
  return MB_ERR_NOT_INITIALIZED;
}

MOONBIT_FFI_EXPORT
void *mb_gum_enumerate_modules(void) {
  return NULL;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_module_at(
  void *modules,
  int32_t index,
  uint8_t *dst,
  int32_t capacity
) {
  (void)modules;
  (void)index;
  (void)dst;
  (void)capacity;
  return 0; /* 0 = 枚举结束 */
}

MOONBIT_FFI_EXPORT
void mb_gum_modules_free(void *modules) {
  (void)modules;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_region_at(int32_t index, uint8_t *dst, int32_t capacity) {
  (void)index;
  (void)dst;
  (void)capacity;
  return 0;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_current_context(uint8_t *dst, int32_t capacity) {
  (void)dst;
  (void)capacity;
  return 0;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_marshal_pending(void) {
  return 0;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_marshal_dropped(void) {
  return 0;
}

MOONBIT_FFI_EXPORT
int32_t mb_gum_marshal_drain(int32_t max_events) {
  (void)max_events;
  return 0;
}
