/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_vnet_interface_recovery_h
#define included_vnet_interface_recovery_h
#include <vlib/maintenance.h>

typedef struct
{
  u32 sw_if_index;
  u32 hw_if_index;
  u32 dev_instance;
  int automatic;
} vnet_recovery_target_t;

typedef struct vnet_recovery_ops
{
  const char *name;
  int (*applies) (const vnet_recovery_target_t *target);
  int (*fault) (const vnet_recovery_target_t *target);
  clib_error_t *(*check) (const vnet_recovery_target_t *target);
  /* Isolate before publishing a loop boundary. Release only after verification. */
  void (*isolate) (const vnet_recovery_target_t *target, int enable);
  clib_error_t *(*reset) (const vnet_recovery_target_t *target);
  clib_error_t *(*verify) (const vnet_recovery_target_t *target);
} vnet_recovery_ops_t;

typedef struct
{
  u32 sw_if_index;
  const char *scope; /* full, driver or protocol */
  const char *protocol;
  const char *source; /* cli, api or automatic */
} vnet_recovery_request_t;

typedef struct
{
  u8 enabled, retries;
  u32 cooldown;
  u32 delays[3];
} vnet_recovery_policy_t;

/* Drivers which hide and recycle a hardware interface skip the delete callback. */
__clib_export void vnet_recovery_forget (u32 sw_if_index);
__clib_export void vnet_recovery_register_protocol (const vnet_recovery_ops_t *ops);
__clib_export clib_error_t *vnet_recovery_submit (const vnet_recovery_request_t *req, u64 *id);
__clib_export clib_error_t *vnet_recovery_set (u32 sw_if_index, vnet_recovery_policy_t policy);
__clib_export vnet_recovery_policy_t vnet_recovery_get (u32 sw_if_index);
__clib_export u8 *format_vnet_recovery (u8 *s, va_list *args); /* u32 sw_if_index */
#endif
