/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_vppinfra_livepatch_h
#define included_vppinfra_livepatch_h
#include <stdint.h>
typedef struct vpp_patch_function
{
  const char *name;
  const char *signature;
  uint32_t slot;
  struct vpp_patch_function *next;
} vpp_patch_function_t;
extern __thread void **vpp_patch_slots __attribute__ ((visibility ("default")));
extern vpp_patch_function_t *vpp_patch_functions __attribute__ ((visibility ("default")));
extern uint32_t vpp_patch_slot_count __attribute__ ((visibility ("default")));
void vpp_patch_seal_registry (void) __attribute__ ((visibility ("default")));
void vpp_patch_register (vpp_patch_function_t *fn) __attribute__ ((visibility ("default")));
void vpp_patch_unregister (vpp_patch_function_t *fn) __attribute__ ((visibility ("default")));
#endif
