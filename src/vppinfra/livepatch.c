/* SPDX-License-Identifier: Apache-2.0 */
#include <vppinfra/livepatch.h>

__thread void **vpp_patch_slots;
vpp_patch_function_t *vpp_patch_functions;
uint32_t vpp_patch_slot_count;
static int sealed;

void
vpp_patch_seal_registry (void)
{
  sealed = 1;
}

/* Modules register at startup, before any per-thread table is installed.
   Slot zero always selects the built-in implementation. */
void
vpp_patch_register (vpp_patch_function_t *fn)
{
  if (sealed)
    return;
  fn->slot = ++vpp_patch_slot_count;
  fn->next = vpp_patch_functions;
  vpp_patch_functions = fn;
}

void
vpp_patch_unregister (vpp_patch_function_t *fn)
{
  vpp_patch_function_t **cursor = &vpp_patch_functions;
  while (*cursor && *cursor != fn)
    cursor = &(*cursor)->next;
  if (*cursor)
    *cursor = fn->next;
}
