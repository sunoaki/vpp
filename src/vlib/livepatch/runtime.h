/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_vlib_livepatch_runtime_h
#define included_vlib_livepatch_runtime_h
#include <vlib/maintenance.h>
#include <vlib/livepatch/patch.h>
#if VPP_ENABLE_LIVEPATCH
clib_error_t *vlib_patch_load (vlib_maintenance_job_t *job, const vpp_patch_t **patch);
void vlib_patch_release (const vpp_patch_t *patch, int retain);
__clib_export const vpp_patch_t *vlib_patch_at (u32 index, u64 *generation, u8 *enabled);
int vlib_patch_owns_node (u32 index);
void vlib_patch_restore_nodes (vlib_main_t *vm);
__clib_export clib_error_t *vlib_patch_request (const char *action, const char *target,
						const char *source, u64 *id);
#endif
#endif
