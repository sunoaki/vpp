/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_vlib_maintenance_h
#define included_vlib_maintenance_h
#include <vlib/vlib.h>

typedef enum
{
  VLIB_MAINT_PATCH,
  VLIB_MAINT_RECOVERY,
} vlib_maintenance_kind_t;

typedef enum
{
  VLIB_MAINT_QUEUED,
  VLIB_MAINT_RUNNING,
  VLIB_MAINT_DONE,
  VLIB_MAINT_FAILED,
} vlib_maintenance_state_t;

typedef struct vlib_maintenance_job
{
  u64 id;
  u64 generation;
  u64 barriers;
  f64 started, finished;
  vlib_maintenance_kind_t kind;
  vlib_maintenance_state_t state;
  char source[16], target[256], action[64], detail[256];
  void *data;
  /* Return RUNNING to yield. The owner releases data on completion. */
  vlib_maintenance_state_t (*step) (struct vlib_maintenance_job *job);
} vlib_maintenance_job_t;

typedef void (*vlib_maintenance_worker_t) (vlib_main_t *vm, void *data);
typedef void (*vlib_maintenance_notify_t) (const vlib_maintenance_job_t *job);

extern u64 vlib_maintenance_generation;
void vlib_maintenance_apply (vlib_main_t *vm);
__clib_export u64 vlib_maintenance_submit (const vlib_maintenance_job_t *request);
__clib_export const vlib_maintenance_job_t *vlib_maintenance_find (u64 id);
__clib_export void vlib_maintenance_history (vlib_main_t *vm, vlib_maintenance_kind_t kind);
__clib_export void vlib_maintenance_notify (vlib_maintenance_notify_t callback);
/* Only the active job may publish. Keep data alive until all threads have acknowledged. */
__clib_export u64 vlib_maintenance_publish (vlib_maintenance_worker_t callback, void *data);
__clib_export int vlib_maintenance_pending (u64 generation);
__clib_export void vlib_maintenance_defer (vlib_maintenance_job_t *job);
__clib_export vlib_maintenance_state_t vlib_maintenance_fail (vlib_maintenance_job_t *job,
							      clib_error_t *error);
#endif
