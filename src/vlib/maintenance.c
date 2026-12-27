/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <vlib/maintenance.h>
#include <vlib/stats/stats.h>

#define MAINT_HISTORY 256

static vlib_node_registration_t maintenance_process;
static vlib_maintenance_job_t jobs[MAINT_HISTORY];
static vlib_maintenance_job_t deferred;
static u64 last_id, completed;
static vlib_maintenance_notify_t notify;
static vlib_log_class_t log_class;
static u32 completed_gauge, failed_gauge;
static u64 failures;

u64 vlib_maintenance_generation;
typedef struct
{
  vlib_maintenance_worker_t apply;
  void *data;
} maintenance_update_t;

/* Keep the preceding publication intact while a timed-out switch is undone. */
static maintenance_update_t updates[2];

u64
vlib_maintenance_publish (vlib_maintenance_worker_t callback, void *data)
{
  u64 next = vlib_maintenance_generation + 1;
  ASSERT (vlib_get_thread_index () == 0);
  ASSERT (next < 3 || !vlib_maintenance_pending (next - 2));
  updates[next % 2] = (maintenance_update_t) { callback, data };
  clib_atomic_store_rel_n (&vlib_maintenance_generation, next);
  for (u32 index = 1; index < vlib_get_n_threads (); index++)
    vlib_thread_wakeup (index);
  return next;
}

void
vlib_maintenance_apply (vlib_main_t *vm)
{
  u64 generation = clib_atomic_load_acq_n (&vlib_maintenance_generation);
  maintenance_update_t update = updates[generation % 2];
  if (update.apply)
    update.apply (vm, update.data);
  clib_atomic_store_rel_n (&vm->maintenance_generation, generation);
}

int
vlib_maintenance_pending (u64 generation)
{
  int pending = 0;
  for (u32 index = 0; index < vlib_get_n_threads (); index++)
    if (clib_atomic_load_acq_n (&vlib_get_main_by_index (index)->maintenance_generation) <
	generation)
      {
	pending++;
	/* A worker can enter epoll after the original wakeup. */
	if (index)
	  vlib_thread_wakeup (index);
      }
  return pending;
}

void
vlib_maintenance_defer (vlib_maintenance_job_t *job)
{
  ASSERT (job->id == completed + 1 && !deferred.step);
  /* Keep the worker-visible data alive beyond terminal notification. The
     public history must not change as late acknowledgements arrive. */
  deferred = *job;
}

u64
vlib_maintenance_submit (const vlib_maintenance_job_t *request)
{
  ASSERT (!vlib_get_thread_index ());
  if (deferred.step || last_id - completed == MAINT_HISTORY)
    return 0;
  u64 id = ++last_id;
  vlib_maintenance_job_t *job = &jobs[id % MAINT_HISTORY];
  *job = *request;
  job->id = id;
  job->state = VLIB_MAINT_QUEUED;
  if (id == completed + 1)
    vlib_process_signal_event (vlib_get_main (), maintenance_process.index, 1, 0);
  return id;
}

const vlib_maintenance_job_t *
vlib_maintenance_find (u64 id)
{
  return id && jobs[id % MAINT_HISTORY].id == id ? &jobs[id % MAINT_HISTORY] : 0;
}

void
vlib_maintenance_notify (vlib_maintenance_notify_t callback)
{
  notify = callback;
}

void
vlib_maintenance_history (vlib_main_t *vm, vlib_maintenance_kind_t kind)
{
  for (u64 id = last_id; id && last_id - id < MAINT_HISTORY; id--)
    {
      const vlib_maintenance_job_t *job = vlib_maintenance_find (id);
      if (job->kind == kind)
	vlib_cli_output (vm, "job %llu %s %s %s state %u generation %llu %.6f-%.6f %s", id,
			 job->source, job->action, job->target, job->state, job->generation,
			 job->started, job->finished, job->detail);
    }
}

vlib_maintenance_state_t
vlib_maintenance_fail (vlib_maintenance_job_t *job, clib_error_t *error)
{
  u8 *message = format (0, "%U%c", format_clib_error, error, 0);
  snprintf (job->detail, sizeof (job->detail), "%s", (char *) message);
  vec_free (message);
  clib_error_free (error);
  return VLIB_MAINT_FAILED;
}

static void
run_job (vlib_main_t *vm, vlib_maintenance_job_t *job)
{
  if (job->state == VLIB_MAINT_QUEUED)
    {
      job->started = vlib_time_now (vm);
      job->barriers = vlib_worker_threads[0].barrier_sync_count;
      job->state = VLIB_MAINT_RUNNING;
    }
  job->state = job->step (job);
  if (job->state == VLIB_MAINT_RUNNING)
    return;

  job->finished = vlib_time_now (vm);
  job->barriers = vlib_worker_threads[0].barrier_sync_count - job->barriers;
  job->data = 0;
  job->step = 0;
  completed++;
  vlib_stats_set_gauge (completed_gauge, completed);
  if (job->state == VLIB_MAINT_FAILED)
    vlib_stats_set_gauge (failed_gauge, ++failures);
  vlib_log (job->state == VLIB_MAINT_FAILED ? VLIB_LOG_LEVEL_ERR : VLIB_LOG_LEVEL_NOTICE, log_class,
	    "job %llu %s %s %s generation %llu state %u elapsed %.6f %s", job->id, job->source,
	    job->action, job->target, job->generation, job->state, job->finished - job->started,
	    job->detail);
  if (notify)
    notify (job);
}

static uword
maintenance_run (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  log_class = vlib_log_register_class ("maintenance", 0);
  completed_gauge = vlib_stats_add_gauge ("/maintenance/completed");
  failed_gauge = vlib_stats_add_gauge ("/maintenance/failed");
  while (1)
    {
      if (!deferred.step && completed == last_id)
	vlib_process_wait_for_event (vm);
      else
	vlib_process_wait_for_event_or_clock (vm, 0.01);
      vlib_process_get_events (vm, 0);
      if (deferred.step)
	{
	  if (deferred.step (&deferred) == VLIB_MAINT_RUNNING)
	    continue;
	  vlib_log (VLIB_LOG_LEVEL_NOTICE, log_class, "job %llu drained: %s", deferred.id,
		    deferred.detail);
	  deferred = (vlib_maintenance_job_t) {};
	}
      if (completed != last_id)
	run_job (vm, &jobs[(completed + 1) % MAINT_HISTORY]);
    }
  return 0;
}

VLIB_REGISTER_NODE (maintenance_process, static) = {
  .function = maintenance_run,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "maintenance-process",
  .process_log2_n_stack_bytes = 18,
};
