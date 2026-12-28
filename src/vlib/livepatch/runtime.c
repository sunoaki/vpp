/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <pthread.h>
#include <vlib/livepatch/runtime.h>
#include <vppinfra/livepatch.h>

typedef struct
{
  u32 index;
  vlib_node_function_t *function;
  vlib_node_function_t *original;
} node_binding_t;

typedef struct vlib_patch_token
{
  node_binding_t *nodes;
  void **slots;
  u32 readers;
} patch_version_t;

typedef struct
{
  const vpp_patch_t *patch;
  int active, executed;
  u64 generation;
} patch_entry_t;

typedef enum
{
  PATCH_START,
  PATCH_MIGRATING,
  PATCH_SWITCHING,
  PATCH_UNDO,
  PATCH_DRAINING,
} patch_phase_t;

typedef struct
{
  patch_phase_t phase;
  patch_entry_t *entry;
  patch_version_t *next;
  int enabling;
  f64 deadline;
} patch_request_t;

static patch_entry_t *entries;
static patch_version_t base_version;
static patch_version_t *active = &base_version, *candidate;
static patch_version_t *published = &base_version;
static __thread patch_version_t *local_version;
static pthread_mutex_t publication_lock = PTHREAD_MUTEX_INITIALIZER;

vlib_patch_token_t *
vlib_patch_acquire (int external)
{
  pthread_mutex_lock (&publication_lock);
  patch_version_t *version = external ? published : (local_version ? local_version : &base_version);
  __atomic_fetch_add (&version->readers, 1, __ATOMIC_RELAXED);
  pthread_mutex_unlock (&publication_lock);
  return version;
}

void
vlib_patch_invoke (vlib_patch_token_t *version, void (*callback) (void *), void *data)
{
  patch_version_t *previous = local_version;
  void **slots = vpp_patch_slots;
  local_version = version;
  vpp_patch_slots = version->slots;
  callback (data);
  vpp_patch_slots = slots;
  local_version = previous;
}

void
vlib_patch_release_token (vlib_patch_token_t *version)
{
  __atomic_fetch_sub (&version->readers, 1, __ATOMIC_RELEASE);
}

static int
valid_name (const char *name)
{
  return name && name[0] && name[0] != '.' && strlen (name) < 256 &&
	 !name[strspn (name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")];
}

const vpp_patch_t *
vlib_patch_at (u32 index, u64 *generation, u8 *enabled)
{
  if (index >= vec_len (entries))
    return 0;
  *generation = entries[index].generation;
  *enabled = entries[index].active;
  return entries[index].patch;
}

static patch_entry_t *
find_patch (const char *id)
{
  patch_entry_t *entry;
  vec_foreach (entry, entries)
    if (!strcmp (id, entry->patch->id))
      return entry;
  return 0;
}

static node_binding_t *
binding (patch_version_t *version, u32 index)
{
  if (!version)
    return 0;
  node_binding_t *item;
  vec_foreach (item, version->nodes)
    if (item->index == index)
      return item;
  return 0;
}

uintptr_t
vlib_patch_call_original (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  /* A bound node keeps the CPU variant selected when this version was built.
     Never follow the main thread's mutable node vector from a worker. */
  node_binding_t *item = binding (local_version, node->node_index);
  vlib_node_function_t *original =
    item ? item->original : vlib_get_node (vm, node->node_index)->function;
  return original (vm, node, frame);
}

int
vlib_patch_owns_node (u32 index)
{
  return binding (active, index) || binding (candidate, index);
}

static void
apply_version (vlib_main_t *vm, void *data)
{
  patch_version_t *version = data;
  node_binding_t *item;
  if (local_version)
    vec_foreach (item, local_version->nodes)
      vlib_node_get_runtime (vm, item->index)->function = item->original;
  if (version)
    vec_foreach (item, version->nodes)
      vlib_node_get_runtime (vm, item->index)->function = item->function;
  vpp_patch_slots = version ? version->slots : 0;
  local_version = version;
}

static u64
publish_version (patch_version_t *version)
{
  pthread_mutex_lock (&publication_lock);
  published = version;
  u64 generation = vlib_maintenance_publish (apply_version, version);
  pthread_mutex_unlock (&publication_lock);
  return generation;
}

void
vlib_patch_restore_nodes (vlib_main_t *vm)
{
  /* A refork clones the main thread's runtime, possibly mid-transition.
     Node descriptors retain the original CPU-specific functions. */
  patch_version_t *versions[] = { active, candidate };
  for (u32 index = 0; index < ARRAY_LEN (versions); index++)
    {
      if (!versions[index])
	continue;
      node_binding_t *item;
      vec_foreach (item, versions[index]->nodes)
	vlib_node_get_runtime (vm, item->index)->function = item->original;
    }
  apply_version (vm, local_version);
}

static void
free_version (patch_version_t *version)
{
  if (!version || version == &base_version)
    return;
  vec_free (version->slots);
  vec_free (version->nodes);
  clib_mem_free (version);
}

static int
static_node (const vlib_node_t *node, const char *name)
{
  if (!node || !node->index || node->type == VLIB_NODE_TYPE_PROCESS ||
      node->type == VLIB_NODE_TYPE_SCHED)
    return 0;
  for (vlib_node_registration_t *reg = vlib_get_global_main ()->node_registrations; reg;
       reg = reg->next_registration)
    if (reg->index == node->index && !strcmp (reg->name, name))
      return 1;
  return 0;
}

static clib_error_t *
add_target (patch_version_t *version, const vpp_patch_target_t *target)
{
  if (!strcmp (target->signature, "node"))
    {
      vlib_node_t *node = vlib_get_node_by_name (vlib_get_main (), (u8 *) target->name);
      if (!static_node (node, target->name))
	return clib_error_return (0, "invalid node %s", target->name);
      if (binding (version, node->index))
	return clib_error_return (0, "node conflict %s", target->name);
      node_binding_t item = { node->index, target->replacement, node->function };
      vec_add1 (version->nodes, item);
      return 0;
    }

  vpp_patch_function_t *match = 0;
  for (vpp_patch_function_t *fn = vpp_patch_functions; fn; fn = fn->next)
    if (!strcmp (fn->name, target->name))
      {
	if (match || strcmp (fn->signature, target->signature))
	  return clib_error_return (0, "ambiguous or incompatible function %s", target->name);
	match = fn;
      }
  if (!match)
    return clib_error_return (0, "unknown function %s", target->name);
  if (!version->slots)
    vec_validate (version->slots, vpp_patch_slot_count);
  if (version->slots[match->slot])
    return clib_error_return (0, "function conflict %s", match->name);
  version->slots[match->slot] = target->replacement;
  return 0;
}

static clib_error_t *
check_dependencies (const patch_request_t *request)
{
  patch_entry_t *entry;
  vec_foreach (entry, entries)
    {
      if (!(entry == request->entry ? request->enabling : entry->active))
	continue;
      for (const char *const *id = entry->patch->requires_ids; id && *id; id++)
	{
	  patch_entry_t *dep = find_patch (*id);
	  if (!dep || dep == entry || !dep->active || (dep == request->entry && !request->enabling))
	    return clib_error_return (0, "%s requires active %s", entry->patch->id, *id);
	}
    }
  return 0;
}

static clib_error_t *
build_version (patch_request_t *request)
{
  clib_error_t *error = check_dependencies (request);
  if (error)
    return error;
  vpp_patch_seal_registry ();
  request->next = clib_mem_alloc (sizeof (*request->next));
  *request->next = (patch_version_t) { 0 };
  patch_entry_t *entry;
  vec_foreach (entry, entries)
    {
      if (!(entry == request->entry ? request->enabling : entry->active))
	continue;
      for (u32 index = 0; index < entry->patch->count; index++)
	{
	  error = add_target (request->next, &entry->patch->targets[index]);
	  if (error)
	    return error;
	}
    }
  return 0;
}

static clib_error_t *
validate_descriptor (const vpp_patch_t *patch)
{
  if (!valid_name (patch->id) || find_patch (patch->id) || !patch->targets || !patch->count ||
      patch->count > VPP_LIVEPATCH_LIMIT)
    return clib_error_return (0, "invalid or duplicate patch descriptor");
  if ((patch->prepare || patch->migrate || patch->activate || patch->retire) && !patch->revert)
    return clib_error_return (0, "state migration requires revert");
  /* The CLI and API expose loaded descriptors even before target resolution. */
  for (u32 index = 0; index < patch->count; index++)
    {
      const vpp_patch_target_t *target = patch->targets + index;
      if (!target->name || !target->name[0] || !target->signature || !target->signature[0] ||
	  !target->replacement)
	return clib_error_return (0, "incomplete patch target %u", index);
    }
  if (patch->requires_ids)
    for (u32 index = 0; patch->requires_ids[index]; index++)
      {
	const char *id = patch->requires_ids[index];
	if (index >= VPP_LIVEPATCH_LIMIT || !valid_name (id) || !strcmp (id, patch->id))
	  return clib_error_return (0, "invalid patch dependency %u", index);
      }
  return 0;
}

static clib_error_t *
load_patch (vlib_maintenance_job_t *job)
{
  const vpp_patch_t *patch = 0;
  clib_error_t *error = vlib_patch_load (job, &patch);
  if (error)
    return error;
  error = validate_descriptor (patch);
  if (error)
    {
      vlib_patch_release (patch, 0);
      return error;
    }
  patch_entry_t entry = { .patch = patch };
  vec_add1 (entries, entry);
  snprintf (job->detail, sizeof (job->detail), "%s", patch->id);
  return 0;
}

static clib_error_t *abort_migration (const vpp_patch_t *patch);

static clib_error_t *
start_request (vlib_maintenance_job_t *job, patch_request_t *request)
{
  if (!strcmp (job->action, "load"))
    return load_patch (job);
  patch_entry_t *entry = find_patch (job->target);
  if (!entry)
    return clib_error_return (0, "unknown patch %s", job->target);
  if (!strcmp (job->action, "remove"))
    {
      if (entry->active)
	return clib_error_return (0, "revert %s first", job->target);
      vlib_patch_release (entry->patch, entry->executed);
      vec_del1 (entries, entry - entries);
      return 0;
    }
  request->entry = entry;
  request->enabling = strcmp (job->action, "revert") != 0;
  int validate = !strcmp (job->action, "validate");
  if (!validate && entry->active == request->enabling)
    return clib_error_return (0, "patch already in requested state");
  clib_error_t *error = build_version (request);
  if (error || validate)
    return error;
  candidate = request->next;
  entry->executed = 1;
  const vpp_patch_t *patch = entry->patch;
  request->deadline = vlib_time_now (vlib_get_main ()) + 60;
  if (request->enabling && patch->prepare && patch->prepare ())
    return abort_migration (patch);
  request->phase = PATCH_MIGRATING;
  return 0;
}

static clib_error_t *
abort_migration (const vpp_patch_t *patch)
{
  if (patch->revert && patch->revert ())
    return clib_error_return (0, "migration failed and state rollback failed");
  if (patch->retire)
    patch->retire ();
  return clib_error_return (0, "migration aborted");
}

static clib_error_t *
switch_version (vlib_maintenance_job_t *job, patch_request_t *request, f64 now)
{
  const vpp_patch_t *patch = request->entry->patch;
  if (request->enabling)
    {
      if (now >= request->deadline)
	return abort_migration (patch);
      int result = patch->migrate ? patch->migrate () : 0;
      if (result < 0 || vlib_time_now (vlib_get_main ()) >= request->deadline)
	return abort_migration (patch);
      if (result > 0)
	return 0;
      if (patch->activate &&
	  (patch->activate () || vlib_time_now (vlib_get_main ()) >= request->deadline))
	return abort_migration (patch);
    }
  else if (patch->revert && patch->revert ())
    return clib_error_return (0, "state rollback failed");
  job->generation = publish_version (request->next);
  request->phase = PATCH_SWITCHING;
  request->deadline = vlib_time_now (vlib_get_main ()) + 5;
  return 0;
}

static void
report_timeout (vlib_maintenance_job_t *job, u32 readers, const char *operation)
{
  u8 *missing = format (0, "%s timeout: %u callbacks, pending threads", operation, readers);
  for (u32 index = 0; index < vlib_get_n_threads (); index++)
    if (clib_atomic_load_acq_n (&vlib_get_main_by_index (index)->maintenance_generation) <
	job->generation)
      missing = format (missing, " %u", index);
  vec_add1 (missing, 0);
  snprintf (job->detail, sizeof (job->detail), "%s", (char *) missing);
  vec_free (missing);
}

static clib_error_t *
finish_switch (vlib_maintenance_job_t *job, patch_request_t *request, f64 now)
{
  int pending = vlib_maintenance_pending (job->generation);
  const vpp_patch_t *patch = request->entry->patch;
  patch_version_t *draining = request->phase == PATCH_SWITCHING ? active : request->next;
  u32 readers = clib_atomic_load_acq_n (&draining->readers);
  if (pending || readers)
    {
      if (request->phase == PATCH_SWITCHING && now > request->deadline)
	{
	  report_timeout (job, readers, "switch");
	  job->generation = publish_version (active);
	  request->phase = PATCH_UNDO;
	  request->deadline = now + 5;
	}
      else if (request->phase == PATCH_UNDO && now > request->deadline)
	{
	  report_timeout (job, readers, "rollback");
	  request->phase = PATCH_DRAINING;
	}
      return 0;
    }
  if (request->phase != PATCH_SWITCHING)
    {
      if (request->enabling && patch->revert && patch->revert ())
	return clib_error_return (0, "timeout and state rollback failed");
      if (!request->enabling && patch->activate && patch->activate ())
	return clib_error_return (0, "timeout and state reactivation failed");
      if (request->enabling && patch->retire)
	patch->retire ();
      return clib_error_return (0, "%s, previous version restored", job->detail);
    }
  free_version (active);
  active = request->next;
  request->next = 0;
  request->entry->active = request->enabling;
  request->entry->generation = job->generation;
  if (!request->enabling && patch->retire)
    patch->retire ();
  request->phase = PATCH_START;
  return 0;
}

static vlib_maintenance_state_t
patch_step (vlib_maintenance_job_t *job)
{
  patch_request_t *request = job->data;
  f64 now = vlib_time_now (vlib_get_main ());
  clib_error_t *error;
  if (request->phase == PATCH_START)
    error = start_request (job, request);
  else if (request->phase == PATCH_MIGRATING)
    error = switch_version (job, request, now);
  else
    {
      patch_phase_t phase = request->phase;
      error = finish_switch (job, request, now);
      if (phase == PATCH_UNDO && request->phase == PATCH_DRAINING)
	{
	  vlib_maintenance_defer (job);
	  return VLIB_MAINT_FAILED;
	}
    }
  if (!error && request->phase != PATCH_START)
    return VLIB_MAINT_RUNNING;
  candidate = 0;
  free_version (request->next);
  clib_mem_free (request);
  return error ? vlib_maintenance_fail (job, error) : VLIB_MAINT_DONE;
}

clib_error_t *
vlib_patch_request (const char *action, const char *target, const char *source, u64 *id)
{
  if (!valid_name (target) ||
      (strcmp (action, "load") && strcmp (action, "validate") && strcmp (action, "enable") &&
       strcmp (action, "revert") && strcmp (action, "remove")))
    return clib_error_return (0, "invalid livepatch action or target");
  patch_request_t *request = clib_mem_alloc (sizeof (*request));
  *request = (patch_request_t) { 0 };
  vlib_maintenance_job_t job = { .kind = VLIB_MAINT_PATCH, .step = patch_step, .data = request };
  snprintf (job.source, sizeof (job.source), "%s", source);
  snprintf (job.action, sizeof (job.action), "%s", action);
  snprintf (job.target, sizeof (job.target), "%s", target);
  *id = vlib_maintenance_submit (&job);
  if (*id)
    return 0;
  clib_mem_free (request);
  return clib_error_return (0, "maintenance queue full");
}

static clib_error_t *
patch_cli (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u8 *action = 0, *target = 0;
  u64 id;
  clib_error_t *error;
  if (!unformat (input, "%s %s", &action, &target) ||
      unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    error = clib_error_return (0, "expected action and target");
  else
    error = vlib_patch_request ((char *) action, (char *) target, "cli", &id);
  vec_free (action);
  vec_free (target);
  if (!error)
    vlib_cli_output (vm, "job %llu", id);
  return error;
}

VLIB_CLI_COMMAND (patch_command, static) = {
  .path = "livepatch",
  .short_help = "livepatch load|validate|enable|revert|remove <target>",
  .function = patch_cli,
  .is_mp_safe = 1,
};

static clib_error_t *
show_patch (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (unformat (input, "history"))
    {
      vlib_maintenance_history (vm, VLIB_MAINT_PATCH);
      return 0;
    }
  if (unformat (input, "functions"))
    {
      u8 *filter = 0;
      unformat (input, "%s", &filter);
      for (vpp_patch_function_t *fn = vpp_patch_functions; fn; fn = fn->next)
	if (!filter || strstr (fn->name, (char *) filter))
	  vlib_cli_output (vm, "%s %s", fn->name, fn->signature);
      vec_free (filter);
      return 0;
    }
  u8 *name = 0;
  patch_entry_t *entry;
  if (unformat (input, "%s", &name))
    {
      entry = find_patch ((char *) name);
      vec_free (name);
      if (!entry || !unformat (input, "details"))
	return clib_error_return (0, "expected <patch-id> details");
      for (u32 index = 0; index < entry->patch->count; index++)
	vlib_cli_output (vm, "%s %s", entry->patch->targets[index].name,
			 entry->patch->targets[index].signature);
      return 0;
    }
  vlib_cli_output (vm, "build %s", VPP_PATCH_BUILD);
  vec_foreach (entry, entries)
    vlib_cli_output (vm, "%s %s generation %llu", entry->patch->id,
		     entry->active ? "active" : "loaded", entry->generation);
  return 0;
}

VLIB_CLI_COMMAND (show_patch_command, static) = {
  .path = "show livepatch",
  .short_help = "show livepatch [functions [substring]|history|<patch-id> details]",
  .function = show_patch,
  .is_mp_safe = 1,
};
