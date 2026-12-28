/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <vnet/vnet.h>
#include <vnet/bonding/node.h>
#include <vnet/interface/recovery.h>
#include <vnet/interface/rx_queue_funcs.h>

static const vnet_recovery_policy_t default_policy = { .retries = 3,
						       .cooldown = 60,
						       .delays = { 1, 5, 15 } };
static const vnet_recovery_ops_t **protocols;
static vlib_node_registration_t recovery_process;
static uword *monitored;

typedef struct
{
  vnet_recovery_target_t target;
  const vnet_recovery_ops_t **ops;
  u32 output_node, tx_node;
  u8 full, protocol_only, deleted;
} recovery_work_t;

typedef struct
{
  vnet_recovery_policy_t policy;
  recovery_work_t *pending;
  u64 last_id, attempts;
  u8 *last_result;
  const vnet_recovery_ops_t *retry;
  const vnet_recovery_ops_t **isolated;
  f64 next_attempt;
  u8 failures, exhausted;
} recovery_state_t;

static recovery_state_t *interfaces;

static void
clear_interface_state (u32 sw_if_index)
{
  vec_validate (interfaces, sw_if_index);
  recovery_state_t *state = &interfaces[sw_if_index];
  if (state->pending)
    clib_atomic_store_rel_n (&state->pending->deleted, 1);
  if (state->policy.enabled)
    monitored = clib_bitmap_set (monitored, sw_if_index, 0);
  vec_free (state->isolated);
  vec_free (state->last_result);
  *state = (recovery_state_t) { .policy = default_policy };
}

void
vnet_recovery_forget (u32 sw_if_index)
{
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnet_get_main (), sw_if_index);
  clear_interface_state (sw_if_index);
  clib_atomic_store_rel_n (&hw->recovery_isolated, 0);
}

static clib_error_t *
recovery_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  clear_interface_state (sw_if_index);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (recovery_interface_add_del);

void
vnet_recovery_register_protocol (const vnet_recovery_ops_t *ops)
{
  vec_add1 (protocols, ops);
}

vnet_recovery_policy_t
vnet_recovery_get (u32 sw_if_index)
{
  return interfaces[sw_if_index].policy;
}

clib_error_t *
vnet_recovery_set (u32 sw_if_index, vnet_recovery_policy_t policy)
{
  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw_if_index))
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_SW_IF_INDEX, 0, "unknown interface");
  for (u32 index = 0; index < ARRAY_LEN (policy.delays); index++)
    if (!policy.delays[index])
      policy.delays[index] = default_policy.delays[index];
  if (policy.retries > ARRAY_LEN (policy.delays))
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0, "retries must be 0 to 3");

  recovery_state_t *state = &interfaces[sw_if_index];
  if (policy.enabled != state->policy.enabled)
    {
      monitored = clib_bitmap_set (monitored, sw_if_index, policy.enabled);
      if (policy.enabled)
	vlib_process_signal_event (vlib_get_main (), recovery_process.index, 1, 0);
    }
  state->policy = policy;
  if (state->retry && state->failures > policy.retries)
    {
      state->exhausted = 1;
      state->retry = 0;
      state->next_attempt = 0;
    }
  return 0;
}

static vnet_recovery_target_t
recovery_target (u32 sw_if_index, int automatic)
{
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnet_get_main (), sw_if_index);
  return (vnet_recovery_target_t) { .sw_if_index = sw_if_index,
				    .hw_if_index = hw->hw_if_index,
				    .dev_instance = hw->dev_instance,
				    .automatic = automatic };
}

static int
applicable (const vnet_recovery_ops_t *ops, const vnet_recovery_target_t *target)
{
  return ops && (!ops->applies || ops->applies (target));
}

static const vnet_recovery_ops_t *
recovery_driver (const vnet_recovery_target_t *target)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hw = vnet_get_hw_interface (vnm, target->hw_if_index);
  if (hw->sw_if_index != target->sw_if_index)
    return 0;
  const vnet_recovery_ops_t *driver = vnet_get_device_class (vnm, hw->dev_class_index)->recovery;
  return applicable (driver, target) ? driver : 0;
}

static int
requires_driver (const vnet_recovery_target_t *target)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hw = vnet_get_hw_interface (vnm, target->hw_if_index);
  vnet_device_class_t *device = vnet_get_device_class (vnm, hw->dev_class_index);
  return hw->sw_if_index == target->sw_if_index &&
	 (device->recovery || hw->input_node_index || vec_len (hw->rx_queue_indices) ||
	  vec_len (hw->tx_queue_indices) || device->set_link_speed_function ||
	  device->set_rss_queues_function);
}

static int
last_active_member (u32 sw_if_index)
{
  member_if_t *member = bond_get_member_by_sw_if_index (sw_if_index);
  if (!member)
    return 0;
  bond_if_t *bond = bond_get_bond_if_by_dev_instance (member->bif_dev_instance);
  clib_spinlock_lock_if_init (&bond->lockp);
  int last = vec_len (bond->active_members) == 1 && bond->active_members[0] == sw_if_index;
  clib_spinlock_unlock_if_init (&bond->lockp);
  return last;
}

static clib_error_t *
select_operations (recovery_work_t *work, const vnet_recovery_request_t *request)
{
  const vnet_recovery_target_t *target = &work->target;
  const char *scope = request->scope;
  int driver_only = !strcmp (scope, "driver");
  int protocol_only = !strcmp (scope, "protocol");
  work->protocol_only = protocol_only;
  work->full = !strcmp (scope, "full");
  if (!(work->full || protocol_only || driver_only) ||
      protocol_only != !!(request->protocol && request->protocol[0]))
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0, "invalid recovery scope");

  if (!protocol_only)
    {
      const vnet_recovery_ops_t *driver = recovery_driver (target);
      if (driver)
	vec_add1 (work->ops, driver);
      else if (driver_only || requires_driver (target))
	return clib_error_return_code (0, VNET_API_ERROR_UNSUPPORTED, 0,
				       "driver does not support recovery");
    }

  if (!driver_only)
    {
      const vnet_recovery_ops_t **protocol;
      vec_foreach (protocol, protocols)
	if ((work->full || !strcmp ((*protocol)->name, request->protocol)) &&
	    applicable (*protocol, target))
	  vec_add1 (work->ops, *protocol);
      if (protocol_only && !vec_len (work->ops))
	return clib_error_return_code (0, VNET_API_ERROR_UNSUPPORTED, 0,
				       "protocol not available on interface");
    }
  const vnet_recovery_ops_t **isolated;
  vec_foreach (isolated, interfaces[target->sw_if_index].isolated)
    if (applicable (*isolated, target) && vec_search (work->ops, *isolated) == ~0)
      return clib_error_return_code (0, VNET_API_ERROR_BUSY, 0, "%s remains isolated",
				     (*isolated)->name);
  return 0;
}

/* Shared encapsulation nodes have private runtime layouts. Only refresh
 * per-interface nodes created with the standard output template. */
static void
refresh_output (vlib_main_t *vm, void *data)
{
  recovery_work_t *work = data;
  if (clib_atomic_load_acq_n (&work->deleted))
    return;
  u32 nodes[] = { work->output_node, work->tx_node };
  for (u32 index = 0; index < ARRAY_LEN (nodes); index++)
    {
      vnet_interface_output_runtime_t *runtime = vlib_node_get_runtime_data (vm, nodes[index]);
      runtime->sw_if_index = work->target.sw_if_index;
      runtime->hw_if_index = work->target.hw_if_index;
      runtime->dev_instance = work->target.dev_instance;
      runtime->is_deleted = 0;
    }
}

static clib_error_t *
refresh_forwarding (const vnet_recovery_target_t *target)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_interface_main_t *im = &vnm->interface_main;
  vnet_hw_interface_t *hw = vnet_get_hw_interface (vnm, target->hw_if_index);
  u32 index = target->sw_if_index;
  vnet_if_update_lookup_tables (vnm, index);
  if (im->hw_if_index_by_sw_if_index[index] != target->hw_if_index ||
      im->if_out_arc_end_next_index_by_sw_if_index[index] != hw->if_out_arc_end_node_next_index)
    return clib_error_return (0, "forwarding lookup verification failed");
  return 0;
}

static clib_error_t *
check_target (const recovery_work_t *work)
{
  const vnet_recovery_target_t *target = &work->target;
  const vnet_recovery_ops_t **operation;
  vec_foreach (operation, work->ops)
    {
      if (!applicable (*operation, target))
	return clib_error_return (0, "%s no longer applies", (*operation)->name);
      if ((*operation)->check)
	{
	  clib_error_t *error = (*operation)->check (target);
	  if (error)
	    return error;
	}
    }
  return 0;
}

static int
automatic_eligible (u32 index)
{
  return interfaces[index].policy.enabled &&
	 vnet_sw_interface_is_admin_up (vnet_get_main (), index) && !last_active_member (index);
}

/* A queued fault may clear before this job starts. Once isolation begins,
 * finish the active job even if automatic monitoring has been disabled. */
static int
automatic_still_needed (const recovery_work_t *work)
{
  u32 index = work->target.sw_if_index;
  const vnet_recovery_ops_t *operation = work->ops[0];
  return !interfaces[index].exhausted && automatic_eligible (index) &&
	 applicable (operation, &work->target) &&
	 (interfaces[index].retry || operation->fault (&work->target));
}

static void
isolate (const recovery_work_t *work, int enable)
{
  vnet_main_t *vnm = vnet_get_main ();
  const vnet_recovery_ops_t *driver = recovery_driver (&work->target);
  const vnet_recovery_ops_t **operation;
  vec_foreach (operation, work->ops)
    {
      if ((*operation)->isolate)
	(*operation)->isolate (&work->target, enable);
      else if (*operation == driver)
	{
	  vnet_hw_interface_t *hw = vnet_get_hw_interface (vnm, work->target.hw_if_index);
	  clib_atomic_store_rel_n (&hw->recovery_isolated, enable);
	  if (!enable)
	    {
	      u32 *queue;
	      vec_foreach (queue, hw->rx_queue_indices)
		vnet_hw_if_rx_queue_set_int_pending (vnm, *queue);
	    }
	}
    }
}

static void
begin_recovery (vlib_maintenance_job_t *job, recovery_work_t *work)
{
  vnet_hw_interface_t *hw = vnet_get_hw_interface (vnet_get_main (), work->target.hw_if_index);
  if (work->full && hw->sw_if_index == work->target.sw_if_index && hw->output_node_index &&
      hw->tx_node_index)
    {
      vlib_node_t *output = vlib_get_node (vlib_get_main (), hw->output_node_index);
      if (output->format_trace == format_vnet_interface_output_trace)
	{
	  work->output_node = hw->output_node_index;
	  work->tx_node = hw->tx_node_index;
	}
    }
  isolate (work, 1);
  recovery_state_t *state = &interfaces[work->target.sw_if_index];
  vec_free (state->isolated);
  state->isolated = vec_dup (work->ops);
  job->generation = vlib_maintenance_publish (work->output_node ? refresh_output : 0, work);
}

static clib_error_t *
validate_identity (const recovery_work_t *work)
{
  if (clib_atomic_load_acq_n (&work->deleted))
    return clib_error_return (0, "interface deleted");
  const vnet_recovery_target_t *target = &work->target;
  vnet_hw_interface_t *hw =
    vnet_get_sup_hw_interface_api_visible_or_null (vnet_get_main (), target->sw_if_index);
  if (!hw || hw->hw_if_index != target->hw_if_index || hw->dev_instance != target->dev_instance)
    return clib_error_return (0, "interface identity changed");
  return 0;
}

static clib_error_t *
reset_and_verify (recovery_work_t *work)
{
  const vnet_recovery_ops_t **operation;
  clib_error_t *error;
  vec_foreach (operation, work->ops)
    {
      if (!applicable (*operation, &work->target))
	return clib_error_return (0, "%s no longer applies", (*operation)->name);
      error = (*operation)->reset (&work->target);
      if (error)
	return error;
      if ((error = validate_identity (work)))
	return error;
    }
  if (work->full && (error = refresh_forwarding (&work->target)))
    return error;
  vec_foreach (operation, work->ops)
    {
      if (!applicable (*operation, &work->target))
	return clib_error_return (0, "%s no longer applies", (*operation)->name);
      if ((*operation)->verify && (error = (*operation)->verify (&work->target)))
	return error;
      if ((error = validate_identity (work)))
	return error;
    }
  isolate (work, 0);
  return 0;
}

static void
remember_result (recovery_state_t *state, const vlib_maintenance_job_t *job, int success)
{
  vec_reset_length (state->last_result);
  state->last_result = format (state->last_result, " job %llu %s %s %s %s", job->id, job->source,
			       job->action, success ? "done" : "failed", job->detail);
  state->pending = 0;
}

static void
record_attempt (recovery_work_t *work, const vlib_maintenance_job_t *job, int success)
{
  recovery_state_t *state = &interfaces[work->target.sw_if_index];
  f64 now = vlib_time_now (vlib_get_main ());
  remember_result (state, job, success);
  state->attempts++;
  if (success)
    {
      vec_free (state->isolated);
      state->next_attempt = now + state->policy.cooldown;
      state->failures = state->exhausted = 0;
      state->retry = 0;
      return;
    }
  if (!work->target.automatic)
    return;
  state->failures++;
  if (state->failures > state->policy.retries)
    {
      state->exhausted = 1;
      state->retry = 0;
      return;
    }
  state->next_attempt = now + state->policy.delays[state->failures - 1];
  state->retry = work->ops[0];
}

static void
free_work (recovery_work_t *work)
{
  vec_free (work->ops);
  clib_mem_free (work);
}

static int
same_scope (const recovery_work_t *pending, const vnet_recovery_request_t *request)
{
  if (pending->protocol_only)
    return !strcmp (request->scope, "protocol") && request->protocol &&
	   !strcmp (pending->ops[0]->name, request->protocol);
  return !strcmp (request->scope, pending->full ? "full" : "driver") &&
	 !(request->protocol && request->protocol[0]);
}

static vlib_maintenance_state_t
drain_recovery (vlib_maintenance_job_t *job)
{
  if (vlib_maintenance_pending (job->generation))
    return VLIB_MAINT_RUNNING;
  free_work (job->data);
  return VLIB_MAINT_FAILED;
}

static vlib_maintenance_state_t
recovery_step (vlib_maintenance_job_t *job)
{
  recovery_work_t *work = job->data;
  clib_error_t *error;
  /* A late worker can still access the publication after a timeout. */
  if (job->generation && vlib_maintenance_pending (job->generation))
    {
      if (vlib_time_now (vlib_get_main ()) - job->started < 5)
	return VLIB_MAINT_RUNNING;
      snprintf (job->detail, sizeof (job->detail), "worker acknowledgement timeout");
      if (!clib_atomic_load_acq_n (&work->deleted))
	record_attempt (work, job, 0);
      /* The interface may now be deleted and its node indices recycled. */
      clib_atomic_store_rel_n (&work->deleted, 1);
      job->step = drain_recovery;
      vlib_maintenance_defer (job);
      return VLIB_MAINT_FAILED;
    }
  error = validate_identity (work);
  if (!error && !job->generation && work->target.automatic && !automatic_still_needed (work))
    {
      snprintf (job->detail, sizeof (job->detail), "automatic recovery no longer required");
      remember_result (&interfaces[work->target.sw_if_index], job, 1);
      free_work (work);
      return VLIB_MAINT_DONE;
    }
  if (!error)
    error = check_target (work);
  if (!error && !job->generation)
    {
      begin_recovery (job, work);
      return VLIB_MAINT_RUNNING;
    }
  if (!error)
    error = reset_and_verify (work);
  vlib_maintenance_state_t result = error ? vlib_maintenance_fail (job, error) : VLIB_MAINT_DONE;
  if (result == VLIB_MAINT_DONE)
    snprintf (job->detail, sizeof (job->detail), "verified");
  if (!clib_atomic_load_acq_n (&work->deleted))
    record_attempt (work, job, result == VLIB_MAINT_DONE);
  free_work (work);
  return result;
}

clib_error_t *
vnet_recovery_submit (const vnet_recovery_request_t *request, u64 *id)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 index = request->sw_if_index;
  if (!vnet_sw_interface_is_api_valid (vnm, index))
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_SW_IF_INDEX, 0, "unknown interface");
  recovery_state_t *state = &interfaces[index];
  if (state->pending)
    {
      if (!same_scope (state->pending, request))
	return clib_error_return_code (0, VNET_API_ERROR_BUSY, 0, "interface recovery in progress");
      *id = state->last_id;
      return 0;
    }

  recovery_work_t *work = clib_mem_alloc (sizeof (*work));
  *work =
    (recovery_work_t) { .target = recovery_target (index, !strcmp (request->source, "automatic")) };
  clib_error_t *error = select_operations (work, request);
  if (error)
    {
      free_work (work);
      return error;
    }

  vlib_maintenance_job_t job = { .kind = VLIB_MAINT_RECOVERY, .data = work, .step = recovery_step };
  u8 *name = format (0, "%U%c", format_vnet_sw_if_index_name, vnm, index, 0);
  snprintf (job.target, sizeof (job.target), "%s", (char *) name);
  vec_free (name);
  snprintf (job.source, sizeof (job.source), "%s", request->source);
  snprintf (job.action, sizeof (job.action), "%s",
	    request->protocol && request->protocol[0] ? request->protocol : request->scope);
  *id = vlib_maintenance_submit (&job);
  if (!*id)
    {
      free_work (work);
      return clib_error_return_code (0, VNET_API_ERROR_LIMIT_EXCEEDED, 0, "maintenance queue full");
    }
  state->pending = work;
  state->last_id = *id;
  return 0;
}

static const vnet_recovery_ops_t *
detect_fault (const vnet_recovery_target_t *target, const vnet_recovery_ops_t *driver)
{
  if (driver && driver->fault && driver->fault (target))
    return driver;
  const vnet_recovery_ops_t **protocol;
  vec_foreach (protocol, protocols)
    if ((*protocol)->fault && applicable (*protocol, target) && (*protocol)->fault (target))
      return *protocol;
  return 0;
}

static void
monitor_interface (u32 index, f64 now)
{
  recovery_state_t *state = &interfaces[index];
  if (state->pending || state->exhausted || now < state->next_attempt ||
      !vnet_sw_interface_is_api_valid (vnet_get_main (), index) || !automatic_eligible (index))
    return;

  vnet_recovery_target_t target = recovery_target (index, 1);
  const vnet_recovery_ops_t *driver = recovery_driver (&target);
  const vnet_recovery_ops_t *operation = state->retry;
  if (operation && !applicable (operation, &target))
    {
      state->retry = 0;
      state->failures = 0;
      return;
    }
  if (!operation)
    operation = detect_fault (&target, driver);
  if (!operation)
    return;

  vnet_recovery_request_t request = { .sw_if_index = index,
				      .source = "automatic",
				      .scope = operation == driver ? "driver" : "protocol",
				      .protocol = operation == driver ? 0 : operation->name };
  u64 id;
  clib_error_t *error = vnet_recovery_submit (&request, &id);
  if (error)
    {
      state->next_attempt = now + state->policy.delays[0];
      clib_error_report (error);
    }
}

/* Backoff runs outside the shared maintenance queue, so an unhealthy port
 * cannot delay other recoveries or patches while its retry timer runs. */
static uword
monitor_recovery (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  while (1)
    {
      if (clib_bitmap_is_zero (monitored))
	vlib_process_wait_for_event (vm);
      else
	vlib_process_wait_for_event_or_clock (vm, 0.2);
      vlib_process_get_events (vm, 0);
      f64 now = vlib_time_now (vm);
      u32 index;
      clib_bitmap_foreach (index, monitored)
	monitor_interface (index, now);
    }
  return 0;
}

VLIB_REGISTER_NODE (recovery_process, static) = {
  .name = "interface-recovery-process",
  .type = VLIB_NODE_TYPE_PROCESS,
  .function = monitor_recovery,
};

static u8 *
format_capabilities (u8 *text, u32 index)
{
  vnet_recovery_target_t target = recovery_target (index, 0);
  const vnet_recovery_ops_t *driver = recovery_driver (&target);
  text =
    format (text, "%U full %s driver %s", format_vnet_sw_if_index_name, vnet_get_main (), index,
	    driver || !requires_driver (&target) ? "yes" : "no", driver ? driver->name : "none");
  const vnet_recovery_ops_t **protocol;
  vec_foreach (protocol, protocols)
    if (applicable (*protocol, &target))
      text = format (text, " protocol %s", (*protocol)->name);
  return text;
}

static u8 *
format_dependencies (u8 *text, u32 index)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, index);
  if (hw->sw_if_index != index)
    return format (text, " parent %U", format_vnet_sw_if_index_name, vnm, hw->sw_if_index);
  u32 id, sub;
  hash_foreach (
    id, sub, hw->sub_interface_sw_if_index_by_id,
    ({ text = format (text, " subinterface %u %U", id, format_vnet_sw_if_index_name, vnm, sub); }));
  member_if_t *member = bond_get_member_by_sw_if_index (index);
  if (member)
    {
      bond_if_t *parent = bond_get_bond_if_by_dev_instance (member->bif_dev_instance);
      text = format (text, " bond %U", format_vnet_sw_if_index_name, vnm, parent->sw_if_index);
    }
  bond_if_t *bond = bond_get_bond_if_by_sw_if_index (index);
  if (bond)
    {
      u32 *child;
      vec_foreach (child, bond->members)
	text = format (text, " member %U", format_vnet_sw_if_index_name, vnm, *child);
    }
  return text;
}

u8 *
format_vnet_recovery (u8 *text, va_list *args)
{
  u32 index = va_arg (*args, u32);
  recovery_state_t *state = &interfaces[index];
  const vlib_maintenance_job_t *job = vlib_maintenance_find (state->last_id);
  static const char *names[] = { "queued", "running", "done", "failed" };
  text = format_capabilities (text, index);
  text = format (text, " automatic %s retries %u cooldown %u failures %u isolated %u",
		 state->policy.enabled ? "enabled" : "disabled", state->policy.retries,
		 state->policy.cooldown, state->failures, vec_len (state->isolated) != 0);
  if (state->exhausted)
    text = format (text, " exhausted");
  else if (state->retry)
    text = format (text, " retry %s", state->retry->name);
  if (state->next_attempt > vlib_time_now (vlib_get_main ()))
    text = format (text, " next in %.2fs", state->next_attempt - vlib_time_now (vlib_get_main ()));
  text = format (text, " attempts %llu", state->attempts);
  if (job)
    text = format (text, " job %llu %s %s %s %s", job->id, job->source, job->action,
		   names[job->state], job->detail);
  else if (state->last_result)
    text = format (text, "%v", state->last_result);
  text = format (text, " delays %u %u %u", state->policy.delays[0], state->policy.delays[1],
		 state->policy.delays[2]);
  return format_dependencies (text, index);
}

static clib_error_t *
reinit_interface (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  vnet_recovery_request_t request = { .source = "cli", .scope = "full" };
  char protocol[64];
  if (!unformat (input, "%U", unformat_vnet_sw_interface, vnet_get_main (), &request.sw_if_index))
    return clib_error_return (0, "expected interface");
  if (unformat (input, "driver"))
    request.scope = "driver";
  else if (unformat (input, "protocol %U", unformat_c_string_array, protocol,
		     (u32) sizeof (protocol)))
    {
      request.scope = "protocol";
      request.protocol = protocol;
    }
  else
    unformat (input, "full");
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected driver, protocol <name> or full");
  u64 id;
  clib_error_t *error = vnet_recovery_submit (&request, &id);
  if (!error)
    vlib_cli_output (vm, "job %llu", id);
  return error;
}

VLIB_CLI_COMMAND (reinit_interface_command, static) = {
  .path = "reinit interface",
  .short_help = "reinit interface <interface> [driver | protocol <name> | full]",
  .function = reinit_interface,
  .is_mp_safe = 1,
};

static clib_error_t *
set_recovery (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 index, retries;
  if (!unformat (input, "%U", unformat_vnet_sw_interface, vnet_get_main (), &index))
    return clib_error_return (0, "expected interface");
  vnet_recovery_policy_t policy = vnet_recovery_get (index);
  if (unformat (input, "enable"))
    policy.enabled = 1;
  else if (unformat (input, "disable"))
    policy.enabled = 0;
  else if (unformat (input, "retries %u", &retries))
    {
      if (retries > ARRAY_LEN (policy.delays))
	return clib_error_return (0, "retries must be 0 to 3");
      policy.retries = retries;
    }
  else if (!unformat (input, "cooldown %u", &policy.cooldown) &&
	   !unformat (input, "delays %u %u %u", &policy.delays[0], &policy.delays[1],
		      &policy.delays[2]))
    return clib_error_return (0, "expected enable, disable, retries, delays or cooldown");
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unexpected parameter");
  return vnet_recovery_set (index, policy);
}

VLIB_CLI_COMMAND (set_recovery_command, static) = {
  .path = "set interface recovery",
  .short_help = "set interface recovery <interface> enable|disable|retries <0-3>|cooldown "
		"<seconds>|delays <s1> <s2> <s3>",
  .function = set_recovery,
  .is_mp_safe = 1,
};

static clib_error_t *
show_recovery (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 index = ~0;
  int history = unformat (input, "history");
  int capabilities = !history && unformat (input, "capabilities");
  if (!history && !capabilities && unformat (input, "%U", unformat_vnet_sw_interface, vnm, &index))
    unformat (input, "details");
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected interface, history or capabilities");
  if (history)
    {
      vlib_maintenance_history (vm, VLIB_MAINT_RECOVERY);
      return 0;
    }
  if (index != ~0)
    {
      vlib_cli_output (vm, "%U", format_vnet_recovery, index);
      return 0;
    }
  vnet_sw_interface_t *sw;
  pool_foreach (sw, vnm->interface_main.sw_interfaces)
    {
      if (!vnet_swif_is_api_visible (sw))
	continue;
      u8 *line = capabilities ? format_capabilities (0, sw->sw_if_index) :
				format (0, "%U", format_vnet_recovery, sw->sw_if_index);
      vlib_cli_output (vm, "%v", line);
      vec_free (line);
    }
  return 0;
}

VLIB_CLI_COMMAND (show_recovery_command, static) = {
  .path = "show interface recovery",
  .short_help = "show interface recovery [<interface> details | history | capabilities]",
  .function = show_recovery,
  .is_mp_safe = 1,
};
