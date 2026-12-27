/* SPDX-License-Identifier: Apache-2.0 */
#include <vlib/livepatch/runtime.h>
#include <vnet/vnet.h>
#include <vnet/api_errno.h>
#include <vlibmemory/api.h>
#include <vpp/api/livepatch.api_enum.h>
#include <vpp/api/livepatch.api_types.h>

static u16 msg_id_base;
static u32 *subscribers;
#define REPLY_MSG_ID_BASE msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_livepatch_request_t_handler (vl_api_livepatch_request_t *mp)
{
  vl_api_livepatch_request_reply_t *rmp;
  u64 id = 0;
  int rv = VNET_API_ERROR_UNIMPLEMENTED;
#if VPP_ENABLE_LIVEPATCH
  rv = VNET_API_ERROR_INVALID_VALUE;
  if (memchr (mp->action, 0, sizeof (mp->action)) && memchr (mp->target, 0, sizeof (mp->target)))
    {
      clib_error_t *error =
	vlib_patch_request ((char *) mp->action, (char *) mp->target, "api", &id);
      if (error)
	clib_error_free (error);
      else
	rv = 0;
    }
#endif
  REPLY_MACRO2 (VL_API_LIVEPATCH_REQUEST_REPLY, ({ rmp->job_id = clib_host_to_net_u64 (id); }));
}

static void
vl_api_livepatch_dump_t_handler (vl_api_livepatch_dump_t *mp)
{
#if VPP_ENABLE_LIVEPATCH
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  u64 generation;
  u8 enabled;
  for (u32 index = 0;; index++)
    {
      const vpp_patch_t *patch = vlib_patch_at (index, &generation, &enabled);
      if (!patch)
	break;
      vl_api_livepatch_details_t *detail = vl_msg_api_alloc_zero (sizeof (*detail));
      detail->_vl_msg_id = htons (msg_id_base + VL_API_LIVEPATCH_DETAILS);
      detail->context = mp->context;
      detail->active = enabled;
      detail->generation = clib_host_to_net_u64 (generation);
      detail->target_count = htonl (patch->count);
      clib_memcpy_fast (detail->patch_id, patch->id, strlen (patch->id));
      clib_memcpy_fast (detail->build, patch->build, strlen (patch->build));
      vl_api_send_msg (reg, (u8 *) detail);
    }
#endif
}

static void
vl_api_maintenance_get_t_handler (vl_api_maintenance_get_t *mp)
{
  vl_api_maintenance_get_reply_t *rmp;
  const vlib_maintenance_job_t *job = vlib_maintenance_find (clib_net_to_host_u64 (mp->job_id));
  int rv = job ? 0 : VNET_API_ERROR_NO_SUCH_ENTRY;
  REPLY_MACRO2_ZERO (VL_API_MAINTENANCE_GET_REPLY, ({
		       if (job)
			 {
			   rmp->job_id = mp->job_id;
			   rmp->state = job->state;
			   if (job->state >= VLIB_MAINT_DONE)
			     rmp->barriers = clib_host_to_net_u64 (job->barriers);
			   rmp->generation = clib_host_to_net_u64 (job->generation);
			   rmp->started = clib_host_to_net_f64 (job->started);
			   rmp->finished = clib_host_to_net_f64 (job->finished);
			   clib_memcpy_fast (rmp->source, job->source, sizeof (job->source));
			   clib_memcpy_fast (rmp->action, job->action, sizeof (job->action));
			   clib_memcpy_fast (rmp->target, job->target, sizeof (job->target));
			   clib_memcpy_fast (rmp->detail, job->detail, sizeof (job->detail));
			 }
		     }));
}

static clib_error_t *
maintenance_reaper (u32 client_index)
{
  for (u32 index = 0; index < vec_len (subscribers); index++)
    if (subscribers[index] == client_index)
      {
	vec_del1 (subscribers, index);
	break;
      }
  return 0;
}

VL_MSG_API_REAPER_FUNCTION (maintenance_reaper);

static void
vl_api_want_maintenance_events_t_handler (vl_api_want_maintenance_events_t *mp)
{
  vl_api_want_maintenance_events_reply_t *rmp;
  int rv = 0;
  maintenance_reaper (mp->client_index);
  if (mp->enable)
    vec_add1 (subscribers, mp->client_index);
  REPLY_MACRO (VL_API_WANT_MAINTENANCE_EVENTS_REPLY);
}

static void
send_completion (const vlib_maintenance_job_t *job)
{
  for (u32 index = 0; index < vec_len (subscribers); index++)
    {
      u32 client = subscribers[index];
      vl_api_registration_t *reg = vl_api_client_index_to_registration (client);
      if (!reg || !vl_api_can_send_msg (reg))
	continue;
      vl_api_maintenance_event_t *event = vl_msg_api_alloc_zero (sizeof (*event));
      event->_vl_msg_id = htons (VL_API_MAINTENANCE_EVENT + msg_id_base);
      event->client_index = client;
      event->job_id = clib_host_to_net_u64 (job->id);
      event->state = job->state;
      clib_memcpy_fast (event->detail, job->detail, sizeof (job->detail));
      vl_api_send_msg (reg, (u8 *) event);
    }
}

#include <vpp/api/livepatch.api.c>

static clib_error_t *
maintenance_api_init (vlib_main_t *vm)
{
  api_main_t *am = vlibapi_get_main ();
  msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (am, msg_id_base + VL_API_LIVEPATCH_REQUEST, 1);
  vl_api_set_msg_thread_safe (am, msg_id_base + VL_API_LIVEPATCH_DUMP, 1);
  vl_api_set_msg_thread_safe (am, msg_id_base + VL_API_MAINTENANCE_GET, 1);
  vl_api_set_msg_thread_safe (am, msg_id_base + VL_API_WANT_MAINTENANCE_EVENTS, 1);
  vl_api_allow_msg_replay (am, msg_id_base + VL_API_LIVEPATCH_REQUEST, 0);
  vl_api_allow_msg_replay (am, msg_id_base + VL_API_WANT_MAINTENANCE_EVENTS, 0);
  vlib_maintenance_notify (send_completion);
  return 0;
}

VLIB_API_INIT_FUNCTION (maintenance_api_init);
