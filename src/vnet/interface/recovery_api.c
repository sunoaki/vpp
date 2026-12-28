/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/vnet.h>
#include <vnet/interface/recovery.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <vnet/interface_recovery.api_enum.h>
#include <vnet/interface_recovery.api_types.h>

#define REPLY_MSG_ID_BASE msg_id_base
#include <vlibapi/api_helper_macros.h>

static u16 msg_id_base;

static void
vl_api_interface_recovery_request_t_handler (vl_api_interface_recovery_request_t *mp)
{
  vl_api_interface_recovery_request_reply_t *rmp;
  u64 id = 0;
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (memchr (mp->scope, 0, sizeof (mp->scope)) && memchr (mp->protocol, 0, sizeof (mp->protocol)))
    {
      vnet_recovery_request_t request = {
	.source = "api",
	.sw_if_index = ntohl (mp->sw_if_index),
	.scope = mp->scope[0] ? (const char *) mp->scope : "full",
	.protocol = (const char *) mp->protocol,
      };
      rv = vnet_get_api_error_and_free (vnet_recovery_submit (&request, &id));
    }
  REPLY_MACRO2 (VL_API_INTERFACE_RECOVERY_REQUEST_REPLY,
		({ rmp->job_id = clib_host_to_net_u64 (id); }));
}

static void
vl_api_interface_recovery_set_t_handler (vl_api_interface_recovery_set_t *mp)
{
  vl_api_interface_recovery_set_reply_t *rmp;
  vnet_recovery_policy_t policy = {
    .enabled = mp->enable,
    .retries = mp->retries,
    .cooldown = ntohl (mp->cooldown),
  };
  for (u32 index = 0; index < ARRAY_LEN (policy.delays); index++)
    policy.delays[index] = ntohl (mp->delays[index]);
  int rv = vnet_get_api_error_and_free (vnet_recovery_set (ntohl (mp->sw_if_index), policy));
  REPLY_MACRO (VL_API_INTERFACE_RECOVERY_SET_REPLY);
}

static void
vl_api_interface_recovery_get_t_handler (vl_api_interface_recovery_get_t *mp)
{
  vl_api_interface_recovery_get_reply_t *rmp;
  u32 index = ntohl (mp->sw_if_index);
  int rv = vnet_sw_interface_is_api_valid (vnet_get_main (), index) ?
	     0 :
	     VNET_API_ERROR_INVALID_SW_IF_INDEX;
  REPLY_MACRO2_ZERO (VL_API_INTERFACE_RECOVERY_GET_REPLY, ({
		       if (rv == 0)
			 {
			   vnet_recovery_policy_t policy = vnet_recovery_get (index);
			   rmp->enable = policy.enabled;
			   rmp->retries = policy.retries;
			   rmp->cooldown = htonl (policy.cooldown);
			   for (u32 delay = 0; delay < ARRAY_LEN (policy.delays); delay++)
			     rmp->delays[delay] = htonl (policy.delays[delay]);
			   u8 *status = format (0, "%U", format_vnet_recovery, index);
			   clib_memcpy_fast (rmp->status, status,
					     clib_min (sizeof (rmp->status) - 1, vec_len (status)));
			   vec_free (status);
			 }
		     }));
}

#include <vnet/interface_recovery.api.c>

static clib_error_t *
recovery_api_hookup (vlib_main_t *vm)
{
  api_main_t *am = vlibapi_get_main ();
  msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (am, msg_id_base + VL_API_INTERFACE_RECOVERY_REQUEST, 1);
  vl_api_set_msg_thread_safe (am, msg_id_base + VL_API_INTERFACE_RECOVERY_SET, 1);
  vl_api_set_msg_thread_safe (am, msg_id_base + VL_API_INTERFACE_RECOVERY_GET, 1);
  vl_api_allow_msg_replay (am, msg_id_base + VL_API_INTERFACE_RECOVERY_REQUEST, 0);
  return 0;
}

VLIB_API_INIT_FUNCTION (recovery_api_hookup);
