/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

/* det44.c - deterministic NAT */

/**
 * @file
 * @brief deterministic NAT (CGN)
 */

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/ip4.h>
#include <vpp/app/version.h>
#include <vnet/plugin/plugin.h>

#include <nat/det44/det44.h>

det44_main_t det44_main;

VNET_FEATURE_INIT (ip4_det44_in2out, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "det44-in2out",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip4-fa",
                               "ip4-sv-reassembly-feature"),
};
VNET_FEATURE_INIT (ip4_det44_out2in, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "det44-out2in",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip4-fa",
                               "ip4-sv-reassembly-feature",
                               "ip4-dhcp-client-detect"),
};
VLIB_PLUGIN_REGISTER () = {
    .version = VPP_BUILD_VER,
    .description = "Deterministic NAT (CGN)",
};

void
det44_add_del_addr_to_fib (ip4_address_t * addr, u8 p_len, u32 sw_if_index,
			   int is_add)
{
  det44_main_t *dm = &det44_main;
  fib_prefix_t prefix = {
    .fp_len = p_len,
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_addr = {
		.ip4.as_u32 = addr->as_u32,
		},
  };
  u32 fib_index = ip4_fib_table_get_index_for_sw_if_index (sw_if_index);

  if (is_add)
    {
      fib_table_entry_update_one_path (fib_index,
				       &prefix,
				       dm->fib_src_low,
				       (FIB_ENTRY_FLAG_CONNECTED |
					FIB_ENTRY_FLAG_LOCAL |
					FIB_ENTRY_FLAG_EXCLUSIVE),
				       DPO_PROTO_IP4,
				       NULL,
				       sw_if_index,
				       ~0, 1, NULL, FIB_ROUTE_PATH_FLAG_NONE);
    }
  else
    {
      fib_table_entry_delete (fib_index, &prefix, dm->fib_src_low);
    }
}

/*
 * A map's session table is allocated from the main heap and holds
 * DET44_SES_PER_USER sessions for each of the map's 2^(32 - in_plen) inside
 * addresses. A session is 24 bytes, so each inside address costs 24000 bytes
 * and the table doubles every time the inside prefix loses a bit. The heap is
 * sized once at startup by memory { main-heap-size } and defaults to 1G, and
 * clib_mem_alloc_aligned reaches os_out_of_memory, which panics, when the
 * heap cannot serve a request, so a table that does not fit takes vpp down
 * instead of failing the command.
 *
 * Session tables are held for the life of their map, so the limit has to
 * cover all of them at once: maps that each fit can still exhaust the heap
 * together. The budget for the sum is half the main heap, which also caps a
 * single map at that half and leaves the other half for everything else.
 * The share follows the configured heap size, so raising main-heap-size
 * raises the largest map that is accepted. With the default 1G heap the
 * budget is 512M, which admits an inside prefix of 18 bits (375M) and
 * refuses 17 bits (750M).
 */
#define DET44_MAP_SESSION_BYTES_SHIFT 1

/* Heap size assumed for the budget before the main heap exists. vpp creates
 * it in main() before any CLI or API handler can run, so this only keeps the
 * shift below well defined; it equals the default main-heap-size. */
#define DET44_MAP_ASSUMED_HEAP_BYTES (1ULL << 30)

static u64
det44_map_session_bytes_budget (void)
{
  clib_mem_heap_t *heap = clib_mem_main.main_heap;

  return (heap ? clib_mem_get_heap_size (heap) : DET44_MAP_ASSUMED_HEAP_BYTES) >>
	 DET44_MAP_SESSION_BYTES_SHIFT;
}

static u64
det44_map_session_bytes (u8 in_plen)
{
  return ((u64) DET44_SES_PER_USER << (32 - in_plen)) * sizeof (snat_det_session_t);
}

/*
 * sharing_ratio is 2^(out_plen - in_plen) and ports_per_host is
 * (65535 - 1023) / sharing_ratio, so both prefix lengths have to be
 * ranged against each other before either division runs. An inside
 * prefix longer than the outside prefix makes the exponent negative and
 * the ratio zero; a range wider than 15 bits leaves no port per host,
 * which the reverse lookup then divides by. A length above 32 indexes
 * past ip4_main.fib_masks, and a length below 2 shifts the signed
 * literal 1 by 31 or more.
 *
 * The session count is then bounded twice. snat_det_user_ses_offset
 * returns the offset of a user's first session in u32, so the count has
 * to stay below CLIB_U32_MAX for that arithmetic to name the whole table.
 * Independently, the table has to fit the memory budget above, which
 * det44_map_session_budget_check enforces on the add path.
 */
static int
det44_map_prefix_lengths_check (u8 in_plen, u8 out_plen)
{
  u64 ses_count;

  if (in_plen < 2 || out_plen > 32 || in_plen > out_plen || out_plen - in_plen > 15)
    {
      det44_log_err ("det44 map needs 2 <= in_plen <= out_plen <= 32 and "
		     "out_plen - in_plen <= 15, got in_plen %u out_plen %u",
		     in_plen, out_plen);
      return VNET_API_ERROR_INVALID_PREFIX_LENGTH;
    }

  ses_count = (u64) DET44_SES_PER_USER << (32 - in_plen);
  if (ses_count > CLIB_U32_MAX)
    {
      det44_log_err ("det44 map with in_plen %u out_plen %u sizes a session "
		     "table a u32 offset cannot address",
		     in_plen, out_plen);
      return VNET_API_ERROR_INVALID_PREFIX_LENGTH;
    }

  return 0;
}

/*
 * A map's table is held until the map is deleted, so the budget covers the
 * sum over every map rather than one table at a time: maps that each fit can
 * still exhaust the heap together, and the first allocation that does not fit
 * panics vpp. Only an add needs this. A delete frees its table, and any map
 * that exists passed this check when it was added.
 */
static int
det44_map_session_budget_check (u8 in_plen)
{
  det44_main_t *dm = &det44_main;
  snat_det_map_t *mp;
  u64 map_bytes, total, budget;

  map_bytes = det44_map_session_bytes (in_plen);
  budget = det44_map_session_bytes_budget ();
  total = map_bytes;
  pool_foreach (mp, dm->det_maps)
    {
      total += vec_bytes (mp->sessions);
    }

  if (total > budget)
    {
      det44_log_err ("det44 map with in_plen %u needs a %llu byte session table "
		     "and brings the session tables to %llu bytes, above the %llu "
		     "byte budget",
		     in_plen, (unsigned long long) map_bytes, (unsigned long long) total,
		     (unsigned long long) budget);
      return VNET_API_ERROR_INVALID_PREFIX_LENGTH;
    }

  return 0;
}

/**
 * @brief Add/delete deterministic NAT mapping.
 *
 * Create bijective mapping of inside address to outside address and port range
 * pairs, with the purpose of enabling deterministic NAT to reduce logging in
 * CGN deployments.
 *
 * @param in_addr  Inside network address.
 * @param in_plen  Inside network prefix length.
 * @param out_addr Outside network address.
 * @param out_plen Outside network prefix length.
 * @param is_add   If 0 delete, otherwise add.
 */
int
snat_det_add_map (ip4_address_t * in_addr, u8 in_plen,
		  ip4_address_t * out_addr, u8 out_plen, int is_add)
{
  static snat_det_session_t empty_snat_det_session = { 0 };
  det44_main_t *dm = &det44_main;
  ip4_address_t in_cmp, out_cmp;
  det44_interface_t *i;
  snat_det_map_t *mp;
  u8 found = 0;
  int rv;

  rv = det44_map_prefix_lengths_check (in_plen, out_plen);
  if (rv)
    return rv;

  in_cmp.as_u32 = in_addr->as_u32 & ip4_main.fib_masks[in_plen];
  out_cmp.as_u32 = out_addr->as_u32 & ip4_main.fib_masks[out_plen];
  vec_foreach (mp, dm->det_maps)
  {
    /* Checking for overlapping addresses to be added here */
    if (mp->in_addr.as_u32 == in_cmp.as_u32 &&
	mp->in_plen == in_plen &&
	mp->out_addr.as_u32 == out_cmp.as_u32 && mp->out_plen == out_plen)
      {
	found = 1;
	break;
      }
  }

  /* If found, don't add again */
  if (found && is_add)
    return VNET_API_ERROR_VALUE_EXIST;

  /* If not found, don't delete */
  if (!found && !is_add)
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  if (is_add)
    {
      rv = det44_map_session_budget_check (in_plen);
      if (rv)
	return rv;

      pool_get (dm->det_maps, mp);
      clib_memset (mp, 0, sizeof (*mp));
      mp->in_addr.as_u32 = in_cmp.as_u32;
      mp->in_plen = in_plen;
      mp->out_addr.as_u32 = out_cmp.as_u32;
      mp->out_plen = out_plen;
      mp->sharing_ratio = (1 << (32 - in_plen)) / (1 << (32 - out_plen));
      mp->ports_per_host = (65535 - 1023) / mp->sharing_ratio;

      /* The check above already bounded this count, so the index is formed
	 in u64 to keep the shift and the expression that sizes the vector
	 out of an int. */
      vec_validate_init_empty (mp->sessions, ((u64) DET44_SES_PER_USER << (32 - in_plen)) - 1,
			       empty_snat_det_session);
    }
  else
    {
      vec_free (mp->sessions);
      vec_del1 (dm->det_maps, mp - dm->det_maps);
    }

  /* Add/del external address range to FIB */
  pool_foreach (i, dm->interfaces)  {
    if (det44_interface_is_inside(i))
      continue;
    det44_add_del_addr_to_fib(out_addr, out_plen, i->sw_if_index, is_add);
    goto out;
  }
out:
  return 0;
}

int
det44_set_timeouts (nat_timeouts_t * timeouts)
{
  det44_main_t *dm = &det44_main;
  if (timeouts->udp)
    dm->timeouts.udp = timeouts->udp;
  if (timeouts->tcp.established)
    dm->timeouts.tcp.established = timeouts->tcp.established;
  if (timeouts->tcp.transitory)
    dm->timeouts.tcp.transitory = timeouts->tcp.transitory;
  if (timeouts->icmp)
    dm->timeouts.icmp = timeouts->icmp;
  return 0;
}

nat_timeouts_t
det44_get_timeouts ()
{
  det44_main_t *dm = &det44_main;
  return dm->timeouts;
}

void
det44_reset_timeouts ()
{
  det44_main_t *dm = &det44_main;
  nat_reset_timeouts (&dm->timeouts);
}

int
det44_interface_add_del (u32 sw_if_index, u8 is_inside_flag, int is_del)
{
  det44_main_t *dm = &det44_main;
  det44_interface_t *tmp, *i = 0;
  const char *feature_name;
  int rv;

  // TODO: if plugin is not enabled do not register nodes on interfaces
  // rather make a structure and when enable call is used
  // then register nodes

  pool_foreach (tmp, dm->interfaces)  {
    if (tmp->sw_if_index == sw_if_index)
      {
        i = tmp;
        goto out;
      }
  }
out:

  feature_name =
    (is_inside_flag & DET44_INTERFACE_FLAG_IS_INSIDE) ? "det44-in2out" : "det44-out2in";

  if (is_del)
    {
      if (!i)
	{
	  /* A delete of an interface that is not registered removes nothing,
	     so it is a no-op rather than a failed request. The feature and the
	     reassembly refcnt fall with the registration that added them. */
	  det44_log_info ("det44 is not enabled on this interface");
	  return 0;
	}

      rv = vnet_feature_enable_disable ("ip4-unicast", feature_name, sw_if_index, 0, 0, 0);
      if (rv)
	return rv;

      rv = ip4_sv_reass_enable_disable_with_refcnt (sw_if_index, 0);
      if (rv)
	return rv;

      pool_put (dm->interfaces, i);
    }
  else
    {
      if (i)
	{
	  det44_log_err ("det44 is already enabled on this interface");
	  return VNET_API_ERROR_INVALID_VALUE;
	}

      rv = ip4_sv_reass_enable_disable_with_refcnt (sw_if_index, 1);
      if (rv)
	return rv;

      rv = vnet_feature_enable_disable ("ip4-unicast", feature_name,
					sw_if_index, 1, 0, 0);
      if (rv)
	return rv;

      pool_get (dm->interfaces, i);
      clib_memset (i, 0, sizeof (*i));

      i->sw_if_index = sw_if_index;

      if (is_inside_flag & DET44_INTERFACE_FLAG_IS_INSIDE)
	i->flags |= DET44_INTERFACE_FLAG_IS_INSIDE;
      else
	i->flags |= DET44_INTERFACE_FLAG_IS_OUTSIDE;
    }

  if (!(is_inside_flag & DET44_INTERFACE_FLAG_IS_INSIDE))
    {
      u32 fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4,
							   sw_if_index);
      // add/del outside interface fib to registry
      u8 found = 0;
      det44_fib_t *outside_fib;
      vec_foreach (outside_fib, dm->outside_fibs)
        {
          if (outside_fib->fib_index == fib_index)
            {
              if (!is_del)
                {
                  outside_fib->refcount++;
                }
              else
                {
                  outside_fib->refcount--;
                  if (!outside_fib->refcount)
                    {
                      vec_del1 (dm->outside_fibs,
                                outside_fib - dm->outside_fibs);
                    }
                }
              found = 1;
              break;
            }
        }
      if (!is_del && !found)
	{
	  vec_add2 (dm->outside_fibs, outside_fib, 1);
	  outside_fib->fib_index = fib_index;
	  outside_fib->refcount = 1;
	}
      // add/del outside address to FIB
      snat_det_map_t *mp;
      pool_foreach (mp, dm->det_maps)  {
        det44_add_del_addr_to_fib(&mp->out_addr,
                                  mp->out_plen, sw_if_index, !is_del);
      }
    }
  return 0;
}

/**
 * @brief The 'det44-expire-walk' process's main loop.
 *
 * Check expire time for active sessions.
 */
static uword
det44_expire_walk_fn (vlib_main_t * vm, vlib_node_runtime_t * rt,
		      vlib_frame_t * f)
{
  det44_main_t *dm = &det44_main;
  snat_det_session_t *ses;
  snat_det_map_t *mp;

  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, 10.0);
      vlib_process_get_events (vm, NULL);
      u32 now = (u32) vlib_time_now (vm);

      if (!plugin_enabled ())
	{
	  continue;
	}

      pool_foreach (mp, dm->det_maps)
	{
	  vec_foreach (ses, mp->sessions)
	    {
	      // close expired sessions
	      if (ses->in_port && (ses->expire < now))
		{
		  snat_det_ses_close_local (mp, ses);
		}
	    }
	}
    }
  return 0;
}

void
det44_create_expire_walk_process ()
{
  det44_main_t *dm = &det44_main;

  if (dm->expire_walk_node_index)
    return;

  dm->expire_walk_node_index = vlib_process_create (vlib_get_main (),
						    "det44-expire-walk",
						    det44_expire_walk_fn,
						    16 /* stack_bytes */ );
}

int
det44_plugin_enable (det44_config_t c)
{
  det44_main_t *dm = &det44_main;

  if (plugin_enabled () == 1)
    {
      det44_log_info ("plugin already enabled, skipping");
      return 0;
    }

  det44_log_info ("inside %u, outside %u", c.inside_vrf_id, c.outside_vrf_id);

  dm->outside_fib_index = fib_table_find_or_create_and_lock (FIB_PROTOCOL_IP4,
							     c.outside_vrf_id,
							     dm->fib_src_hi);
  dm->inside_fib_index = fib_table_find_or_create_and_lock (FIB_PROTOCOL_IP4,
							    c.inside_vrf_id,
							    dm->fib_src_hi);

  dm->mss_clamping = 0;
  dm->config = c;
  dm->enabled = 1;

  det44_create_expire_walk_process ();
  return 0;
}

int
det44_plugin_disable ()
{
  det44_main_t *dm = &det44_main;
  det44_interface_t *i;
  det44_identity_mapping_t *identity_mapping;
  snat_det_map_t *mp;
  const char *feature_name;
  det44_interface_t *interfaces;

  if (plugin_enabled () == 0)
    {
      det44_log_info ("plugin already disabled, skipping");
      return 0;
    }

  dm->enabled = 0;

  // DET44 cleanup (order dependent)
  // 1) remove interfaces (det44_interface_add_del) removes map ranges from fib
  // 2) free sessions and identity mappings
  // 3) free maps

  /* det44_interface_add_del frees the pool entry it removes, so the walk
     runs over a copy of the registered entries instead of the pool. The
     copy has to hold the entries themselves: vec_dup on a pool copies the
     pool vector, whose freed slots no longer hold an interface. */
  interfaces = 0;
  pool_foreach (i, dm->interfaces)
    vec_add1 (interfaces, *i);

  vec_foreach (i, interfaces)
  {
    vnet_main_t *vnm = vnet_get_main ();
    u8 is_inside = (i->flags & DET44_INTERFACE_FLAG_IS_INSIDE) != 0;

    /* The disable completes whatever the delete of one interface reports:
       the pool is freed below and every registered interface goes with it,
       so a failure here is logged rather than turned into a failed disable. */
    if (det44_interface_add_del (i->sw_if_index, i->flags, 1))
      {
	det44_log_err ("%s interface %U del failed", is_inside ? "inside" : "outside",
		       format_vnet_sw_if_index_name, vnm, i->sw_if_index);
      }
  }
  vec_free (interfaces);

  /* A delete that stopped early leaves its feature installed while the
     interface entry is gone, and a later add would install a second copy of
     it. Unset the feature each remaining interface still carries. */
  pool_foreach (i, dm->interfaces)
    {
      feature_name = (i->flags & DET44_INTERFACE_FLAG_IS_INSIDE) ? "det44-in2out" : "det44-out2in";
      if (vnet_feature_is_enabled ("ip4-unicast", feature_name, i->sw_if_index) == 1)
	vnet_feature_enable_disable ("ip4-unicast", feature_name, i->sw_if_index, 0, 0, 0);
    }

  pool_foreach (mp, dm->det_maps)
   {
    vec_free (mp->sessions);
  }

  vec_foreach (identity_mapping, dm->identity_mappings)
    {
      vec_free (identity_mapping->tag);
    }
  vec_free (dm->identity_mappings);

  det44_reset_timeouts ();

  pool_free (dm->interfaces);
  pool_free (dm->det_maps);

  fib_table_unlock (dm->outside_fib_index, FIB_PROTOCOL_IP4, dm->fib_src_hi);
  fib_table_unlock (dm->inside_fib_index, FIB_PROTOCOL_IP4, dm->fib_src_hi);

  return 0;
}

static void
det44_update_outside_fib (ip4_main_t * im,
			  uword opaque,
			  u32 sw_if_index, u32 new_fib_index,
			  u32 old_fib_index)
{
  det44_main_t *dm = &det44_main;

  det44_fib_t *outside_fib;
  det44_interface_t *i;

  u8 is_add = 1;
  u8 match = 0;

  if (plugin_enabled () == 0)
    return;

  if (new_fib_index == old_fib_index)
    return;

  if (!vec_len (dm->outside_fibs))
    return;

  pool_foreach (i, dm->interfaces)
     {
      if (i->sw_if_index == sw_if_index)
        {
          if (!(det44_interface_is_outside (i)))
	    return;
          match = 1;
        }
    }

  if (!match)
    return;

  vec_foreach (outside_fib, dm->outside_fibs)
  {
    if (outside_fib->fib_index == old_fib_index)
      {
	outside_fib->refcount--;
	if (!outside_fib->refcount)
	  vec_del1 (dm->outside_fibs, outside_fib - dm->outside_fibs);
	break;
      }
  }

  vec_foreach (outside_fib, dm->outside_fibs)
  {
    if (outside_fib->fib_index == new_fib_index)
      {
	outside_fib->refcount++;
	is_add = 0;
	break;
      }
  }

  if (is_add)
    {
      vec_add2 (dm->outside_fibs, outside_fib, 1);
      outside_fib->refcount = 1;
      outside_fib->fib_index = new_fib_index;
    }
}

static clib_error_t *
det44_init (vlib_main_t * vm)
{
  det44_main_t *dm = &det44_main;
  ip4_table_bind_callback_t cb;
  vlib_node_t *node;

  clib_memset (dm, 0, sizeof (*dm));

  dm->ip4_main = &ip4_main;
  dm->log_class = vlib_log_register_class ("det44", 0);

  node = vlib_get_node_by_name (vm, (u8 *) "det44-in2out");
  dm->in2out_node_index = node->index;
  node = vlib_get_node_by_name (vm, (u8 *) "det44-out2in");
  dm->out2in_node_index = node->index;

  dm->fib_src_hi = fib_source_allocate ("det44-hi",
					FIB_SOURCE_PRIORITY_HI,
					FIB_SOURCE_BH_SIMPLE);
  dm->fib_src_low = fib_source_allocate ("det44-low",
					 FIB_SOURCE_PRIORITY_LOW,
					 FIB_SOURCE_BH_SIMPLE);

  cb.function = det44_update_outside_fib;
  cb.function_opaque = 0;
  vec_add1 (dm->ip4_main->table_bind_callbacks, cb);

  det44_reset_timeouts ();
  return det44_api_hookup (vm);
}

VLIB_INIT_FUNCTION (det44_init);

u8 *
format_det44_session_state (u8 * s, va_list * args)
{
  u32 i = va_arg (*args, u32);
  u8 *t = 0;

  switch (i)
    {
#define _(v, N, str) case DET44_SESSION_##N: t = (u8 *) str; break;
      foreach_det44_session_state
#undef _
    default:
      t = format (t, "unknown");
    }
  s = format (s, "%s", t);
  return s;
}

u8 *
format_det_map_ses (u8 * s, va_list * args)
{
  snat_det_map_t *det_map = va_arg (*args, snat_det_map_t *);
  ip4_address_t in_addr, out_addr;
  u32 in_offset, out_offset;
  snat_det_session_t *ses = va_arg (*args, snat_det_session_t *);
  u32 *i = va_arg (*args, u32 *);

  u32 user_index = *i / DET44_SES_PER_USER;
  in_addr.as_u32 =
    clib_host_to_net_u32 (clib_net_to_host_u32 (det_map->in_addr.as_u32) +
			  user_index);
  in_offset =
    clib_net_to_host_u32 (in_addr.as_u32) -
    clib_net_to_host_u32 (det_map->in_addr.as_u32);
  out_offset = in_offset / det_map->sharing_ratio;
  out_addr.as_u32 =
    clib_host_to_net_u32 (clib_net_to_host_u32 (det_map->out_addr.as_u32) +
			  out_offset);
  s =
    format (s,
	    "in %U:%d out %U:%d external host %U:%d state: %U expire: %d\n",
	    format_ip4_address, &in_addr, clib_net_to_host_u16 (ses->in_port),
	    format_ip4_address, &out_addr,
	    clib_net_to_host_u16 (ses->out.out_port), format_ip4_address,
	    &ses->out.ext_host_addr,
	    clib_net_to_host_u16 (ses->out.ext_host_port),
	    format_det44_session_state, ses->state, ses->expire);

  return s;
}
